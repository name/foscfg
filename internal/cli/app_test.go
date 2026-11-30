package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"foscfg/internal/config"
	"foscfg/internal/secrets"
)

type memSecrets struct {
	mu     sync.Mutex
	tokens map[string]string
	passes map[string]secrets.Credential
}

func newMemSecrets() *memSecrets {
	return &memSecrets{
		tokens: map[string]string{},
		passes: map[string]secrets.Credential{},
	}
}

func (m *memSecrets) SetToken(d, t string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[strings.ToLower(d)] = t
	return nil
}

func (m *memSecrets) GetToken(d string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.tokens[strings.ToLower(d)]
	if !ok {
		return "", secrets.ErrNotFound
	}
	return v, nil
}

func (m *memSecrets) DeleteToken(d string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tokens, strings.ToLower(d))
	return nil
}

func (m *memSecrets) SetPassword(d, u, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.passes[strings.ToLower(d)] = secrets.Credential{Username: u, Secret: p}
	return nil
}

func (m *memSecrets) GetPassword(d string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.passes[strings.ToLower(d)]
	if !ok {
		return "", "", secrets.ErrNotFound
	}
	return c.Username, c.Secret, nil
}

func (m *memSecrets) DeletePassword(d string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.passes, strings.ToLower(d))
	return nil
}

func (m *memSecrets) DeleteAll(d string) error {
	_ = m.DeleteToken(d)
	_ = m.DeletePassword(d)
	return nil
}

func TestEndToEndSetupBackupListHistory(t *testing.T) {
	var mu sync.Mutex
	configBody := "#config-version=FGVM64-7.4.3\nconfig system global\n    set hostname \"fw-test\"\nend\n"
	loggedOut := false

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logincheck":
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") == "admin" && r.FormValue("secretkey") == "pass123" {
				http.SetCookie(w, &http.Cookie{Name: "APSCOOKIE_1", Value: "session-ok", Path: "/"})
				_, _ = w.Write([]byte("1"))
				return
			}
			_, _ = w.Write([]byte("0"))
		case "/logout":
			mu.Lock()
			loggedOut = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/api/v2/monitor/system/status":
			if r.Method != http.MethodGet {
				http.Error(w, "read-only only", http.StatusMethodNotAllowed)
				return
			}
			if !isAuthorized(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"v7.4.3","serial":"FGVM00000001","results":{"hostname":"fw-test"}}`))
		case "/api/v2/monitor/system/config/backup":
			if r.Method != http.MethodGet {
				http.Error(w, "read-only only", http.StatusMethodNotAllowed)
				return
			}
			if !isAuthorized(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			out := configBody
			mu.Unlock()
			_, _ = w.Write([]byte(out))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Hostname()
	port := u.Port()

	homeDir := t.TempDir()
	store := newMemSecrets()

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{
			HomeDir: homeDir,
			Stdout:  &out,
			Stderr:  &errBuf,
			Secrets: store,
			Version: "test",
		}
		code := app.Run(args)
		return code, out.String(), errBuf.String()
	}

	// 1. Setup token-based device with --verify
	code, out, errOut := run("setup", "--device", "fw-tok", "--host", host, "--port", port, "--auth-type", "token", "--token", "valid-token", "--insecure", "--verify")
	if code != 0 {
		t.Fatalf("setup fw-tok failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Verified: hostname=fw-test") {
		t.Fatalf("expected verify output, got: %s", out)
	}

	// Ensure config.json does NOT contain the token
	rawCfg, err := os.ReadFile(filepath.Join(homeDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), "valid-token") {
		t.Fatal("secret token leaked into config.json")
	}

	// 2. Setup password-based device
	code, out, errOut = run("setup", "--device", "fw-pw", "--host", host, "--port", port, "--auth-type", "password", "--username", "admin", "--password", "pass123", "--insecure")
	if code != 0 {
		t.Fatalf("setup fw-pw failed (%d): %s\n%s", code, out, errOut)
	}

	// 3. Re-run setup on fw-tok to verify no duplicate entry is created
	code, _, errOut = run("setup", "--device", "fw-tok", "--host", host, "--port", port, "--auth-type", "token", "--token", "valid-token", "--insecure")
	if code != 0 {
		t.Fatalf("re-setup failed: %s", errOut)
	}
	loadedCfg, err := config.Load(homeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedCfg.Devices) != 2 {
		t.Fatalf("expected 2 devices (no duplicates), got %d", len(loadedCfg.Devices))
	}

	// 4. Backup with no target args (defaults to all devices in inventory)
	code, out, errOut = run("backup")
	if code != 0 {
		t.Fatalf("backup (all default) failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "fw-tok") || !strings.Contains(out, "fw-pw") || !strings.Contains(out, "[SAVED]") {
		t.Fatalf("expected [SAVED] for both devices, got: %s", out)
	}
	mu.Lock()
	if !loggedOut {
		mu.Unlock()
		t.Fatal("expected password session to call /logout")
	}
	mu.Unlock()

	// 5. Second backup with identical config -> UNCHANGED
	code, out, errOut = run("backup", "fw-tok")
	if code != 0 {
		t.Fatalf("second backup failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "[UNCHANGED]") {
		t.Fatalf("expected [UNCHANGED], got: %s", out)
	}

	// 6. Modify config on device, backup again, then run history --diff-latest
	mu.Lock()
	configBody = "#config-version=FGVM64-7.4.3\nconfig system global\n    set hostname \"fw-test-updated\"\nend\n"
	mu.Unlock()

	code, out, errOut = run("backup", "fw-tok")
	if code != 0 {
		t.Fatalf("third backup failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "rev=2") {
		t.Fatalf("expected rev=2, got: %s", out)
	}

	code, out, errOut = run("list")
	if code != 0 || !strings.Contains(out, "fw-tok") || !strings.Contains(out, "fw-pw") {
		t.Fatalf("list failed (%d): %s\n%s", code, out, errOut)
	}

	code, out, errOut = run("history", "fw-tok", "--diff-latest")
	if code != 0 {
		t.Fatalf("history --diff-latest failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, `-     set hostname "fw-test"`) || !strings.Contains(out, `+     set hostname "fw-test-updated"`) {
		t.Fatalf("unexpected diff output:\n%s", out)
	}

	// 7. Remove device cleanly
	code, out, errOut = run("setup", "--device", "fw-pw", "--remove")
	if code != 0 {
		t.Fatalf("remove failed (%d): %s\n%s", code, out, errOut)
	}
	loadedCfg, _ = config.Load(homeDir)
	if len(loadedCfg.Devices) != 1 {
		t.Fatalf("expected 1 device after remove, got %d", len(loadedCfg.Devices))
	}
	if _, _, err := store.GetPassword("fw-pw"); err == nil {
		t.Fatal("expected fw-pw password to be deleted")
	}
	_ = fmt.Sprintf("done")
}

func isAuthorized(r *http.Request) bool {
	if r.Header.Get("Authorization") == "Bearer valid-token" {
		return true
	}
	if c, err := r.Cookie("APSCOOKIE_1"); err == nil && c.Value == "session-ok" {
		return true
	}
	return false
}
