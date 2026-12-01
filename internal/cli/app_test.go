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
	mu       sync.Mutex
	tokens   map[string]string
	passes   map[string]secrets.Credential
	vaultKEK string
	webhook  string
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

func (m *memSecrets) SetVaultKEK(kekB64 string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vaultKEK = kekB64
	return nil
}

func (m *memSecrets) GetVaultKEK() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vaultKEK == "" {
		return "", secrets.ErrNotFound
	}
	return m.vaultKEK, nil
}

func (m *memSecrets) DeleteVaultKEK() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vaultKEK = ""
	return nil
}

func (m *memSecrets) SetTeamsWebhook(u string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.webhook = u
	return nil
}

func (m *memSecrets) GetTeamsWebhook() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.webhook == "" {
		return "", secrets.ErrNotFound
	}
	return m.webhook, nil
}

func (m *memSecrets) DeleteTeamsWebhook() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.webhook = ""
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

	var recoveryPass string
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{
			HomeDir: homeDir,
			Stdout:  &out,
			Stderr:  &errBuf,
			Secrets: store,
			PromptSecret: func(string) (string, error) {
				return recoveryPass, nil
			},
			Version: "test",
		}
		code := app.Run(args)
		return code, out.String(), errBuf.String()
	}

	code, out, errOut := run("setup", "--device", "fw-tok", "--host", host, "--port", port, "--auth-type", "token", "--token", "valid-token", "--insecure", "--verify")
	if code != 0 {
		t.Fatalf("setup fw-tok failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Verified: hostname=fw-test") {
		t.Fatalf("expected verify output, got: %s", out)
	}
	if !strings.Contains(out, "Recovery passphrase") {
		t.Fatalf("expected recovery passphrase in setup output, got: %s", out)
	}

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Count(trimmed, "-") == 5 && len(trimmed) == 29 {
			recoveryPass = trimmed
			break
		}
	}
	if recoveryPass == "" {
		t.Fatalf("failed to parse generated recovery passphrase from:\n%s", out)
	}

	code, _, errOut = run("setup", "--init-encryption", "--storage-dir", filepath.Join(homeDir, "backups"))
	if code == 0 {
		t.Fatal("expected second setup --init-encryption to fail when already initialized")
	}
	if !strings.Contains(errOut, "already initialized") {
		t.Fatalf("unexpected error on duplicate --init-encryption: %s", errOut)
	}

	otherStorage := filepath.Join(t.TempDir(), "other-backups")
	code, _, errOut = run("setup", "--device", "fw-other", "--host", host, "--auth-type", "token", "--token", "valid-token", "--storage-dir", otherStorage)
	if code == 0 {
		t.Fatal("expected setup with different --storage-dir to fail once configured")
	}
	if !strings.Contains(errOut, "already configured to use storage directory") {
		t.Fatalf("unexpected error when switching storage-dir: %s", errOut)
	}

	code, out, errOut = run("status")
	if code != 0 {
		t.Fatalf("status failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "initialized (pbkdf2-sha256") || !strings.Contains(out, "Vault key:     present") {
		t.Fatalf("unexpected status output:\n%s", out)
	}

	rawCfg, err := os.ReadFile(filepath.Join(homeDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), "valid-token") {
		t.Fatal("secret token leaked into config.json")
	}

	code, out, errOut = run("setup", "--device", "fw-pw", "--host", host, "--port", port, "--auth-type", "password", "--username", "admin", "--password", "pass123", "--insecure")
	if code != 0 {
		t.Fatalf("setup fw-pw failed (%d): %s\n%s", code, out, errOut)
	}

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

	savedKEK, _ := store.GetVaultKEK()
	_ = store.DeleteVaultKEK()
	code, _, errOut = run("backup")
	if code == 0 {
		t.Fatal("expected backup to fail when vault KEK is missing")
	}
	if !strings.Contains(errOut, "vault encryption key") {
		t.Fatalf("unexpected error when KEK missing: %s", errOut)
	}
	_ = store.SetVaultKEK(savedKEK)

	code, out, errOut = run("backup")
	if code != 0 {
		t.Fatalf("backup (all default) failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "fw-tok") || !strings.Contains(out, "fw-pw") || !strings.Contains(out, "[SAVED]") {
		t.Fatalf("expected [SAVED] for both devices, got: %s", out)
	}
	if !strings.Contains(out, "-v7.4.3.conf.enc") || !strings.Contains(out, "ver=v7.4.3") {
		t.Fatalf("expected firmware version in filename and log, got: %s", out)
	}
	mu.Lock()
	if !loggedOut {
		mu.Unlock()
		t.Fatal("expected password session to call /logout")
	}
	mu.Unlock()

	snapFiles, err := filepath.Glob(filepath.Join(loadedCfg.StorageDir, "fw-tok", "snapshots", "*.conf.enc"))
	if err != nil || len(snapFiles) != 1 {
		t.Fatalf("expected 1 encrypted snapshot file, got %v (err=%v)", snapFiles, err)
	}
	encBytes, err := os.ReadFile(snapFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encBytes), "config system global") {
		t.Fatal("snapshot on disk is not encrypted")
	}

	code, out, errOut = run("backup", "fw-tok")
	if code != 0 {
		t.Fatalf("second backup failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "[UNCHANGED]") {
		t.Fatalf("expected [UNCHANGED], got: %s", out)
	}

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
	if !strings.Contains(out, "fw-test") || !strings.Contains(out, "FGVM00000001") || !strings.Contains(out, "v7.4.3") {
		t.Fatalf("expected hostname/serial/version in list output, got:\n%s", out)
	}

	csvPath := filepath.Join(t.TempDir(), "inventory.csv")
	code, out, errOut = run("list", "export", "--out", csvPath)
	if code != 0 {
		t.Fatalf("list export failed (%d): %s\n%s", code, out, errOut)
	}
	csvBytes, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	csvStr := string(csvBytes)
	if !strings.Contains(csvStr, "device,host,hostname,serial,version") || !strings.Contains(csvStr, "FGVM00000001") {
		t.Fatalf("unexpected CSV export:\n%s", csvStr)
	}

	code, out, errOut = run("history", "fw-tok", "--diff-latest")
	if code != 0 {
		t.Fatalf("history --diff-latest failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, `-     set hostname "fw-test"`) || !strings.Contains(out, `+     set hostname "fw-test-updated"`) || !strings.Contains(out, "v7.4.3") {
		t.Fatalf("unexpected diff output:\n%s", out)
	}

	origWD, _ := os.Getwd()
	exportDir := t.TempDir()
	_ = os.Chdir(exportDir)
	code, out, errOut = run("export", "fw-tok", "--rev", "1")
	_ = os.Chdir(origWD)
	if code != 0 {
		t.Fatalf("export default filename failed (%d): %s\n%s", code, out, errOut)
	}
	expectedDefaultExport := filepath.Join(exportDir, "fw-tok-rev1-v7.4.3.conf")
	expData, err := os.ReadFile(expectedDefaultExport)
	if err != nil {
		t.Fatalf("expected default export file %s: %v", expectedDefaultExport, err)
	}
	if !strings.Contains(string(expData), `set hostname "fw-test"`) {
		t.Fatalf("unexpected exported content: %s", string(expData))
	}

	_ = store.DeleteVaultKEK()
	code, out, errOut = run("decrypt", "fw-tok", "--rev", "2", "--out", "-")
	if code != 0 {
		t.Fatalf("decrypt via recovery prompt failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, `set hostname "fw-test-updated"`) {
		t.Fatalf("unexpected decrypted stdout: %s", out)
	}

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

	newServerHome := t.TempDir()
	newServerStore := newMemSecrets()
	runNewServer := func(args ...string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		app := &App{
			HomeDir: newServerHome,
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			Secrets: newServerStore,
			PromptSecret: func(prompt string) (string, error) {
				if strings.Contains(prompt, "Recovery passphrase") {
					return recoveryPass, nil
				}
				if strings.Contains(prompt, "API token") {
					return "valid-token", nil
				}
				return "", nil
			},
			Version: "test",
		}
		return app.Run(args), outBuf.String(), errBuf.String()
	}

	code, out, errOut = runNewServer("migrate", "--from", homeDir)
	if code != 0 {
		t.Fatalf("migrate failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Restored vault encryption key") || !strings.Contains(out, "1 ready, 0 skipped") {
		t.Fatalf("unexpected migrate output:\n%s", out)
	}

	code, out, errOut = runNewServer("export", "fw-tok", "--rev", "1", "--out", "-")
	if code != 0 {
		t.Fatalf("export after migrate failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, `set hostname "fw-test"`) {
		t.Fatalf("unexpected exported content after migrate: %s", out)
	}

	code, out, errOut = runNewServer("backup", "fw-tok")
	if code != 0 {
		t.Fatalf("backup after migrate failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "[UNCHANGED]") {
		t.Fatalf("expected [UNCHANGED] after migrate backup, got: %s", out)
	}

	srv.Close()
	code, _, _ = runNewServer("backup", "fw-tok")
	if code == 0 {
		t.Fatal("expected backup to fail when device is unreachable")
	}
	code, out, errOut = runNewServer("list")
	if code != 0 {
		t.Fatalf("list after unreachable backup failed (%d): %s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "FGVM00000001") || !strings.Contains(out, "error") {
		t.Fatalf("expected preserved serial and error status in list after unreachable backup, got:\n%s", out)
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
