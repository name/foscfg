package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"foscfg/internal/config"
	"foscfg/internal/storage"
)

type backupRequest struct {
	method string
	query  url.Values
	body   map[string]string
	csrf   string
}

type fakeBackupServer struct {
	mu       sync.Mutex
	requests []backupRequest
}

func (f *fakeBackupServer) backups() []backupRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]backupRequest(nil), f.requests...)
}

func newVersionedFortiGate(t *testing.T, postOnly bool, backupBody string) (*fakeBackupServer, string, string) {
	t.Helper()
	f := &fakeBackupServer{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logincheck":
			_ = r.ParseForm()
			if r.FormValue("username") == "admin" && r.FormValue("secretkey") == "pass123" {
				http.SetCookie(w, &http.Cookie{Name: "APSCOOKIE_1", Value: "session-ok", Path: "/"})
				w.Header().Add("Set-Cookie", `ccsrftoken_4433="CSRF-123"; Path=/`)
				_, _ = w.Write([]byte("1"))
				return
			}
			_, _ = w.Write([]byte("0"))
		case "/logout":
			w.WriteHeader(http.StatusOK)
		case "/api/v2/monitor/system/status":
			if !isAuthorized(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"version":"v7.6.1","serial":"FGVM00000001","results":{"hostname":"fw-test"}}`))
		case "/api/v2/monitor/system/config/backup":
			rec := backupRequest{method: r.Method, query: r.URL.Query(), csrf: r.Header.Get("X-CSRFTOKEN")}
			if r.Method == http.MethodPost {
				_ = json.NewDecoder(r.Body).Decode(&rec.body)
			}
			f.mu.Lock()
			f.requests = append(f.requests, rec)
			f.mu.Unlock()
			if !isAuthorized(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			wantMethod := http.MethodGet
			if postOnly {
				wantMethod = http.MethodPost
			}
			if r.Method != wantMethod {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if r.Method == http.MethodPost {
				if _, err := r.Cookie("APSCOOKIE_1"); err == nil && rec.csrf != "CSRF-123" {
					http.Error(w, "csrf", http.StatusForbidden)
					return
				}
			}
			_, _ = w.Write([]byte(backupBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return f, u.Hostname(), u.Port()
}

const testConfigBody = "#config-version=FGVM64-7.6.1\nconfig system global\nend\n"

func setupAndBackup(t *testing.T, host, port string, setupArgs ...string) (int, string, string, string) {
	t.Helper()
	home := t.TempDir()
	store := newMemSecrets()
	app, out, errOut := newEdgeApp(home, store, nil)
	args := append([]string{"setup", "--device", "fw1", "--host", host, "--port", port, "--insecure"}, setupArgs...)
	if code := app.Run(args); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	app, out, errOut = newEdgeApp(home, store, nil)
	code := app.Run([]string{"backup", "fw1", "--no-notify"})
	return code, out.String(), errOut.String(), home
}

func snapshotCount(t *testing.T, home string) int {
	t.Helper()
	cfg, err := config.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := storage.LoadIndex(cfg.StorageDir, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	return len(idx.Snapshots)
}

func TestBackupUsesGETOnFortiOS74(t *testing.T) {
	f, host, port := newVersionedFortiGate(t, false, testConfigBody)
	code, out, errOut, home := setupAndBackup(t, host, port, "--auth-type", "token", "--token", "valid-token")
	if code != 0 {
		t.Fatalf("backup failed: %s%s", out, errOut)
	}
	reqs := f.backups()
	if len(reqs) != 1 || reqs[0].method != http.MethodGet {
		t.Fatalf("expected a single GET, got %+v", reqs)
	}
	if reqs[0].query.Get("scope") != "global" {
		t.Fatalf("unexpected query: %v", reqs[0].query)
	}
	if n := snapshotCount(t, home); n != 1 {
		t.Fatalf("expected 1 snapshot, got %d", n)
	}
}

func TestBackupFallsBackToPOSTOnFortiOS76Token(t *testing.T) {
	f, host, port := newVersionedFortiGate(t, true, testConfigBody)
	code, out, errOut, home := setupAndBackup(t, host, port, "--auth-type", "token", "--token", "valid-token", "--scope", "vdom", "--vdom", "root")
	if code != 0 {
		t.Fatalf("backup failed: %s%s", out, errOut)
	}
	reqs := f.backups()
	if len(reqs) != 2 || reqs[0].method != http.MethodGet || reqs[1].method != http.MethodPost {
		t.Fatalf("expected GET then POST, got %+v", reqs)
	}
	post := reqs[1]
	if post.query.Get("scope") != "vdom" || post.query.Get("vdom") != "root" {
		t.Fatalf("POST query missing scope/vdom: %v", post.query)
	}
	if post.body["scope"] != "vdom" || post.body["vdom"] != "root" {
		t.Fatalf("POST body missing scope/vdom: %v", post.body)
	}
	if n := snapshotCount(t, home); n != 1 {
		t.Fatalf("expected 1 snapshot, got %d", n)
	}
}

func TestBackupPOSTSendsCSRFTokenForSessionAuth(t *testing.T) {
	f, host, port := newVersionedFortiGate(t, true, testConfigBody)
	code, out, errOut, home := setupAndBackup(t, host, port, "--auth-type", "password", "--username", "admin", "--password", "pass123")
	if code != 0 {
		t.Fatalf("backup failed: %s%s", out, errOut)
	}
	reqs := f.backups()
	if len(reqs) != 2 || reqs[1].method != http.MethodPost {
		t.Fatalf("expected GET then POST, got %+v", reqs)
	}
	if reqs[0].csrf != "" {
		t.Fatalf("GET should not carry a CSRF token, got %q", reqs[0].csrf)
	}
	if reqs[1].csrf != "CSRF-123" {
		t.Fatalf("expected unquoted CSRF token on POST, got %q", reqs[1].csrf)
	}
	if reqs[1].body["scope"] != "global" {
		t.Fatalf("POST body missing scope: %v", reqs[1].body)
	}
	if n := snapshotCount(t, home); n != 1 {
		t.Fatalf("expected 1 snapshot, got %d", n)
	}
}

func TestBackupPOSTRejectsNonConfigResponse(t *testing.T) {
	f, host, port := newVersionedFortiGate(t, true, "<html><body>Please log in</body></html>")
	code, out, errOut, home := setupAndBackup(t, host, port, "--auth-type", "token", "--token", "valid-token")
	if code == 0 {
		t.Fatalf("expected backup to fail on non-config body: %s", out)
	}
	if !strings.Contains(errOut, "not a FortiOS configuration backup") {
		t.Fatalf("unexpected error output: %s", errOut)
	}
	if reqs := f.backups(); len(reqs) != 2 || reqs[1].method != http.MethodPost {
		t.Fatalf("expected GET then POST, got %+v", reqs)
	}
	if n := snapshotCount(t, home); n != 0 {
		t.Fatalf("expected no snapshots, got %d", n)
	}
}

func TestBackupPOSTDeniedReportsPermissions(t *testing.T) {
	_, host, port := newVersionedFortiGate(t, true, testConfigBody)
	home := t.TempDir()
	store := newMemSecrets()
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", host, "--port", port, "--insecure", "--auth-type", "token", "--token", "valid-token"}); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	_ = store.SetToken("fw1", "wrong-token")
	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"backup", "fw1", "--no-notify"}); code == 0 {
		t.Fatalf("expected backup to fail: %s", out)
	}
	if !strings.Contains(errOut.String(), "backup denied (HTTP 401)") {
		t.Fatalf("unexpected error output: %s", errOut)
	}
}
