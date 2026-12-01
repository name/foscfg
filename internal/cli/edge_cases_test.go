package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/lock"
	"foscfg/internal/storage"
)

func newEdgeApp(home string, store *memSecrets, prompt func(string) (string, error)) (*App, *bytes.Buffer, *bytes.Buffer) {
	var out, errBuf bytes.Buffer
	if prompt == nil {
		prompt = func(string) (string, error) { return "", nil }
	}
	return &App{
		HomeDir:      home,
		Stdout:       &out,
		Stderr:       &errBuf,
		Secrets:      store,
		PromptSecret: prompt,
		Version:      "test",
		LockWait:     300 * time.Millisecond,
	}, &out, &errBuf
}

func fakeFortiGate(t *testing.T, backupBody string) (host, port string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/monitor/system/status":
			_, _ = w.Write([]byte(`{"version":"v7.4.3","serial":"FGVM00000001","results":{"hostname":"fw-test"}}`))
		case "/api/v2/monitor/system/config/backup":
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
	return u.Hostname(), u.Port()
}

func TestSetupRefusesToReinitializeWhenVaultKeyMissing(t *testing.T) {
	home := t.TempDir()
	store := newMemSecrets()
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", "10.0.0.1", "--auth-type", "token", "--token", "t", "--recovery-passphrase", "OLD-PASS"}); code != 0 {
		t.Fatalf("initial setup failed: %s%s", out, errOut)
	}
	before, err := config.Load(home)
	if err != nil {
		t.Fatal(err)
	}

	_ = store.DeleteVaultKEK()
	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw2", "--host", "10.0.0.2", "--auth-type", "token", "--token", "t"}); code == 0 {
		t.Fatalf("expected setup to fail without vault key, got success: %s", out)
	}
	if !strings.Contains(errOut.String(), "foscfg migrate") {
		t.Fatalf("expected migrate hint, got: %s", errOut)
	}
	if strings.Contains(out.String(), "Recovery passphrase") {
		t.Fatalf("setup must not generate a new recovery passphrase: %s", out)
	}
	if _, err := store.GetVaultKEK(); err == nil {
		t.Fatal("setup must not write a new vault key")
	}
	after, err := config.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	if after.Encryption != before.Encryption {
		t.Fatal("encryption metadata was overwritten")
	}
	if _, err := loadVaultKEK(after, store, "OLD-PASS"); err != nil {
		t.Fatalf("old recovery passphrase no longer unlocks the vault: %v", err)
	}
	if _, ok := after.FindDevice("fw2"); ok {
		t.Fatal("device should not be saved when setup aborts")
	}
}

func TestBackupRejectsNonConfigResponse(t *testing.T) {
	host, port := fakeFortiGate(t, "<html><body>Please log in</body></html>")
	home := t.TempDir()
	store := newMemSecrets()
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", host, "--port", port, "--auth-type", "token", "--token", "valid-token", "--insecure"}); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"backup", "fw1", "--no-notify"}); code == 0 {
		t.Fatalf("expected backup to fail on non-config body: %s", out)
	}
	if !strings.Contains(errOut.String(), "not a FortiOS configuration backup") {
		t.Fatalf("unexpected error output: %s", errOut)
	}
	cfg, _ := config.Load(home)
	idx, err := storage.LoadIndex(cfg.StorageDir, "fw1")
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Snapshots) != 0 {
		t.Fatalf("expected no snapshots, got %d", len(idx.Snapshots))
	}
}

func TestBackupAcceptsConfigWithLeadingBOM(t *testing.T) {
	host, port := fakeFortiGate(t, "\ufeff#config-version=FGVM64-7.4.3\nconfig system global\nend\n")
	home := t.TempDir()
	store := newMemSecrets()
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", host, "--port", port, "--auth-type", "token", "--token", "valid-token", "--insecure"}); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"backup", "fw1", "--no-notify"}); code != 0 {
		t.Fatalf("backup failed: %s%s", out, errOut)
	}
}

func TestMutatingCommandsWaitForLock(t *testing.T) {
	home := t.TempDir()
	store := newMemSecrets()
	release, err := lock.Acquire(home, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	for _, args := range [][]string{
		{"setup", "--device", "fw1", "--host", "10.0.0.1", "--auth-type", "token", "--token", "t"},
		{"backup", "--no-notify"},
		{"notify", "teams", "--url", "https://example.webhook.office.com/x"},
	} {
		app, _, errOut := newEdgeApp(home, store, nil)
		if code := app.Run(args); code == 0 {
			t.Fatalf("%s: expected failure while lock is held", args[0])
		}
		if !strings.Contains(errOut.String(), "another foscfg command is running") {
			t.Fatalf("%s: unexpected error output: %s", args[0], errOut)
		}
	}
	if cfg, _ := config.Load(home); len(cfg.Devices) != 0 {
		t.Fatal("setup must not write config while another command holds the lock")
	}

	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"list"}); code != 0 {
		t.Fatalf("read-only list should not need the lock: %s%s", out, errOut)
	}
}

func TestSetupRejectsWindowsUnsafeNamesButCanRemoveLegacyOnes(t *testing.T) {
	home := t.TempDir()
	store := newMemSecrets()
	for _, name := range []string{"con", "fw."} {
		app, _, errOut := newEdgeApp(home, store, nil)
		if code := app.Run([]string{"setup", "--device", name, "--host", "10.0.0.1", "--auth-type", "token", "--token", "t"}); code == 0 {
			t.Fatalf("expected %q to be rejected", name)
		}
		if !strings.Contains(errOut.String(), "invalid device name") {
			t.Fatalf("unexpected error for %q: %s", name, errOut)
		}
	}

	cfg, _ := config.Load(home)
	cfg.UpsertDevice(config.Device{Name: "nul", Host: "10.0.0.9", AuthType: config.AuthTypeToken})
	if err := config.Save(home, cfg); err != nil {
		t.Fatal(err)
	}
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "nul", "--remove"}); code != 0 {
		t.Fatalf("expected legacy device removal to succeed: %s%s", out, errOut)
	}
	if cfg, _ := config.Load(home); len(cfg.Devices) != 0 {
		t.Fatal("legacy device was not removed")
	}
}

func TestSetupPromptsForTokenThroughAppPrompt(t *testing.T) {
	home := t.TempDir()
	store := newMemSecrets()
	var prompts []string
	app, out, errOut := newEdgeApp(home, store, func(p string) (string, error) {
		prompts = append(prompts, p)
		return "prompted-token", nil
	})
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", "10.0.0.1", "--auth-type", "token"}); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	if tok, _ := store.GetToken("fw1"); tok != "prompted-token" {
		t.Fatalf("expected token from App.PromptSecret, got %q (prompts=%v)", tok, prompts)
	}
}
