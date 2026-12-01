package cli

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/crypto"
	"foscfg/internal/storage"
)

func setupWithSnapshots(t *testing.T, ages []time.Duration) (string, *memSecrets, []byte) {
	t.Helper()
	home := t.TempDir()
	store := newMemSecrets()
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", "10.0.0.1", "--auth-type", "token", "--token", "t", "--recovery-passphrase", "OLD-PASS"}); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	cfg, _ := config.Load(home)
	kb, _ := store.GetVaultKEK()
	kek, _ := base64.StdEncoding.DecodeString(kb)
	for i := range ages {
		if _, _, err := storage.SaveSnapshot(cfg.StorageDir, "fw1", []byte("#config-version=x\nrev "+string(rune('a'+i))+"\n"), kek, "", "", "", true); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond)
	}
	if len(ages) > 0 {
		idx, _ := storage.LoadIndex(cfg.StorageDir, "fw1")
		now := time.Now()
		for i, age := range ages {
			idx.Snapshots[i].Timestamp = now.Add(-age).UTC().Format(time.RFC3339)
		}
		data, _ := json.MarshalIndent(idx, "", "  ")
		if err := os.WriteFile(storage.IndexPath(cfg.StorageDir, "fw1"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home, store, kek
}

func TestRetentionCommandConfiguresAndPrunes(t *testing.T) {
	day := 24 * time.Hour
	home, store, _ := setupWithSnapshots(t, []time.Duration{400 * day, 10 * day, 0})

	app, out, _ := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"retention"}); code != 0 || !strings.Contains(out.String(), "last 90 days") || !strings.Contains(out.String(), "12 months") {
		t.Fatalf("unexpected default policy output: %s", out)
	}

	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"retention", "--keep-daily", "0"}); code == 0 {
		t.Fatalf("expected zero to be rejected: %s%s", out, errOut)
	}

	app, out, _ = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"retention", "--dry-run"}); code != 0 || !strings.Contains(out.String(), "[WOULD PRUNE] fw1  1 snapshot(s): rev 1") {
		t.Fatalf("unexpected dry run output: %s", out)
	}
	cfg, _ := config.Load(home)
	if idx, _ := storage.LoadIndex(cfg.StorageDir, "fw1"); len(idx.Snapshots) != 3 {
		t.Fatal("dry run must not delete")
	}

	app, out, _ = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"retention", "--disable"}); code != 0 || !strings.Contains(out.String(), "disabled") {
		t.Fatalf("disable failed: %s", out)
	}
	app, _, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"retention", "--prune"}); code == 0 || !strings.Contains(errOut.String(), "retention is disabled") {
		t.Fatalf("expected prune to refuse while disabled: %s", errOut)
	}

	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"retention", "--enable", "--keep-daily", "30", "--keep-monthly", "6", "--prune"}); code != 0 {
		t.Fatalf("prune failed: %s%s", out, errOut)
	}
	if !strings.Contains(out.String(), "Removed 1 snapshot(s)") {
		t.Fatalf("unexpected prune output: %s", out)
	}
	cfg, _ = config.Load(home)
	if cfg.Retention.KeepDaily != 30 || cfg.Retention.KeepMonthly != 6 || cfg.Retention.Disabled {
		t.Fatalf("unexpected saved retention: %+v", cfg.Retention)
	}
	idx, _ := storage.LoadIndex(cfg.StorageDir, "fw1")
	if len(idx.Snapshots) != 2 || idx.Snapshots[0].Revision != 2 {
		t.Fatalf("unexpected snapshots after prune: %+v", idx.Snapshots)
	}

	app, out, _ = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"status"}); code != 0 || !strings.Contains(out.String(), "Retention:     enabled - keep every snapshot from the last 30 days") {
		t.Fatalf("status missing retention line: %s", out)
	}
}

func TestBackupAppliesRetention(t *testing.T) {
	host, port := fakeFortiGate(t, "#config-version=FGVM64-7.4.3\nconfig system global\nend\n")
	day := 24 * time.Hour
	home, store, _ := setupWithSnapshots(t, []time.Duration{500 * day, 2 * day})
	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--device", "fw1", "--host", host, "--port", port, "--auth-type", "token", "--token", "valid-token", "--insecure"}); code != 0 {
		t.Fatalf("setup failed: %s%s", out, errOut)
	}
	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"backup", "fw1", "--no-notify"}); code != 0 {
		t.Fatalf("backup failed: %s%s", out, errOut)
	}
	if !strings.Contains(out.String(), "[PRUNED]    fw1  removed 1 snapshot(s): rev 1") {
		t.Fatalf("expected prune output, got: %s", out)
	}
	cfg, _ := config.Load(home)
	idx, _ := storage.LoadIndex(cfg.StorageDir, "fw1")
	if len(idx.Snapshots) != 2 || idx.Snapshots[len(idx.Snapshots)-1].Revision != 3 {
		t.Fatalf("unexpected snapshots: %+v", idx.Snapshots)
	}
}

func TestRotateRecoveryPassphrase(t *testing.T) {
	home, store, kek := setupWithSnapshots(t, []time.Duration{0})
	before, _ := config.Load(home)

	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--rotate-recovery"}); code != 0 {
		t.Fatalf("rotate failed: %s%s", out, errOut)
	}
	var newPass string
	for _, line := range strings.Split(out.String(), "\n") {
		if l := strings.TrimSpace(line); strings.Count(l, "-") == 5 && len(l) == 29 {
			newPass = l
		}
	}
	if newPass == "" {
		t.Fatalf("expected a generated passphrase in output: %s", out)
	}

	after, _ := config.Load(home)
	if after.Encryption.InitializedAt != before.Encryption.InitializedAt || after.Encryption.RecoveryRotatedAt == "" {
		t.Fatalf("unexpected encryption metadata: %+v", after.Encryption)
	}
	if after.Encryption.RecoverySalt == before.Encryption.RecoverySalt {
		t.Fatal("expected a fresh salt")
	}
	if _, err := loadVaultKEK(after, store, "OLD-PASS"); err == nil {
		t.Fatal("old passphrase must stop working")
	}
	recovered, err := loadVaultKEK(after, store, newPass)
	if err != nil || string(recovered) != string(kek) {
		t.Fatalf("new passphrase must unlock the same vault key: %v", err)
	}
	if kb, _ := store.GetVaultKEK(); kb != base64.StdEncoding.EncodeToString(kek) {
		t.Fatal("vault key in credential store must not change")
	}

	_ = store.DeleteVaultKEK()
	app, out, errOut = newEdgeApp(home, store, func(string) (string, error) { return newPass, nil })
	if code := app.Run([]string{"export", "fw1", "--out", "-"}); code != 0 || !strings.Contains(out.String(), "#config-version=x") {
		t.Fatalf("export with rotated passphrase failed: %s%s", out, errOut)
	}

	app, out, errOut = newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--rotate-recovery", "--recovery-passphrase", "CUSTOM"}); code == 0 {
		t.Fatalf("expected rotation to fail without the vault key: %s", out)
	}
	if !strings.Contains(errOut.String(), "foscfg migrate") {
		t.Fatalf("expected migrate hint: %s", errOut)
	}
	if unchanged, _ := config.Load(home); unchanged.Encryption != after.Encryption {
		t.Fatal("failed rotation must not modify config")
	}
}

func TestRotateRecoveryRefusesMismatchedVaultKey(t *testing.T) {
	home, store, _ := setupWithSnapshots(t, []time.Duration{0})
	other, _ := crypto.GenerateRandomBytes(crypto.KeySize)
	_ = store.SetVaultKEK(base64.StdEncoding.EncodeToString(other))
	before, _ := config.Load(home)

	app, out, errOut := newEdgeApp(home, store, nil)
	if code := app.Run([]string{"setup", "--rotate-recovery", "--recovery-passphrase", "CUSTOM"}); code == 0 {
		t.Fatalf("expected refusal with mismatched key: %s", out)
	}
	if !strings.Contains(errOut.String(), "cannot unlock fw1 rev 1") {
		t.Fatalf("unexpected error: %s", errOut)
	}
	if after, _ := config.Load(home); after.Encryption != before.Encryption {
		t.Fatal("config must be unchanged")
	}
	if _, err := loadVaultKEK(before, store, "OLD-PASS"); err != nil {
		t.Fatalf("old passphrase should still work: %v", err)
	}
}
