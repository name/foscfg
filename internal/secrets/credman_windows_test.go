//go:build windows

package secrets

import (
	"errors"
	"testing"
)

func TestWindowsCredStoreRoundTrip(t *testing.T) {
	store := NewWindowsCredStore()
	dev := "foscfg-unit-test-device"
	t.Cleanup(func() {
		_ = store.DeleteAll(dev)
	})

	if err := store.SetToken(dev, "tok-secret-123"); err != nil {
		t.Fatalf("SetToken failed: %v", err)
	}
	gotTok, err := store.GetToken(dev)
	if err != nil {
		t.Fatalf("GetToken failed: %v", err)
	}
	if gotTok != "tok-secret-123" {
		t.Fatalf("GetToken = %q, want %q", gotTok, "tok-secret-123")
	}

	if err := store.SetPassword(dev, "readonly-admin", "p@ssw0rd!"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	u, p, err := store.GetPassword(dev)
	if err != nil {
		t.Fatalf("GetPassword failed: %v", err)
	}
	if u != "readonly-admin" || p != "p@ssw0rd!" {
		t.Fatalf("GetPassword = (%q, %q), want (%q, %q)", u, p, "readonly-admin", "p@ssw0rd!")
	}

	if err := store.DeleteAll(dev); err != nil {
		t.Fatalf("DeleteAll failed: %v", err)
	}
	if _, err := store.GetToken(dev); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteAll, got %v", err)
	}
	if _, _, err := store.GetPassword(dev); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteAll, got %v", err)
	}
}
