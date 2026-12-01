package lock

import (
	"errors"
	"testing"
	"time"
)

func TestAcquireExcludesSecondHolder(t *testing.T) {
	dir := t.TempDir()
	release, err := Acquire(dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	waited := false
	if _, err := Acquire(dir, 300*time.Millisecond, func() { waited = true }); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy while held, got %v", err)
	}
	if !waited {
		t.Fatal("expected onWait to be called")
	}
	release()
	release2, err := Acquire(dir, 0, nil)
	if err != nil {
		t.Fatalf("expected lock after release, got %v", err)
	}
	release2()
}
