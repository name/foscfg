package lock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var ErrBusy = errors.New("another foscfg command is running")

const pollInterval = 200 * time.Millisecond

func Acquire(dir string, wait time.Duration, onWait func()) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	path := filepath.Join(dir, "foscfg.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	deadline := time.Now().Add(wait)
	notified := false
	for {
		locked, lockErr := tryLock(f)
		if lockErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, lockErr)
		}
		if locked {
			return func() { _ = f.Close() }, nil
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w (waited %s for %s)", ErrBusy, wait, path)
		}
		if !notified && onWait != nil {
			onWait()
			notified = true
		}
		time.Sleep(pollInterval)
	}
}
