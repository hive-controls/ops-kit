package filelock

import (
	"errors"
	"path/filepath"
	"testing"
)

// A held lock refuses a second holder, in this process too, and is free again after Release.
func TestTryLockExcludesAndReleases(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	if IsHeld(p) {
		t.Fatal("held before any lock")
	}
	l, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if !IsHeld(p) {
		t.Fatal("not reported held")
	}
	if _, err := TryLock(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("second TryLock: %v, want ErrLocked", err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
	l2, err := TryLock(p)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	_ = l2.Release()
}
