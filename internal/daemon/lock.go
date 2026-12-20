package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hive-controls/ops-kit/internal/filelock"
)

// DaemonLock holds the exclusive lock on <data-dir>/daemon.lock (internal/filelock: flock on unix, LockFileEx on
// Windows; the operating system drops it when the process ends).
type DaemonLock struct {
	l *filelock.Lock
}

// AcquireDaemonLock creates parent directories (0700), opens lockPath (0600, not inherited by children) and takes
// the lock without waiting. Returns ErrDaemonAlreadyRunning if held.
func AcquireDaemonLock(lockPath string) (*DaemonLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(lockPath), err)
	}
	l, err := filelock.TryLock(lockPath)
	if errors.Is(err, filelock.ErrLocked) {
		return nil, ErrDaemonAlreadyRunning
	}
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}
	return &DaemonLock{l: l}, nil
}

// Release unlocks and closes the lock file without removing lockPath (removing it on unix would break mutual
// exclusion for concurrent acquirers on the old inode).
func (l *DaemonLock) Release() error {
	if l == nil {
		return nil
	}
	return l.l.Release()
}

// IsLockHeld reports whether lockPath currently has an exclusive lock held.
func IsLockHeld(lockPath string) bool { return filelock.IsHeld(lockPath) }
