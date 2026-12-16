//go:build unix

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// DaemonLock holds an exclusive advisory flock on <data-dir>/daemon.lock.
type DaemonLock struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	released bool
}

// AcquireDaemonLock creates parent directories (0700), opens lockPath (0600, O_CLOEXEC),
// and acquires a non-blocking exclusive flock. Returns ErrDaemonAlreadyRunning if held.
func AcquireDaemonLock(lockPath string) (*DaemonLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(lockPath), err)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
	}
	syscall.CloseOnExec(int(f.Fd()))

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrDaemonAlreadyRunning
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}

	return &DaemonLock{
		f:    f,
		path: lockPath,
	}, nil
}

// Release unlocks and closes the lock file descriptor without unlinking lockPath.
// Unlinking on Unix would break mutual exclusion for concurrent acquirers on the old inode.
func (l *DaemonLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.f == nil {
		return nil
	}
	l.released = true
	unlockErr := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	closeErr := l.f.Close()
	l.f = nil
	return errors.Join(unlockErr, closeErr)
}

// IsLockHeld reports whether lockPath currently has an exclusive flock held.
func IsLockHeld(lockPath string) bool {
	f, err := os.OpenFile(lockPath, os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	syscall.CloseOnExec(int(f.Fd()))
	defer func() { _ = f.Close() }()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
