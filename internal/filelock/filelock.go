// Package filelock is an exclusive lock on a file that the operating system drops when the process ends (flock on
// unix, LockFileEx on Windows), so a crash never leaves it held. A lock belongs to one open file: two TryLock calls
// on the same path exclude each other in one process as well as across processes. The lock file is never removed:
// removing it on unix would let a second holder lock a new file while the first still holds the old one.
package filelock

import (
	"errors"
	"os"
	"sync"
)

// ErrLocked is returned by TryLock when another holder has the lock.
var ErrLocked = errors.New("the lock is held by another process")

// Lock is a held lock. Release it once; a second Release does nothing.
type Lock struct {
	mu       sync.Mutex
	f        *os.File
	released bool
}

// TryLock opens path (created 0600 when absent; its folder must exist) and takes the lock without waiting. It
// returns ErrLocked when another holder has it.
func TryLock(path string) (*Lock, error) {
	f, err := openLockFile(path, true)
	if err != nil {
		if isLockedErr(err) {
			return nil, ErrLocked
		}
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		if isLockedErr(err) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Release unlocks and closes the lock file. It does not remove the file.
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.f == nil {
		return nil
	}
	l.released = true
	unlockErr := unlockFile(l.f)
	closeErr := l.f.Close()
	l.f = nil
	return errors.Join(unlockErr, closeErr)
}

// IsHeld reports whether some holder has the lock on path now. A missing file is not held.
func IsHeld(path string) bool {
	f, err := openLockFile(path, false)
	if err != nil {
		return isLockedErr(err)
	}
	defer func() { _ = f.Close() }()
	if err := lockFile(f); err != nil {
		return isLockedErr(err)
	}
	_ = unlockFile(f)
	return false
}
