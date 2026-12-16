//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

var (
	modKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx         = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx       = modKernel32.NewProc("UnlockFileEx")
	procOpenProcess        = modKernel32.NewProc("OpenProcess")
	procGetExitCodeProcess = modKernel32.NewProc("GetExitCodeProcess")
	procCloseHandle        = modKernel32.NewProc("CloseHandle")
)

const (
	lockfileFailImmediately        = 0x00000001
	lockfileExclusiveLock          = 0x00000002
	errorAccessDenied              = syscall.Errno(5)
	errorSharingViolation          = syscall.Errno(32)
	errorLockViolation             = syscall.Errno(33)
	processQueryLimitedInformation = 0x1000
	stillActive                    = 259
)

// DaemonLock holds an exclusive Windows byte-range lock on <data-dir>/daemon.lock.
type DaemonLock struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	released bool
}

// AcquireDaemonLock creates parent directories (0700), opens lockPath (0600, non-inheritable),
// and acquires a non-blocking exclusive LockFileEx lock. Returns ErrDaemonAlreadyRunning if held.
func AcquireDaemonLock(lockPath string) (*DaemonLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(lockPath), err)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, errorSharingViolation) || errors.Is(err, errorLockViolation) {
			return nil, ErrDaemonAlreadyRunning
		}
		return nil, fmt.Errorf("open lock %s: %w", lockPath, err)
	}

	if err := lockFileEx(f.Fd()); err != nil {
		_ = f.Close()
		if errors.Is(err, errorLockViolation) || errors.Is(err, errorSharingViolation) {
			return nil, ErrDaemonAlreadyRunning
		}
		return nil, fmt.Errorf("LockFileEx %s: %w", lockPath, err)
	}

	return &DaemonLock{
		f:    f,
		path: lockPath,
	}, nil
}

// Release unlocks the byte-range lock and closes the handle.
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
	unlockErr := unlockFileEx(l.f.Fd())
	closeErr := l.f.Close()
	l.f = nil
	return errors.Join(unlockErr, closeErr)
}

// IsLockHeld reports whether lockPath currently has an exclusive lock held.
func IsLockHeld(lockPath string) bool {
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return errors.Is(err, errorSharingViolation) || errors.Is(err, errorLockViolation)
	}
	defer func() { _ = f.Close() }()

	if err := lockFileEx(f.Fd()); err != nil {
		return errors.Is(err, errorLockViolation) || errors.Is(err, errorSharingViolation)
	}
	_ = unlockFileEx(f.Fd())
	return false
}

func lockFileEx(fd uintptr) error {
	var ol syscall.Overlapped
	r1, _, err := procLockFileEx.Call(
		fd,
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		return err
	}
	return nil
}

func unlockFileEx(fd uintptr) error {
	var ol syscall.Overlapped
	r1, _, err := procUnlockFileEx.Call(
		fd,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		return err
	}
	return nil
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, err := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(uint32(pid)))
	if h == 0 {
		return errors.Is(err, errorAccessDenied)
	}
	defer func() { _, _, _ = procCloseHandle.Call(h) }()

	var exitCode uint32
	r1, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	return r1 != 0 && exitCode == stillActive
}
