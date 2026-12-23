package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hive-controls/ops-kit/internal/filelock"
)

// DaemonLock holds the exclusive lock on <data-dir>/daemon.lock (internal/filelock: flock on unix, LockFileEx on
// Windows; the operating system drops it when the process ends).
type DaemonLock struct {
	l *filelock.Lock
}

// daemonLockGrace is how long daemon.lock must stay held before AcquireDaemonLock decides another daemon holds it.
// IsLockHeld learns whether the lock is held by taking it and letting it go at once (flock and LockFileEx offer no
// way to look without taking), and `opskit daemon status`, doctor, the session-start context and the restart wait
// all ask. A daemon that started in that instant used to be refused and exit, so a restart could leave no daemon
// running. A probe holds the lock for two system calls; a daemon holds it for as long as it runs.
const daemonLockGrace = 500 * time.Millisecond

// daemonLockPoll is the pause between two tries for daemon.lock while it is held.
const daemonLockPoll = 5 * time.Millisecond

// lockClock is the clock a lock wait goes by: its deadline and its pauses. A test gives acquireLock a clock of its
// own, so what it checks is decided by the code and not by how fast the machine runs.
type lockClock struct {
	now   func() time.Time
	sleep func(time.Duration)
}

var wallClock = lockClock{now: time.Now, sleep: time.Sleep}

// AcquireDaemonLock creates parent directories (0700), opens lockPath (0600, not inherited by children) and takes
// the lock. While the lock is held it tries again every daemonLockPoll for up to daemonLockGrace, so a lock probe
// never makes a starting daemon give up; a lock still held after that is another daemon, and the error wraps
// ErrDaemonAlreadyRunning.
func AcquireDaemonLock(lockPath string) (*DaemonLock, error) {
	return acquireLock(lockPath, daemonLockGrace, wallClock)
}

// acquireLock takes the lock on lockPath, trying again while it is held until grace has passed by c; a grace of 0
// tries once. It refuses with an error wrapping ErrDaemonAlreadyRunning.
func acquireLock(lockPath string, grace time.Duration, c lockClock) (*DaemonLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(lockPath), err)
	}
	deadline := c.now().Add(grace)
	for {
		l, err := filelock.TryLock(lockPath)
		if err == nil {
			return &DaemonLock{l: l}, nil
		}
		if !errors.Is(err, filelock.ErrLocked) {
			return nil, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		if !c.now().Before(deadline) {
			return nil, fmt.Errorf("%w: %s stayed locked for %s, so another daemon serves this data directory; see it with `opskit daemon status`, or stop it before you start another", ErrDaemonAlreadyRunning, lockPath, grace)
		}
		c.sleep(daemonLockPoll)
	}
}

// Release unlocks and closes the lock file without removing lockPath (removing it on unix would break mutual
// exclusion for concurrent acquirers on the old inode).
func (l *DaemonLock) Release() error {
	if l == nil {
		return nil
	}
	return l.l.Release()
}

// IsLockHeld reports whether lockPath currently has an exclusive lock held. It takes the lock for an instant to find
// out, which AcquireDaemonLock waits out.
func IsLockHeld(lockPath string) bool { return filelock.IsHeld(lockPath) }
