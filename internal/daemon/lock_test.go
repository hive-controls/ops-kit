package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/filelock"
)

// stepClock is a lockClock whose time moves only when the code under test sleeps; onSleep, when set, runs at each
// pause, as whatever else happens on the machine during it. A wait that reads the clock again and again without a
// pause (a busy loop), or pauses far past its grace, fails the test instead of hanging it.
type stepClock struct {
	tb         testing.TB
	t          time.Time
	slept      time.Duration
	pauses     int
	readsSince int
	onSleep    func(pause int)
}

func newStepClock(tb testing.TB) *stepClock { return &stepClock{tb: tb, t: time.Unix(0, 0)} }

func (c *stepClock) clock() lockClock {
	return lockClock{
		now: func() time.Time {
			if c.readsSince++; c.readsSince > 10 {
				c.tb.Fatalf("the lock wait read the clock %d times without a pause: a busy loop", c.readsSince)
			}
			return c.t
		},
		sleep: func(d time.Duration) {
			c.pauses++
			c.readsSince = 0
			c.slept += d
			c.t = c.t.Add(d)
			if c.slept > 10*daemonLockGrace {
				c.tb.Fatalf("the lock wait has paused for %s, ten times its grace, and still not decided", c.slept)
			}
			if c.onSleep != nil {
				c.onSleep(c.pauses)
			}
		},
	}
}

// IsLockHeld takes daemon.lock for an instant (filelock.IsHeld: open, lock, unlock). A daemon that starts in that
// instant must wait it out and start, not take the probe for another daemon and exit.
func TestAcquireDaemonLockWaitsOutALockProbe(t *testing.T) {
	t.Parallel()
	lockPath := filepath.Join(t.TempDir(), "data", "daemon.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	// The probe has the lock when the daemon first tries, and lets it go during the daemon's first pause.
	probe, err := filelock.TryLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	c := newStepClock(t)
	c.onSleep = func(pause int) {
		if pause == 1 {
			if err := probe.Release(); err != nil {
				t.Errorf("probe release: %v", err)
			}
		}
	}

	lock, err := acquireLock(lockPath, daemonLockGrace, c.clock())
	if err != nil {
		t.Fatalf("acquireLock while a probe held daemon.lock for one pause = %v; want the lock once the probe let it go", err)
	}
	defer func() { _ = lock.Release() }()
	if c.pauses != 1 {
		t.Fatalf("acquireLock paused %d times; want 1 (the probe let go during the first pause)", c.pauses)
	}
	if !IsLockHeld(lockPath) {
		t.Fatal("acquireLock returned a lock, but daemon.lock is not held")
	}
}

// A second daemon on one data directory is refused: once the lock has stayed held for the whole grace, and no
// sooner, after a pause before every try (no busy loop), with a message that says what to do.
func TestAcquireDaemonLockRefusesAHolderThatStays(t *testing.T) {
	t.Parallel()
	lockPath := filepath.Join(t.TempDir(), "data", "daemon.lock")
	first, err := AcquireDaemonLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Release() }()

	c := newStepClock(t)
	_, err = acquireLock(lockPath, daemonLockGrace, c.clock())
	if !errors.Is(err, ErrDaemonAlreadyRunning) {
		t.Fatalf("second acquire = %v, want ErrDaemonAlreadyRunning", err)
	}
	if c.slept < daemonLockGrace || c.slept >= daemonLockGrace+daemonLockPoll {
		t.Fatalf("refused after waiting %s; want the grace %s and less than one more pause", c.slept, daemonLockGrace)
	}
	if want := int(daemonLockGrace / daemonLockPoll); c.pauses != want {
		t.Fatalf("paused %d times; want %d, one pause of %s before each try after the first", c.pauses, want, daemonLockPoll)
	}
	for _, part := range []string{lockPath, "another daemon serves this data directory", "opskit daemon status"} {
		if !strings.Contains(err.Error(), part) {
			t.Fatalf("refusal %q does not name %q", err, part)
		}
	}
	if !IsLockHeld(lockPath) {
		t.Fatal("the refused acquire released the first daemon's lock")
	}

	// AcquireDaemonLock itself waits the grace before it refuses. Only a lower bound is checked: a slow machine
	// makes the wait longer, never shorter.
	start := time.Now()
	if _, err := AcquireDaemonLock(lockPath); !errors.Is(err, ErrDaemonAlreadyRunning) {
		t.Fatalf("AcquireDaemonLock on a held lock = %v, want ErrDaemonAlreadyRunning", err)
	}
	if waited := time.Since(start); waited < daemonLockGrace {
		t.Fatalf("AcquireDaemonLock refused after %s, sooner than the grace %s: a lock probe in that time would make a starting daemon exit", waited, daemonLockGrace)
	}
}

// A grace of 0 (the self-heal lock, which nothing probes) tries once and never pauses.
func TestAcquireLockWithNoGraceTriesOnce(t *testing.T) {
	t.Parallel()
	lockPath := filepath.Join(t.TempDir(), "selfheal.lock")
	first, err := acquireLock(lockPath, 0, wallClock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Release() }()

	c := newStepClock(t)
	if _, err := acquireLock(lockPath, 0, c.clock()); !errors.Is(err, ErrDaemonAlreadyRunning) {
		t.Fatalf("second acquire = %v, want ErrDaemonAlreadyRunning", err)
	}
	if c.pauses != 0 {
		t.Fatalf("a grace of 0 paused %d times; want none", c.pauses)
	}
}
