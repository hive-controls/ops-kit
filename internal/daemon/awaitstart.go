package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrDaemonNotStarted means no daemon was serving a data directory when the wait
// for a restart ended.
var ErrDaemonNotStarted = errors.New("no new daemon is serving")

// AwaitStart waits up to timeout for a daemon other than prev to serve dataDir:
// its lock is held and daemon.json describes a process or start time that prev
// does not. prev is the state read before the restart (nil when there was none),
// so a daemon.json left by a stopped daemon is never taken for the new one.
func AwaitStart(ctx context.Context, dataDir string, prev *DaemonState, timeout, interval time.Duration) (DaemonState, error) {
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	lockPath := StatePaths(dataDir).Lock
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		held := IsLockHeld(lockPath)
		st, err := ReadDaemonState(dataDir)
		if held && err == nil && !sameDaemon(prev, st) {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return DaemonState{}, ctx.Err()
		case <-deadline.C:
			return DaemonState{}, fmt.Errorf("%w %s within %s: %s", ErrDaemonNotStarted, dataDir, timeout, notStartedReason(held, st, err))
		case <-time.After(interval):
		}
	}
}

func sameDaemon(prev *DaemonState, st DaemonState) bool {
	return prev != nil && prev.PID == st.PID && prev.StartedAt == st.StartedAt
}

func notStartedReason(held bool, st DaemonState, readErr error) string {
	switch {
	case !held:
		return "daemon.lock is not held, so the new process exited or never started"
	case readErr != nil:
		return "daemon.lock is held but daemon.json is missing or unreadable, so the new process is not serving"
	default:
		return fmt.Sprintf("daemon.lock is held but daemon.json still names the previous daemon (pid %d), so the new process did not take over", st.PID)
	}
}
