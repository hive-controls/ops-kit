package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeStateForTest(t *testing.T, dataDir string, st DaemonState) {
	t.Helper()
	if _, err := WriteTokenAndState(dataDir, st); err != nil {
		t.Fatalf("WriteTokenAndState: %v", err)
	}
}

func TestAwaitStartAcceptsOnlyANewDaemonHoldingTheLock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	prev := &DaemonState{PID: 100, StartedAt: "2026-01-01T00:00:00Z"}

	t.Run("stopped daemon left its daemon.json behind and nothing started", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		writeStateForTest(t, dataDir, *prev)

		_, err := AwaitStart(ctx, dataDir, prev, 50*time.Millisecond, time.Millisecond)
		if !errors.Is(err, ErrDaemonNotStarted) || !strings.Contains(err.Error(), "daemon.lock is not held") {
			t.Fatalf("AwaitStart = %v, want ErrDaemonNotStarted naming the free lock", err)
		}
	})

	t.Run("lock held by a process that never wrote daemon.json over the old one", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		writeStateForTest(t, dataDir, *prev)
		lock, err := AcquireDaemonLock(StatePaths(dataDir).Lock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Release() })

		_, err = AwaitStart(ctx, dataDir, prev, 50*time.Millisecond, time.Millisecond)
		if !errors.Is(err, ErrDaemonNotStarted) || !strings.Contains(err.Error(), "previous daemon (pid 100)") {
			t.Fatalf("AwaitStart = %v, want ErrDaemonNotStarted naming the previous daemon", err)
		}
	})

	t.Run("new daemon takes the lock and rewrites daemon.json after a delay", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		writeStateForTest(t, dataDir, *prev)
		locks := make(chan *DaemonLock, 1)
		go func() {
			time.Sleep(30 * time.Millisecond)
			lock, err := AcquireDaemonLock(StatePaths(dataDir).Lock)
			if err != nil {
				locks <- nil
				return
			}
			_, _ = WriteTokenAndState(dataDir, DaemonState{PID: 200, StartedAt: "2026-01-01T00:05:00Z"})
			locks <- lock
		}()

		st, err := AwaitStart(ctx, dataDir, prev, 5*time.Second, time.Millisecond)
		if lock := <-locks; lock != nil {
			defer func() { _ = lock.Release() }()
		}
		if err != nil || st.PID != 200 {
			t.Fatalf("AwaitStart = %+v, %v; want the new daemon (pid 200)", st, err)
		}
	})

	t.Run("no earlier state: any daemon holding the lock with a state counts", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		lock, err := AcquireDaemonLock(StatePaths(dataDir).Lock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Release() })
		writeStateForTest(t, dataDir, DaemonState{PID: 300, StartedAt: "2026-01-01T00:00:00Z"})

		if st, err := AwaitStart(ctx, dataDir, nil, time.Second, time.Millisecond); err != nil || st.PID != 300 {
			t.Fatalf("AwaitStart = %+v, %v; want pid 300", st, err)
		}
	})

	t.Run("a cancelled context ends the wait", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := AwaitStart(cctx, dataDir, nil, time.Minute, time.Millisecond); !errors.Is(err, context.Canceled) {
			t.Fatalf("AwaitStart = %v, want context.Canceled", err)
		}
	})
}
