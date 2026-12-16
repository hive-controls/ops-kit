package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/service"
)

// restartRig is a systemd unit on disk naming dataDir, so the restart helper runs
// against the platform-independent parts only.
func restartRig(t *testing.T) (dataDir string, opts service.Options) {
	t.Helper()
	root := t.TempDir()
	dataDir = filepath.Join(root, "data")
	unitDir := filepath.Join(root, "units")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unit := "[Service]\nExecStart=/usr/bin/opskit daemon run\nEnvironment=OPSKIT_DATA_DIR=" + dataDir + "\n"
	if err := os.WriteFile(filepath.Join(unitDir, service.SystemdUnitName), []byte(unit), 0o600); err != nil {
		t.Fatal(err)
	}
	return dataDir, service.Options{TargetOS: "linux", HomeDir: root, ManifestDir: unitDir}
}

// startsDaemon is a restart that really brings a new daemon up: it takes the lock
// and rewrites daemon.json, as the daemon does.
func startsDaemon(t *testing.T, dataDir string) func(context.Context, service.Options) (service.ActionReport, error) {
	return func(context.Context, service.Options) (service.ActionReport, error) {
		lock, err := daemon.AcquireDaemonLock(daemon.StatePaths(dataDir).Lock)
		if err != nil {
			return service.ActionReport{}, err
		}
		t.Cleanup(func() { _ = lock.Release() })
		_, err = daemon.WriteTokenAndState(dataDir, daemon.DaemonState{PID: 4242, StartedAt: "2026-02-02T00:00:00Z"})
		return service.ActionReport{Action: "restart", Changed: true}, err
	}
}

func TestRestartIsNotReportedUntilTheNewDaemonServes(t *testing.T) {
	t.Parallel()

	t.Run("the OS accepts the restart but the new process exited", func(t *testing.T) {
		dataDir, opts := restartRig(t)
		// The stopped daemon left its daemon.json; no new daemon holds the lock.
		if _, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{PID: 7, StartedAt: "2026-01-01T00:00:00Z"}); err != nil {
			t.Fatal(err)
		}
		accepted := func(context.Context, service.Options) (service.ActionReport, error) {
			return service.ActionReport{Action: "restart", Changed: true}, nil
		}
		rep, err := restartAndAwaitDaemon(context.Background(), accepted, 50*time.Millisecond, time.Millisecond, "unused", opts)
		if !errors.Is(err, daemon.ErrDaemonNotStarted) {
			t.Fatalf("err = %v, want ErrDaemonNotStarted", err)
		}
		if rep.Changed {
			t.Fatalf("a restart that left no daemon running must not report changed: %+v", rep)
		}
		if !strings.Contains(err.Error(), "opskit daemon run") || !strings.Contains(err.Error(), "opskit daemon restart") {
			t.Fatalf("error does not name the next step: %v", err)
		}
	})

	t.Run("the new daemon takes the lock and rewrites daemon.json", func(t *testing.T) {
		dataDir, opts := restartRig(t)
		if _, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{PID: 7, StartedAt: "2026-01-01T00:00:00Z"}); err != nil {
			t.Fatal(err)
		}
		rep, err := restartAndAwaitDaemon(context.Background(), startsDaemon(t, dataDir), time.Second, time.Millisecond, "unused", opts)
		if err != nil || !rep.Changed {
			t.Fatalf("restartAndAwaitDaemon = %+v, %v", rep, err)
		}
	})

	t.Run("the restart hook is given the lock probe for the served data directory", func(t *testing.T) {
		dataDir, opts := restartRig(t)
		lock, err := daemon.AcquireDaemonLock(daemon.StatePaths(dataDir).Lock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Release() })
		var held bool
		probe := func(_ context.Context, o service.Options) (service.ActionReport, error) {
			held = o.DaemonLockHeld != nil && o.DaemonLockHeld()
			return service.ActionReport{}, errors.New("stop here")
		}
		// The caller passes another data directory; the unit's own directory wins.
		_, _ = restartAndAwaitDaemon(context.Background(), probe, time.Millisecond, time.Millisecond, filepath.Join(t.TempDir(), "other"), opts)
		if !held {
			t.Fatal("the lock probe does not watch the data directory the unit serves")
		}
	})

	t.Run("a dry run and a missing service do not wait", func(t *testing.T) {
		dataDir, opts := restartRig(t)
		opts.DryRun = true
		rep, err := restartAndAwaitDaemon(context.Background(), func(context.Context, service.Options) (service.ActionReport, error) {
			return service.ActionReport{DryRun: true}, nil
		}, time.Hour, time.Millisecond, dataDir, opts)
		if err != nil || !rep.DryRun {
			t.Fatalf("dry run = %+v, %v", rep, err)
		}

		opts.DryRun = false
		_, err = restartAndAwaitDaemon(context.Background(), func(context.Context, service.Options) (service.ActionReport, error) {
			return service.ActionReport{}, service.ErrServiceNotInstalled
		}, time.Hour, time.Millisecond, dataDir, opts)
		if !errors.Is(err, service.ErrServiceNotInstalled) {
			t.Fatalf("err = %v, want ErrServiceNotInstalled", err)
		}
	})
}
