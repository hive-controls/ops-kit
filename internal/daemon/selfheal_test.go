package daemon

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaybeSelfHeal(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)

	t.Run("triggers_on_stopped_and_respects_cooldown", func(t *testing.T) {
		dataDir := t.TempDir()
		var calls [][]string
		startFn := func(bin string, args []string) error {
			calls = append(calls, append([]string{bin}, args...))
			return nil
		}

		now := baseNow
		opts := SelfHealOptions{
			DataDir:    dataDir,
			Staleness:  &StalenessReport{Stale: true, DaemonStopped: true, ManifestBinaryPath: "/usr/local/bin/opskit"},
			BinaryPath: "/usr/local/bin/opskit",
			Cooldown:   5 * time.Minute,
			Now:        func() time.Time { return now },
			StartFunc:  startFn,
		}

		res1 := MaybeSelfHeal(opts)
		if !res1.Triggered || res1.Reason != "stopped" || res1.SkippedCooldown || res1.Error != "" {
			t.Fatalf("first MaybeSelfHeal = %+v, want triggered stopped", res1)
		}
		wantCall := []string{"/usr/local/bin/opskit", "daemon", "restart", "--if-installed"}
		if len(calls) != 1 || !reflect.DeepEqual(calls[0], wantCall) {
			t.Fatalf("calls = %+v, want [%+v]", calls, wantCall)
		}
		if _, err := os.Stat(StatePaths(dataDir).SelfHealState); err != nil {
			t.Fatalf("expected cooldown state file to exist: %v", err)
		}

		// Second call 2 minutes later is suppressed by cooldown.
		now = baseNow.Add(2 * time.Minute)
		res2 := MaybeSelfHeal(opts)
		if res2.Triggered || !res2.SkippedCooldown || len(calls) != 1 {
			t.Fatalf("expected cooldown skip, got res=%+v calls=%d", res2, len(calls))
		}

		// Third call after 5m01s triggers again.
		now = baseNow.Add(5*time.Minute + time.Second)
		res3 := MaybeSelfHeal(opts)
		if !res3.Triggered || res3.SkippedCooldown || len(calls) != 2 {
			t.Fatalf("expected post-cooldown trigger, got res=%+v calls=%d", res3, len(calls))
		}
	})

	t.Run("triggers_on_binary_drift_when_not_path_shadowed", func(t *testing.T) {
		dataDir := t.TempDir()
		called := false
		res := MaybeSelfHeal(SelfHealOptions{
			DataDir:        dataDir,
			Staleness:      &StalenessReport{Stale: true, DaemonBinaryDrift: true, ManifestBinaryPath: "/opt/bin/opskit"},
			ExecutableFunc: func() (string, error) { return "/opt/bin/opskit", nil },
			Now:            func() time.Time { return baseNow },
			StartFunc: func(bin string, args []string) error {
				called = true
				if bin != "/opt/bin/opskit" {
					t.Fatalf("unexpected bin %q", bin)
				}
				return nil
			},
		})
		if !res.Triggered || res.Reason != "binary_drift" || !called {
			t.Fatalf("expected binary_drift self-heal trigger, got %+v called=%t", res, called)
		}
	})

	t.Run("negative_controls_path_shadowed_and_manifest_mismatch", func(t *testing.T) {
		dataDir := t.TempDir()
		called := false
		startFn := func(string, []string) error {
			called = true
			return nil
		}

		for _, st := range []*StalenessReport{
			nil,
			{Stale: false},
			{Stale: true, PathShadowed: true},
			{Stale: true, DevRepoBehind: true},
			{Stale: true, DaemonBinaryDrift: true, PathShadowed: true},
			{Stale: true, DaemonStopped: true, PathShadowed: true},
			{Stale: true, DaemonBinaryDrift: true, ManifestBinaryPath: "/old/bin/opskit"},
			{Stale: true, DaemonStopped: true, ManifestBinaryPath: "/old/bin/opskit"},
		} {
			res := MaybeSelfHeal(SelfHealOptions{
				DataDir:    dataDir,
				Staleness:  st,
				BinaryPath: "/usr/local/bin/opskit",
				StartFunc:  startFn,
			})
			if res.Triggered || called {
				t.Fatalf("expected no trigger for staleness=%+v, got %+v", st, res)
			}
		}
	})

	t.Run("concurrent_session_starts_trigger_at_most_once", func(t *testing.T) {
		dataDir := t.TempDir()
		var count atomic.Int32
		var wg sync.WaitGroup
		const workers = 8
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				MaybeSelfHeal(SelfHealOptions{
					DataDir:    dataDir,
					Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
					BinaryPath: "/usr/local/bin/opskit",
					Cooldown:   5 * time.Minute,
					Now:        func() time.Time { return baseNow },
					StartFunc: func(string, []string) error {
						count.Add(1)
						return nil
					},
				})
			}()
		}
		wg.Wait()
		if got := count.Load(); got != 1 {
			t.Fatalf("expected exactly 1 self-heal trigger under concurrent callers, got %d", got)
		}
	})

	t.Run("failed_start_does_not_burn_cooldown_and_retries_cleanly", func(t *testing.T) {
		dataDir := t.TempDir()
		calls := 0
		res1 := MaybeSelfHeal(SelfHealOptions{
			DataDir:    dataDir,
			Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
			BinaryPath: "/usr/local/bin/opskit",
			Now:        func() time.Time { return baseNow },
			StartFunc: func(string, []string) error {
				calls++
				return errors.New("boom")
			},
		})
		if res1.Triggered || res1.Error != "boom" {
			t.Fatalf("expected error propagation, got %+v", res1)
		}

		// Immediate retry must NOT be suppressed by cooldown since the first start failed.
		res2 := MaybeSelfHeal(SelfHealOptions{
			DataDir:    dataDir,
			Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
			BinaryPath: "/usr/local/bin/opskit",
			Now:        func() time.Time { return baseNow.Add(5 * time.Second) },
			StartFunc: func(string, []string) error {
				calls++
				return nil
			},
		})
		if !res2.Triggered || res2.SkippedCooldown || calls != 2 {
			t.Fatalf("expected retry to succeed after failed start, got res=%+v calls=%d", res2, calls)
		}
	})

	t.Run("refuses_implicit_detached_spawn_during_go_test", func(t *testing.T) {
		dataDir := t.TempDir()
		res := MaybeSelfHeal(SelfHealOptions{
			DataDir:    dataDir,
			Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
			BinaryPath: "/usr/local/bin/opskit",
			Now:        func() time.Time { return baseNow },
		})
		if res.Triggered || !strings.Contains(res.Error, "go test") {
			t.Fatalf("expected implicit spawn refusal under testing.Testing(), got %+v", res)
		}
	})

	t.Run("recovers_corrupt_state_json_and_rejects_non_regular_state_dir", func(t *testing.T) {
		// Corrupt JSON is safely rewritten on trigger.
		dataDir := t.TempDir()
		if err := os.WriteFile(StatePaths(dataDir).SelfHealState, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := MaybeSelfHeal(SelfHealOptions{
			DataDir:    dataDir,
			Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
			BinaryPath: "/usr/local/bin/opskit",
			Now:        func() time.Time { return baseNow },
			StartFunc:  func(string, []string) error { return nil },
		})
		if !res.Triggered || res.Error != "" {
			t.Fatalf("expected corrupt state recovery, got %+v", res)
		}

		// Directory at daemon-selfheal.json fails closed without spawning.
		badDir := t.TempDir()
		if err := os.MkdirAll(StatePaths(badDir).SelfHealState, 0o700); err != nil {
			t.Fatal(err)
		}
		called := false
		resBad := MaybeSelfHeal(SelfHealOptions{
			DataDir:    badDir,
			Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
			BinaryPath: "/usr/local/bin/opskit",
			Now:        func() time.Time { return baseNow },
			StartFunc: func(string, []string) error {
				called = true
				return nil
			},
		})
		if resBad.Triggered || called || !strings.Contains(resBad.Error, "not a regular file") {
			t.Fatalf("expected non-regular state dir rejection, got res=%+v called=%t", resBad, called)
		}
	})

	t.Run("configureDetachedProcess_and_detached_env_sanitization", func(t *testing.T) {
		cmd := exec.Command("opskit", "daemon", "restart", "--if-installed")
		configureDetachedProcess(cmd)
		if cmd.SysProcAttr == nil {
			t.Fatal("expected configureDetachedProcess to set SysProcAttr")
		}

		base := []string{
			"PATH=/usr/bin",
			"BWS_ACCESS_TOKEN=secret-bws",
			"OPSKIT_COCKPIT_ADMIN_TOKEN=secret-admin",
			"Opskit_Data_Dir=C:\\old\\data",
			"UserProfile=C:\\Users\\example\\old",
			"HOME=/old/home",
		}
		envWin := detachedCommandEnv(SelfHealOptions{
			DataDir:   `C:\new\data`,
			ConfigDir: `C:\new\cfg`,
			HomeDir:   `C:\Users\example\new`,
			TargetOS:  "windows",
		}, base)
		joinedWin := strings.Join(envWin, "\n")
		for _, secret := range []string{"secret-bws", "secret-admin", `C:\old\data`, `C:\Users\example\old`, "/old/home"} {
			if strings.Contains(joinedWin, secret) {
				t.Fatalf("expected %q to be stripped/replaced in Windows detached env:\n%s", secret, joinedWin)
			}
		}
		for _, want := range []string{
			`OPSKIT_DATA_DIR=C:\new\data`,
			`OPSKIT_CONFIG_DIR=C:\new\cfg`,
			`HOME=C:\Users\example\new`,
			`USERPROFILE=C:\Users\example\new`,
		} {
			if !strings.Contains(joinedWin, want) {
				t.Fatalf("expected %q in Windows detached env:\n%s", want, joinedWin)
			}
		}
		// Ensure no duplicate USERPROFILE or OPSKIT_DATA_DIR keys on Windows.
		var upCount, ddCount int
		for _, kv := range envWin {
			k, _, _ := strings.Cut(kv, "=")
			if strings.EqualFold(k, "USERPROFILE") {
				upCount++
			}
			if strings.EqualFold(k, "OPSKIT_DATA_DIR") {
				ddCount++
			}
		}
		if upCount != 1 || ddCount != 1 {
			t.Fatalf("expected single USERPROFILE (%d) and OPSKIT_DATA_DIR (%d) entries:\n%s", upCount, ddCount, joinedWin)
		}
	})
}

// TestSelfHealHelperProcess is a subprocess entrypoint used by TestStartDetachedCommandRealSubprocess.
func TestSelfHealHelperProcess(t *testing.T) {
	if os.Getenv("OPSKIT_SELFHEAL_HELPER") != "1" {
		return
	}
	_, _ = os.Stdout.WriteString("helper-started\n")
	_, _ = os.Stderr.WriteString("bws=" + os.Getenv("BWS_ACCESS_TOKEN") + " data=" + os.Getenv("OPSKIT_DATA_DIR") + "\n")
	os.Exit(0)
}

func TestStartDetachedCommandRealSubprocess(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dataDir := t.TempDir()
	logPath := StatePaths(dataDir).SelfHealLog

	env := detachedCommandEnv(SelfHealOptions{
		DataDir: dataDir,
		HomeDir: dataDir,
	}, append(os.Environ(),
		"OPSKIT_SELFHEAL_HELPER=1",
		"BWS_ACCESS_TOKEN=must-not-leak",
		"OPSKIT_COCKPIT_ADMIN_TOKEN=must-not-leak-admin",
	))

	err = startDetachedCommand(exe, []string{"-test.run=^TestSelfHealHelperProcess$"}, env, logPath, dataDir)
	if err != nil {
		t.Fatalf("startDetachedCommand: %v", err)
	}

	deadline := time.Now().Add(hangGuard)
	var content string
	for time.Now().Before(deadline) {
		if raw, rerr := os.ReadFile(logPath); rerr == nil && strings.Contains(string(raw), "data=") {
			content = string(raw)
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if content == "" {
		t.Fatalf("the detached helper hung: %s held no line with data= after %v", logPath, hangGuard)
	}
	if !strings.Contains(content, "helper-started") || !strings.Contains(content, "bws= data="+dataDir) {
		t.Fatalf("expected helper output with sanitized BWS token and propagated OPSKIT_DATA_DIR in %s, got:\n%s", logPath, content)
	}
	// Wait briefly for the exiting child to release its inherited log file handle before t.TempDir cleanup on Windows.
	rmDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(rmDeadline) {
		if err := os.Remove(logPath); err == nil || os.IsNotExist(err) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestMaybeSelfHealSymlinkNegativeControls(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Probe symlink privilege explicitly so unprivileged Windows skips honestly instead of passing silently.
	probeLink := filepath.Join(tmp, "probe-link")
	if err := os.Symlink(outside, probeLink); err != nil {
		t.Skipf("symlinks unavailable in this environment: %v", err)
	}
	_ = os.Remove(probeLink)

	// 1. Symlinked daemon-selfheal.json
	dataDir1 := filepath.Join(tmp, "data1")
	if err := os.MkdirAll(dataDir1, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, StatePaths(dataDir1).SelfHealState); err != nil {
		t.Fatal(err)
	}
	called := false
	res1 := MaybeSelfHeal(SelfHealOptions{
		DataDir:    dataDir1,
		Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
		BinaryPath: "/usr/local/bin/opskit",
		Now:        func() time.Time { return baseNow },
		StartFunc: func(string, []string) error {
			called = true
			return nil
		},
	})
	if res1.Triggered || called || !strings.Contains(strings.ToLower(res1.Error), "symlink") {
		t.Fatalf("expected symlink state rejection without spawn, got res=%+v called=%t", res1, called)
	}
	if got, _ := os.ReadFile(outside); string(got) != "untouched" {
		t.Fatalf("symlink target was overwritten: %q", string(got))
	}

	// 2. Symlinked daemon-selfheal.lock
	dataDir2 := filepath.Join(tmp, "data2")
	if err := os.MkdirAll(dataDir2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, StatePaths(dataDir2).SelfHealLock); err != nil {
		t.Fatal(err)
	}
	res2 := MaybeSelfHeal(SelfHealOptions{
		DataDir:    dataDir2,
		Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
		BinaryPath: "/usr/local/bin/opskit",
		Now:        func() time.Time { return baseNow },
		StartFunc: func(string, []string) error {
			called = true
			return nil
		},
	})
	if res2.Triggered || called || !strings.Contains(strings.ToLower(res2.Error), "symlink") {
		t.Fatalf("expected symlink lock rejection without spawn, got res=%+v called=%t", res2, called)
	}

	// 3. Symlinked dataDir
	realData := filepath.Join(tmp, "real-data")
	if err := os.MkdirAll(realData, 0o700); err != nil {
		t.Fatal(err)
	}
	linkData := filepath.Join(tmp, "link-data")
	if err := os.Symlink(realData, linkData); err != nil {
		t.Fatal(err)
	}
	res3 := MaybeSelfHeal(SelfHealOptions{
		DataDir:    linkData,
		Staleness:  &StalenessReport{Stale: true, DaemonStopped: true},
		BinaryPath: "/usr/local/bin/opskit",
		Now:        func() time.Time { return baseNow },
		StartFunc: func(string, []string) error {
			called = true
			return nil
		},
	})
	if res3.Triggered || called || !strings.Contains(strings.ToLower(res3.Error), "symlink") {
		t.Fatalf("expected symlink dataDir rejection without spawn, got res=%+v called=%t", res3, called)
	}
}
