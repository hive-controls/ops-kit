package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/service"
)

func TestEvaluateStaleness(t *testing.T) {
	t.Parallel()

	t.Run("lock_held_false_leftover_daemon_json_does_not_trigger_binary_drift", func(t *testing.T) {
		rep := EvaluateStaleness(StalenessInput{
			CLIVersion: "0.1.0",
			CLICommit:  "abcdef1",
			CLISHA256:  "1111111111111111",
			LockHeld:   false,
			DaemonState: &DaemonState{
				PID:          99999,
				Commit:       "0000000",
				BinarySHA256: "2222222222222222",
			},
		})
		if rep.DaemonBinaryDrift || rep.Stale {
			t.Fatalf("expected no binary drift when lock is not held, got %+v", rep)
		}
	})

	t.Run("empty_daemon_metadata_under_held_lock_passes", func(t *testing.T) {
		rep := EvaluateStaleness(StalenessInput{
			CLIVersion:  "0.1.0",
			CLICommit:   "abcdef1",
			CLISHA256:   "1111111111111111",
			LockHeld:    true,
			DaemonState: &DaemonState{PID: os.Getpid()},
		})
		if rep.DaemonBinaryDrift || rep.Stale {
			t.Fatalf("expected no drift when daemon metadata is empty, got %+v", rep)
		}
	})

	t.Run("held_lock_detects_sha256_or_commit_mismatch", func(t *testing.T) {
		rep := EvaluateStaleness(StalenessInput{
			CLIVersion: "0.1.0",
			CLICommit:  "abcdef1",
			CLISHA256:  "aaaa1111",
			LockHeld:   true,
			DaemonState: &DaemonState{
				PID:          os.Getpid(),
				Commit:       "abcdef1",
				BinarySHA256: "bbbb2222",
			},
		})
		if !rep.Stale || !rep.DaemonBinaryDrift || !strings.Contains(rep.Hint, "opskit daemon restart") {
			t.Fatalf("expected daemon binary drift warning, got %+v", rep)
		}

		// Commit-only fallback when BinarySHA256 is empty on either side.
		repCommit := EvaluateStaleness(StalenessInput{
			CLIVersion: "0.1.0",
			CLICommit:  "c019697",
			LockHeld:   true,
			DaemonState: &DaemonState{
				PID:    os.Getpid(),
				Commit: "952dee7",
			},
		})
		if !repCommit.Stale || !repCommit.DaemonBinaryDrift {
			t.Fatalf("expected commit-fallback drift warning, got %+v", repCommit)
		}
	})

	t.Run("path_shadowing_respects_symlinks_via_samefile", func(t *testing.T) {
		tmp := t.TempDir()
		realBin := filepath.Join(tmp, "real-opskit")
		if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkBin := filepath.Join(tmp, "link-opskit")
		if err := os.Symlink(realBin, linkBin); err == nil {
			repSame := EvaluateStaleness(StalenessInput{
				ManifestBinaryPath: realBin,
				LookPath:           func(string) (string, error) { return linkBin, nil },
			})
			if repSame.PathShadowed || repSame.Stale {
				t.Fatalf("expected symlink to same binary not to flag PathShadowed, got %+v", repSame)
			}
		}

		otherBin := filepath.Join(tmp, "other-opskit")
		if err := os.WriteFile(otherBin, []byte("other"), 0o755); err != nil {
			t.Fatal(err)
		}
		repDiff := EvaluateStaleness(StalenessInput{
			ManifestBinaryPath: realBin,
			LookPath:           func(string) (string, error) { return otherBin, nil },
		})
		if !repDiff.PathShadowed || !repDiff.Stale {
			t.Fatalf("expected PathShadowed when PATH resolves to different file, got %+v", repDiff)
		}

		repErr := EvaluateStaleness(StalenessInput{
			ManifestBinaryPath: realBin,
			LookPath:           func(string) (string, error) { return "", errors.New("not found") },
		})
		if repErr.PathShadowed || repErr.Stale {
			t.Fatalf("expected missing PATH binary not to flag PathShadowed, got %+v", repErr)
		}

		// Windows case-insensitive & separator-normalized match does not false-flag.
		repWinSame := EvaluateStaleness(StalenessInput{
			ManifestBinaryPath: `C:\Users\example\AppData\Local\ops-kit\opskit.exe`,
			TargetOS:           "windows",
			LookPath:           func(string) (string, error) { return `c:/users/example/AppData/Local/ops-kit/OPSKIT.EXE`, nil },
		})
		if repWinSame.PathShadowed || repWinSame.Stale {
			t.Fatalf("expected Windows case-insensitive path match, got %+v", repWinSame)
		}
	})

	t.Run("windows_task_that_opens_a_console_window", func(t *testing.T) {
		rep := EvaluateStaleness(StalenessInput{ServiceInstalled: true, LockHeld: true, ManifestOpensWindow: true})
		if !rep.ServiceOpensWindow || !rep.Stale || !strings.Contains(rep.Hint, "opskit daemon install") || len(rep.Reasons) != 1 || rep.Reasons[0] != ReasonServiceOpensWindow {
			t.Fatalf("expected ServiceOpensWindow with the install hint, got %+v", rep)
		}
		if rep := EvaluateStaleness(StalenessInput{ServiceInstalled: false, ManifestOpensWindow: true}); rep.ServiceOpensWindow || rep.Stale {
			t.Fatalf("a task that is not this data directory's must not be reported, got %+v", rep)
		}
	})

	t.Run("windows_task_file_that_names_no_user", func(t *testing.T) {
		rep := EvaluateStaleness(StalenessInput{ServiceInstalled: true, LockHeld: true, ManifestTaskForAnyUser: true})
		if !rep.ServiceTaskStale || !rep.Stale || len(rep.Reasons) != 1 || rep.Reasons[0] != ReasonServiceTaskForAnyUser || !strings.Contains(rep.Hint, "opskit daemon install") {
			t.Fatalf("expected ServiceTaskStale with the install hint, got %+v", rep)
		}
		// A windowed task also names no user; one fix, so one reason.
		rep = EvaluateStaleness(StalenessInput{ServiceInstalled: true, LockHeld: true, ManifestTaskForAnyUser: true, ManifestOpensWindow: true})
		if rep.ServiceTaskStale || !rep.ServiceOpensWindow || len(rep.Reasons) != 1 {
			t.Fatalf("expected only the window reason, got %+v", rep)
		}
	})

	t.Run("dev_repo_head_lag_guards_and_prefix_matching", func(t *testing.T) {
		opskitRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(opskitRepo, "go.mod"), []byte("module github.com/hive-controls/ops-kit\n\ngo 1.26.3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		otherRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(otherRepo, "go.mod"), []byte("module github.com/example/other\n\ngo 1.26.3\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		fullSHA := "c019697a1b2c3d4e5f60718293a4b5c6d7e8f901"

		// dev/none suppresses Check (c) (matching `go run ./cmd/opskit doctor --ci`).
		for _, tc := range []struct {
			ver    string
			commit string
		}{
			{"dev", "none"},
			{"dev", "c019697"},
			{"0.1.0", "none"},
			{"0.1.0", ""},
		} {
			rep := EvaluateStaleness(StalenessInput{
				CLIVersion:  tc.ver,
				CLICommit:   tc.commit,
				RepoRoot:    opskitRepo,
				FullHeadSHA: "ffffffffffffffffffffffffffffffffffffffff",
			})
			if rep.DevRepoBehind || rep.Stale {
				t.Fatalf("expected dev/none (%+v) to suppress DevRepoBehind, got %+v", tc, rep)
			}
		}

		// 7-, 8-, and 40-char commit prefix matches succeed cleanly.
		for _, short := range []string{"c019697", "c019697a", fullSHA} {
			rep := EvaluateStaleness(StalenessInput{
				CLIVersion:  "0.1.0",
				CLICommit:   short,
				RepoRoot:    opskitRepo,
				FullHeadSHA: fullSHA,
			})
			if rep.DevRepoBehind || rep.Stale {
				t.Fatalf("expected prefix match for %q, got %+v", short, rep)
			}
		}

		// Non-ops-kit repo never triggers DevRepoBehind.
		repOther := EvaluateStaleness(StalenessInput{
			CLIVersion:  "0.1.0",
			CLICommit:   "0000000",
			RepoRoot:    otherRepo,
			FullHeadSHA: fullSHA,
		})
		if repOther.DevRepoBehind || repOther.Stale {
			t.Fatalf("expected non-ops-kit repo not to trigger DevRepoBehind, got %+v", repOther)
		}

		// Mismatched commit inside ops-kit repo triggers DevRepoBehind. A build made from source
		// (a git-describe stamp) is told `make install`.
		repBehind := EvaluateStaleness(StalenessInput{
			CLIVersion:  "0.1.0-4-g952dee7",
			CLICommit:   "952dee7",
			RepoRoot:    opskitRepo,
			FullHeadSHA: fullSHA,
		})
		if !repBehind.DevRepoBehind || !repBehind.Stale || !strings.Contains(repBehind.Hint, "make install") {
			t.Fatalf("expected DevRepoBehind warning, got %+v", repBehind)
		}

		// A release build is never behind a clone's HEAD in a way a command fixes (a clone is normally
		// ahead of the newest release), so check (c) reports nothing for it: no reason, no hint, not stale.
		for _, v := range []string{"0.1.0", "v0.1.0", "v0.1.0-rc1", "1.2.3-rc.1+meta"} {
			rep := EvaluateStaleness(StalenessInput{
				CLIVersion:  v,
				CLICommit:   "952dee7",
				RepoRoot:    opskitRepo,
				FullHeadSHA: fullSHA,
			})
			if rep.DevRepoBehind || rep.Stale || len(rep.Reasons) != 0 || rep.Hint != "" {
				t.Fatalf("release build %q inside a clone whose HEAD differs: want nothing for (c), got %+v", v, rep)
			}
		}

		// Negative control for the loop above: every source-build stamp in the same clone, with the same
		// differing HEAD, still gets the warning and the developer hint.
		for _, v := range []string{"0.1.0-4-g952dee7", "v0.1.0-rc1-4-g952dee7", "0.1.0-dirty", "952dee7", "0.1.0-SNAPSHOT-952dee7"} {
			rep := EvaluateStaleness(StalenessInput{
				CLIVersion:  v,
				CLICommit:   "952dee7",
				RepoRoot:    opskitRepo,
				FullHeadSHA: fullSHA,
			})
			if !rep.DevRepoBehind || !rep.Stale || !strings.Contains(rep.Hint, "make install") {
				t.Fatalf("source build %q: hint = %q, want 'make install'", v, rep.Hint)
			}
		}
	})

	t.Run("installed_service_stopped_flags_daemon_stopped", func(t *testing.T) {
		repStopped := EvaluateStaleness(StalenessInput{
			ServiceInstalled: true,
			LockHeld:         false,
		})
		if !repStopped.DaemonStopped || !repStopped.Stale || !strings.Contains(repStopped.Hint, "opskit daemon restart") {
			t.Fatalf("expected DaemonStopped warning when installed service is not running, got %+v", repStopped)
		}

		// Negative control: uninstalled service with LockHeld=false does NOT flag DaemonStopped.
		repUninstalled := EvaluateStaleness(StalenessInput{
			ServiceInstalled: false,
			LockHeld:         false,
		})
		if repUninstalled.DaemonStopped || repUninstalled.Stale {
			t.Fatalf("expected uninstalled service not to flag DaemonStopped, got %+v", repUninstalled)
		}

		// Running installed service (via LockHeld OR ServiceRunning) does NOT flag DaemonStopped.
		repRunning := EvaluateStaleness(StalenessInput{
			ServiceInstalled: true,
			LockHeld:         true,
		})
		if repRunning.DaemonStopped || repRunning.Stale {
			t.Fatalf("expected running installed service (LockHeld) not to flag DaemonStopped, got %+v", repRunning)
		}
		repSvcRunning := EvaluateStaleness(StalenessInput{
			ServiceInstalled: true,
			ServiceRunning:   true,
			LockHeld:         false,
		})
		if repSvcRunning.DaemonStopped || repSvcRunning.Stale {
			t.Fatalf("expected running installed service (ServiceRunning) not to flag DaemonStopped, got %+v", repSvcRunning)
		}
	})

	t.Run("cli_executable_path_shadowing_and_lazy_sha256", func(t *testing.T) {
		tmp := t.TempDir()
		manifestBin := filepath.Join(tmp, "installed-opskit")
		otherCLI := filepath.Join(tmp, "alt-opskit")
		for _, p := range []string{manifestBin, otherCLI} {
			if err := os.WriteFile(p, []byte("bin"), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		// Even when LookPath matches ManifestBinaryPath, running an alternate CLIExecutablePath flags PathShadowed.
		repAlt := EvaluateStaleness(StalenessInput{
			ManifestBinaryPath: manifestBin,
			CLIExecutablePath:  otherCLI,
			LookPath:           func(string) (string, error) { return manifestBin, nil },
		})
		if !repAlt.PathShadowed || !repAlt.Stale || !strings.Contains(repAlt.Hint, "opskit daemon install") {
			t.Fatalf("expected PathShadowed for alternate CLIExecutablePath, got %+v", repAlt)
		}

		// Lazy CLISHA256Func is NOT invoked when daemon is stopped or BinarySHA256 is empty.
		hashCalls := 0
		lazyHash := func() string {
			hashCalls++
			return "aaaa1111"
		}
		_ = EvaluateStaleness(StalenessInput{
			ServiceInstalled: true,
			LockHeld:         false,
			CLISHA256Func:    lazyHash,
		})
		_ = EvaluateStaleness(StalenessInput{
			LockHeld:      true,
			DaemonState:   &DaemonState{PID: os.Getpid(), Commit: "abc1234"},
			CLICommit:     "abc1234",
			CLISHA256Func: lazyHash,
		})
		if hashCalls != 0 {
			t.Fatalf("expected CLISHA256Func not to run when unnecessary, got %d calls", hashCalls)
		}

		// Lazy CLISHA256Func IS invoked once when LockHeld && DaemonState.BinarySHA256 != "".
		repLazy := EvaluateStaleness(StalenessInput{
			LockHeld:      true,
			DaemonState:   &DaemonState{PID: os.Getpid(), BinarySHA256: "bbbb2222"},
			CLISHA256Func: lazyHash,
		})
		if hashCalls != 1 || !repLazy.DaemonBinaryDrift {
			t.Fatalf("expected lazy CLISHA256Func to run once and detect drift, calls=%d rep=%+v", hashCalls, repLazy)
		}
	})
}

func TestComputeFileSHA256AndWakeHubBuildInfo(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	bin := filepath.Join(tmp, "opskit")
	if err := os.WriteFile(bin, []byte("hello-opskit"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum, err := ComputeFileSHA256(bin)
	if err != nil {
		t.Fatalf("ComputeFileSHA256: %v", err)
	}
	if len(sum) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %q", sum)
	}

	dataDir := filepath.Join(tmp, "data")
	hub := NewWakeHub("", "mac-test")
	hub.SetBuildInfo("0.1.0", "c019697", bin, sum)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- hub.Start(ctx, dataDir)
	}()

	var st DaemonState
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		if read, rerr := ReadDaemonState(dataDir); rerr == nil && read.Port > 0 {
			st = read
			break
		}
		select {
		case err := <-done:
			t.Fatalf("WakeHub.Start exited early: %v", err)
		case <-deadline.C:
			t.Fatal("timed out waiting for WakeHub daemon.json")
		case <-ticker.C:
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("WakeHub.Start: %v", err)
	}
	if st.Version != "0.1.0" || st.Commit != "c019697" || st.BinaryPath != bin || st.BinarySHA256 != sum {
		t.Fatalf("expected build provenance persisted in daemon.json, got %+v", st)
	}
}

func TestInspectStalenessDirectPipeline(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	dataDir := filepath.Join(tmp, "data")
	cfgDir := filepath.Join(tmp, "config")
	for _, d := range []string{homeDir, dataDir, cfgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	manifestBin := filepath.Join(tmp, "installed-opskit")
	altCLI := filepath.Join(tmp, "alt-opskit")
	for _, p := range []string{manifestBin, altCLI} {
		if err := os.WriteFile(p, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Render a Linux systemd unit in homeDir/.config/systemd/user so InspectStaleness probes via HomeDir/ConfigDir/DataDir.
	unitDir := filepath.Join(homeDir, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	unit := "[Unit]\nDescription=test\n\n[Service]\nExecStart=\"" + filepath.ToSlash(manifestBin) + "\" daemon run --poll-seconds 15\n"
	if err := os.WriteFile(filepath.Join(unitDir, "opskit-daemon.service"), []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Stopped manifest + matching ExecutableFunc -> DaemonStopped=true, PathShadowed=false.
	repStopped := InspectStaleness(context.Background(), InspectStalenessOptions{
		DataDir:        dataDir,
		ConfigDir:      cfgDir,
		HomeDir:        homeDir,
		TargetOS:       "linux",
		ExecutableFunc: func() (string, error) { return manifestBin, nil },
		LookPath:       func(string) (string, error) { return manifestBin, nil },
	})
	if !repStopped.DaemonStopped || repStopped.PathShadowed || !repStopped.Stale {
		t.Fatalf("expected DaemonStopped without PathShadowed, got %+v", repStopped)
	}

	// 2. Alternate ExecutableFunc -> PathShadowed=true even when LookPath matches manifestBin.
	repShadow := InspectStaleness(context.Background(), InspectStalenessOptions{
		DataDir:        dataDir,
		ConfigDir:      cfgDir,
		HomeDir:        homeDir,
		TargetOS:       "linux",
		ExecutableFunc: func() (string, error) { return altCLI, nil },
		LookPath:       func(string) (string, error) { return manifestBin, nil },
	})
	if !repShadow.PathShadowed || !repShadow.DaemonStopped {
		t.Fatalf("expected PathShadowed + DaemonStopped for alternate ExecutableFunc, got %+v", repShadow)
	}

	// 3. A unit that names another data directory is another installation's
	// daemon: it must neither make this one "stopped" nor "shadowed".
	otherUnit := unit + "Environment=\"OPSKIT_DATA_DIR=" + filepath.ToSlash(filepath.Join(tmp, "another-installation")) + "\"\n"
	if err := os.WriteFile(filepath.Join(unitDir, "opskit-daemon.service"), []byte(otherUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	repOther := InspectStaleness(context.Background(), InspectStalenessOptions{
		DataDir:        dataDir,
		ConfigDir:      cfgDir,
		HomeDir:        homeDir,
		TargetOS:       "linux",
		ExecutableFunc: func() (string, error) { return altCLI, nil },
		LookPath:       func(string) (string, error) { return altCLI, nil },
	})
	if repOther.DaemonStopped || repOther.PathShadowed || repOther.ManifestBinaryPath != "" {
		t.Fatalf("a unit serving another data directory must not count for this one, got %+v", repOther)
	}
}

// TestInspectStalenessWindowsTaskOpensWindow reads the installed Windows task: a
// task that names opskit.exe as its command (written by an older opskit) is
// reported; the headless task that install writes now is not.
func TestInspectStalenessWindowsTaskOpensWindow(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	bin := `C:\bin\opskit.exe`
	headless, err := service.RenderTaskSchedulerXML(service.ServiceSpec{BinaryPath: bin, DataDir: dataDir, WindowsUserID: "S-1-5-21-1-2-3-1001"})
	if err != nil {
		t.Fatal(err)
	}
	oldForm := strings.Replace(headless, "<Command>%SystemRoot%\\System32\\conhost.exe</Command>", "<Command>"+bin+"</Command>", 1)
	oldForm = strings.Replace(oldForm, "--headless &#34;"+bin+"&#34; ", "", 1)
	if oldForm == headless || strings.Contains(oldForm, "conhost") {
		t.Fatalf("could not derive the old task form from:\n%s", headless)
	}
	for _, tc := range []struct {
		name        string
		manifest    string
		opensWindow bool
	}{
		{"old_form", oldForm, true},
		{"headless", headless, false},
	} {
		manifestDir := filepath.Join(tmp, tc.name)
		if err := os.MkdirAll(manifestDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(manifestDir, service.WindowsTaskName+".xml"), []byte(tc.manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		lockHeld := true
		rep := InspectStaleness(context.Background(), InspectStalenessOptions{
			DataDir:          dataDir,
			TargetOS:         "windows",
			ServiceOptions:   &service.Options{TargetOS: "windows", ManifestDir: manifestDir, Spec: service.ServiceSpec{DataDir: dataDir}},
			ServiceRunning:   true,
			LockHeldOverride: &lockHeld,
			ExecutableFunc:   func() (string, error) { return bin, nil },
		})
		if rep.ServiceOpensWindow != tc.opensWindow || rep.Stale != tc.opensWindow || rep.ManifestBinaryPath != bin {
			t.Fatalf("%s: got %+v, want ServiceOpensWindow=%t and manifest binary %q", tc.name, rep, tc.opensWindow, bin)
		}
	}
}
