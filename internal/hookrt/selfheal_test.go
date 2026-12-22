package hookrt_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/service"
)

func setupInstalledStoppedManifest(t *testing.T) (homeDir, dataDir, cfgDir, repoDir string) {
	t.Helper()
	tmp := t.TempDir()
	homeDir = filepath.Join(tmp, "home")
	dataDir = filepath.Join(tmp, "data")
	cfgDir = filepath.Join(tmp, "config")
	repoDir = filepath.Join(tmp, "repo")
	for _, d := range []string{homeDir, dataDir, cfgDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("profile: standard\nversion: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	svcOpts := service.Options{
		TargetOS: runtime.GOOS,
		HomeDir:  homeDir,
		Spec: service.ServiceSpec{
			BinaryPath: exePath,
			HomeDir:    homeDir,
			ConfigDir:  cfgDir,
			DataDir:    dataDir,
		},
	}
	mgr, err := service.NewManagerForOS(runtime.GOOS)
	if err != nil {
		t.Fatalf("NewManagerForOS: %v", err)
	}
	manifestPath, err := mgr.ManifestPath(svcOpts)
	if err != nil {
		t.Fatalf("ManifestPath: %v", err)
	}
	var manifestBody string
	switch runtime.GOOS {
	case "darwin":
		manifestBody, err = service.RenderLaunchdPlist(svcOpts.Spec)
	case "windows":
		manifestBody, err = service.RenderTaskSchedulerXML(svcOpts.Spec)
	default:
		manifestBody, err = service.RenderSystemdUnit(svcOpts.Spec)
	}
	if err != nil {
		t.Fatalf("render manifest: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, []byte(manifestBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return homeDir, dataDir, cfgDir, repoDir
}

func TestSessionStartAlwaysOnDaemonSelfHeal(t *testing.T) {
	t.Parallel()

	homeDir, dataDir, cfgDir, repoDir := setupInstalledStoppedManifest(t)
	res := paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return homeDir, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			default:
				return "", false
			}
		},
	}

	var triggeredArgs [][]string
	runOnce := func() string {
		var out, errBuf bytes.Buffer
		stdin := strings.NewReader(`{"cwd":"` + filepath.ToSlash(repoDir) + `"}`)
		code := hookrt.Run(hookrt.Options{
			Harness:  "claude",
			Event:    "SessionStart",
			Version:  "0.1.0",
			Commit:   "be95cdd",
			HomeDir:  homeDir,
			DataDir:  dataDir,
			Resolver: &res,
			SelfHealStartFunc: func(bin string, args []string) error {
				triggeredArgs = append(triggeredArgs, args)
				return nil
			},
			AnalysisTimeout: testAnalysisTimeout,
		}, stdin, &out, &errBuf)
		if code != 0 {
			t.Fatalf("hookrt.Run SessionStart exit=%d stderr=%s", code, errBuf.String())
		}
		return out.String()
	}

	firstOut := runOnce()
	if len(triggeredArgs) != 1 {
		t.Fatalf("expected 1 background daemon self-heal trigger, got %d (out=%s)", len(triggeredArgs), firstOut)
	}
	if strings.Join(triggeredArgs[0], " ") != "daemon restart --if-installed" {
		t.Fatalf("unexpected restart args: %v", triggeredArgs[0])
	}
	if !strings.Contains(firstOut, "installed daemon service is not running") {
		t.Fatalf("expected stopped-daemon warning in SessionStart output, got:\n%s", firstOut)
	}
	if !strings.Contains(firstOut, "daemon self-heal: triggered background restart (stopped)") {
		t.Fatalf("expected self-heal confirmation in SessionStart output, got:\n%s", firstOut)
	}

	// Second SessionStart within cooldown does NOT double-spawn restart.
	_ = runOnce()
	if len(triggeredArgs) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate self-heal spawn, got %d", len(triggeredArgs))
	}
}

func TestSessionStartSelfHealTestModeAndErrorSurfacing(t *testing.T) {
	t.Parallel()

	t.Run("OPSKIT_TEST_MODE_suppresses_implicit_spawn", func(t *testing.T) {
		homeDir, dataDir, cfgDir, repoDir := setupInstalledStoppedManifest(t)
		res := paths.Resolver{
			GOOS:    runtime.GOOS,
			HomeDir: func() (string, error) { return homeDir, nil },
			LookupEnv: func(k string) (string, bool) {
				switch k {
				case "OPSKIT_DATA_DIR":
					return dataDir, true
				case "OPSKIT_CONFIG_DIR":
					return cfgDir, true
				case "OPSKIT_TEST_MODE":
					return "1", true
				default:
					return "", false
				}
			},
		}
		var out, errBuf bytes.Buffer
		stdin := strings.NewReader(`{"cwd":"` + filepath.ToSlash(repoDir) + `"}`)
		code := hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "SessionStart",
			Version:         "0.1.0",
			Commit:          "be95cdd",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			Resolver:        &res,
			AnalysisTimeout: testAnalysisTimeout,
		}, stdin, &out, &errBuf)
		if code != 0 {
			t.Fatalf("hookrt.Run exit=%d stderr=%s", code, errBuf.String())
		}
		if strings.Contains(out.String(), "daemon self-heal:") {
			t.Fatalf("expected OPSKIT_TEST_MODE=1 to suppress implicit self-heal, got:\n%s", out.String())
		}
	})

	t.Run("surfaces_self_heal_error_to_warnings_and_stderr", func(t *testing.T) {
		homeDir, dataDir, cfgDir, repoDir := setupInstalledStoppedManifest(t)
		res := paths.Resolver{
			GOOS:    runtime.GOOS,
			HomeDir: func() (string, error) { return homeDir, nil },
			LookupEnv: func(k string) (string, bool) {
				switch k {
				case "OPSKIT_DATA_DIR":
					return dataDir, true
				case "OPSKIT_CONFIG_DIR":
					return cfgDir, true
				default:
					return "", false
				}
			},
		}
		var out, errBuf bytes.Buffer
		stdin := strings.NewReader(`{"cwd":"` + filepath.ToSlash(repoDir) + `"}`)
		code := hookrt.Run(hookrt.Options{
			Harness:  "claude",
			Event:    "SessionStart",
			Version:  "0.1.0",
			Commit:   "be95cdd",
			HomeDir:  homeDir,
			DataDir:  dataDir,
			Resolver: &res,
			SelfHealStartFunc: func(string, []string) error {
				return errors.New("restart-exec-failed")
			},
			AnalysisTimeout: testAnalysisTimeout,
		}, stdin, &out, &errBuf)
		if code != 0 {
			t.Fatalf("hookrt.Run exit=%d stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "daemon self-heal failed (stopped): restart-exec-failed") {
			t.Fatalf("expected self-heal error surfaced in context warnings, got:\n%s", out.String())
		}
		if !strings.Contains(errBuf.String(), "restart-exec-failed") {
			t.Fatalf("expected self-heal error surfaced on stderr, got:\n%s", errBuf.String())
		}
	})
}
