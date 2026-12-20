package doctor_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/service"
)

func testResolver(homeDir, cfgDir, dataDir string) paths.Resolver {
	return paths.Resolver{
		GOOS: "linux",
		HomeDir: func() (string, error) {
			return homeDir, nil
		},
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, cfgDir != ""
			case "OPSKIT_DATA_DIR":
				return dataDir, dataDir != ""
			default:
				return "", false
			}
		},
	}
}

func TestDaemonHealthCheckStates(t *testing.T) {
	ctx := context.Background()

	t.Run("standalone without cockpit returns pass absent", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		manifestDir := filepath.Join(root, "manifests")
		res := testResolver(home, cfgDir, dataDir)

		chk := doctor.NewDaemonHealthCheck(res, cfgDir, dataDir, home, service.Options{
			TargetOS:    "linux",
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return nil, errors.New("not loaded")
			},
		})
		got := chk.Run(ctx)
		if got.ID != "daemon.service" || got.Status != doctor.StatusPass || got.Mechanism != doctor.MechAbsent {
			t.Fatalf("unexpected standalone result: %+v", got)
		}
		if got.Hint == "" || !strings.Contains(got.Message, "standalone") {
			t.Fatalf("expected standalone message and helpful hint, got: %+v", got)
		}
	})

	t.Run("cockpit configured without running daemon returns warn absent", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		manifestDir := filepath.Join(root, "manifests")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\ncockpit:\n  api_url: https://cockpit.example.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, cfgDir, dataDir)

		chk := doctor.NewDaemonHealthCheck(res, cfgDir, dataDir, home, service.Options{
			TargetOS:    "linux",
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return nil, errors.New("not loaded")
			},
		})
		got := chk.Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechAbsent {
			t.Fatalf("unexpected cockpit-configured result: %+v", got)
		}
	})

	t.Run("manifest installed but not running returns warn armed", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		manifestDir := filepath.Join(root, "manifests")
		if err := os.MkdirAll(manifestDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(manifestDir, service.SystemdUnitName), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, cfgDir, dataDir)

		chk := doctor.NewDaemonHealthCheck(res, cfgDir, dataDir, home, service.Options{
			TargetOS:    "linux",
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
			},
		})
		got := chk.Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
			t.Fatalf("expected warn/armed for installed manifest, got: %+v", got)
		}
	})

	t.Run("stale daemon.json without lock returns warn armed", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		manifestDir := filepath.Join(root, "manifests")
		if _, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{
			PID:     999999,
			Port:    43210,
			BaseURL: "http://127.0.0.1:43210",
		}); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, cfgDir, dataDir)

		chk := doctor.NewDaemonHealthCheck(res, cfgDir, dataDir, home, service.Options{
			TargetOS:    "linux",
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return nil, errors.New("not loaded")
			},
		})
		got := chk.Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
			t.Fatalf("expected warn/armed for stale daemon.json, got: %+v", got)
		}
		if !strings.Contains(got.Message, "stale") {
			t.Fatalf("expected stale message, got: %q", got.Message)
		}
	})

	t.Run("active daemon lock returns pass live", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		manifestDir := filepath.Join(root, "manifests")
		dPaths := daemon.StatePaths(dataDir)

		lock, err := daemon.AcquireDaemonLock(dPaths.Lock)
		if err != nil {
			t.Fatalf("AcquireDaemonLock: %v", err)
		}
		defer func() { _ = lock.Release() }()

		if _, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{
			PID:     os.Getpid(),
			Port:    43211,
			BaseURL: "http://127.0.0.1:43211",
		}); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, cfgDir, dataDir)

		chk := doctor.NewDaemonHealthCheck(res, cfgDir, dataDir, home, service.Options{
			TargetOS:    "linux",
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=" + strconv.Itoa(os.Getpid()) + "\n"), nil
			},
		})
		got := chk.Run(ctx)
		if got.Status != doctor.StatusPass || got.Mechanism != doctor.MechLive {
			t.Fatalf("expected pass/live for active daemon, got: %+v", got)
		}
	})
}

func TestDaemonSpoolCheck(t *testing.T) {
	ctx := context.Background()

	t.Run("uninitialized spool returns pass absent without creating dirs", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		res := testResolver(root, root, dataDir)

		got := doctor.NewDaemonSpoolCheck(res, dataDir).Run(ctx)
		if got.ID != "daemon.spool" || got.Status != doctor.StatusPass || got.Mechanism != doctor.MechAbsent {
			t.Fatalf("unexpected uninitialized spool result: %+v", got)
		}
		if _, err := os.Stat(daemon.StatePaths(dataDir).SpoolDir); !os.IsNotExist(err) {
			t.Fatalf("expected spool dir not to be created during read-only check, stat err=%v", err)
		}
	})

	t.Run("empty initialized spool returns pass live", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		dPaths := daemon.StatePaths(dataDir)
		if _, err := daemon.NewSpool(dPaths.SpoolDir); err != nil {
			t.Fatal(err)
		}
		res := testResolver(root, root, dataDir)

		got := doctor.NewDaemonSpoolCheck(res, dataDir).Run(ctx)
		if got.Status != doctor.StatusPass || got.Mechanism != doctor.MechLive {
			t.Fatalf("expected pass/live for empty spool, got: %+v", got)
		}
	})

	t.Run("pending and deadletter items warn with counts and path without leaking payloads", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		dPaths := daemon.StatePaths(dataDir)
		sp, err := daemon.NewSpool(dPaths.SpoolDir)
		if err != nil {
			t.Fatal(err)
		}
		const sensitiveSaid = "confidential-turn-payload-alpha-bravo"
		if err := sp.CommitPending(daemon.SpooledDone{
			TurnID:    "turn-secret-001",
			MachineID: "mac-example",
			Room:      "private-room",
			Handle:    "agent-handle",
			OK:        true,
			Said:      sensitiveSaid,
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp.MoveDeadLetter(daemon.SpooledDone{
			TurnID:    "turn-secret-002",
			MachineID: "mac-example",
			OK:        false,
			Said:      sensitiveSaid,
			LastError: "http 400",
		}); err != nil {
			t.Fatal(err)
		}
		if err := sp.CommitPending(daemon.SpooledDone{
			TurnID:    "turn-secret-003",
			MachineID: "mac-example",
			OK:        true,
			Said:      sensitiveSaid,
		}); err != nil {
			t.Fatal(err)
		}

		res := testResolver(root, root, dataDir)
		got := doctor.NewDaemonSpoolCheck(res, dataDir).Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
			t.Fatalf("expected warn/armed, got: %+v", got)
		}
		if !strings.Contains(got.Message, "2 pending, 1 deadletter") || !strings.Contains(got.Message, dPaths.SpoolDir) {
			t.Fatalf("expected counts and spool path in message, got: %q", got.Message)
		}
		raw, _ := json.Marshal(got)
		s := string(raw)
		for _, forbidden := range []string{sensitiveSaid, "turn-secret-001", "turn-secret-002", "private-room", "agent-handle"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("spool check leaked %q in output: %s", forbidden, s)
			}
		}
	})
}

func TestLegacyRelayCheck(t *testing.T) {
	ctx := context.Background()

	t.Run("clean home returns pass absent", func(t *testing.T) {
		home := t.TempDir()
		res := testResolver(home, home, home)
		got := doctor.NewLegacyRelayCheck(res, home).Run(ctx)
		if got.ID != "daemon.legacy_relay" || got.Status != doctor.StatusPass || got.Mechanism != doctor.MechAbsent {
			t.Fatalf("expected pass/absent for clean home, got: %+v", got)
		}
	})

	t.Run("legacy launchagent plist warns", func(t *testing.T) {
		home := t.TempDir()
		plist := filepath.Join(home, "Library", "LaunchAgents", "com.claude-ops.rooms-relay.plist")
		if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, home, home)
		got := doctor.NewLegacyRelayCheck(res, home).Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
			t.Fatalf("expected warn/armed for legacy plist, got: %+v", got)
		}
		if !strings.Contains(got.Hint, "bootout") {
			t.Fatalf("expected cutover hint, got: %q", got.Hint)
		}
	})

	t.Run("active legacy relay lock warns with pid", func(t *testing.T) {
		home := t.TempDir()
		lockDir := filepath.Join(home, ".claude", "claude-ops", "state", "rooms-relay", "relay.lock")
		if err := os.MkdirAll(lockDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockDir, "pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, home, home)
		got := doctor.NewLegacyRelayCheck(res, home).Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
			t.Fatalf("expected warn/armed for active legacy relay lock, got: %+v", got)
		}
		if !strings.Contains(got.Message, strconv.Itoa(os.Getpid())) {
			t.Fatalf("expected active PID in message, got: %q", got.Message)
		}
	})
}

func TestCockpitSecretsCheck(t *testing.T) {
	ctx := context.Background()

	t.Run("no profile.yaml returns pass absent", func(t *testing.T) {
		root := t.TempDir()
		res := testResolver(root, root, root)
		got := doctor.NewCockpitSecretsCheck(res, root).Run(ctx)
		if got.ID != "cockpit.secrets" || got.Status != doctor.StatusPass || got.Mechanism != doctor.MechAbsent {
			t.Fatalf("expected pass/absent without profile.yaml, got: %+v", got)
		}
	})

	t.Run("profile without secret refs returns pass absent", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "profile.yaml"), []byte("version: 1\ndefault_profile: solo\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := testResolver(root, root, root)
		got := doctor.NewCockpitSecretsCheck(res, root).Run(ctx)
		if got.Status != doctor.StatusPass || got.Mechanism != doctor.MechAbsent {
			t.Fatalf("expected pass/absent with zero refs, got: %+v", got)
		}
	})

	t.Run("all configured cockpit and mcp refs met returns pass live without leaking values", func(t *testing.T) {
		root := t.TempDir()
		const dummyReadSecret = "dummy-read-secret-alpha-bravo"
		const dummyIngestSecret = "dummy-ingest-secret-charlie-delta"
		const dummyMCPSecret = "dummy-mcp-secret-echo-foxtrot"

		secFile := filepath.Join(root, "secrets.env")
		if err := os.WriteFile(secFile, []byte("READ_TOK="+dummyReadSecret+"\nMCP_TOK="+dummyMCPSecret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OPSKIT_TEST_INGEST_TOK", dummyIngestSecret)

		profileYAML := strings.Join([]string{
			"version: 1",
			"cockpit:",
			"  api_url: https://cockpit.example.com",
			"  read_token_ref: file:" + secFile + "#READ_TOK",
			"  ingest_token_ref: env.OPSKIT_TEST_INGEST_TOK",
			"mcps:",
			"  demo:",
			"    command: opskit",
			"    args: [\"mcp\"]",
			"    env_refs:",
			"      DEMO_API_TOKEN: file:" + secFile + "#MCP_TOK",
			"",
		}, "\n")
		if err := os.WriteFile(filepath.Join(root, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		res := testResolver(root, root, root)
		got := doctor.NewCockpitSecretsCheck(res, root, secrets.NewDefaultRegistry()).Run(ctx)
		if got.Status != doctor.StatusPass || got.Mechanism != doctor.MechLive {
			t.Fatalf("expected pass/live when all refs met, got: %+v", got)
		}

		raw, _ := json.Marshal(got)
		s := string(raw)
		for _, secretVal := range []string{dummyReadSecret, dummyIngestSecret, dummyMCPSecret} {
			if strings.Contains(s, secretVal) {
				t.Fatalf("cockpit.secrets leaked secret value %q: %s", secretVal, s)
			}
		}
	})

	t.Run("unmet secret refs return warn armed naming ref key and scheme hints", func(t *testing.T) {
		root := t.TempDir()
		t.Setenv("BWS_ACCESS_TOKEN", "")
		t.Setenv("OPSKIT_MISSING_ENV_TOK", "")

		profileYAML := strings.Join([]string{
			"version: 1",
			"cockpit:",
			"  api_url: https://cockpit.example.com",
			"  read_token_ref: env.OPSKIT_MISSING_ENV_TOK",
			"  admin_token_ref: bws:11111111-2222-3333-4444-555555555555",
			"mcps:",
			"  demo:",
			"    command: opskit",
			"    env_refs:",
			"      API_KEY: file:" + filepath.Join(root, "missing.env") + "#API_KEY",
			"",
		}, "\n")
		if err := os.WriteFile(filepath.Join(root, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		res := testResolver(root, root, root)
		got := doctor.NewCockpitSecretsCheck(res, root, secrets.NewDefaultRegistry()).Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
			t.Fatalf("expected warn/armed for unmet refs, got: %+v", got)
		}
		for _, wantKey := range []string{"cockpit.read_token_ref", "cockpit.admin_token_ref", "mcps.demo.env_refs.API_KEY"} {
			if !strings.Contains(got.Message, wantKey) {
				t.Fatalf("expected unmet key %q in message %q", wantKey, got.Message)
			}
		}
		for _, wantScheme := range []string{"file:", "keychain:", "credman:", "bws:"} {
			if !strings.Contains(got.Hint, wantScheme) {
				t.Fatalf("expected scheme hint %q in %q", wantScheme, got.Hint)
			}
		}
	})

	t.Run("nil registry loads equip.yaml for BWS bootstrap instead of bare NewDefaultRegistry", func(t *testing.T) {
		root := t.TempDir()
		t.Setenv("BWS_ACCESS_TOKEN", "")

		profileYAML := strings.Join([]string{
			"version: 1",
			"cockpit:",
			"  api_url: https://cockpit.example.com",
			"  read_token_ref: bws:11111111-2222-3333-4444-555555555555",
			"",
		}, "\n")
		if err := os.WriteFile(filepath.Join(root, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		equipYAML := strings.Join([]string{
			"version: 1",
			"secrets:",
			"  BWS_ACCESS_TOKEN: file:" + filepath.Join(root, "missing-bootstrap.env") + "#BWS_TOK",
			"",
		}, "\n")
		if err := os.WriteFile(filepath.Join(root, "equip.yaml"), []byte(equipYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		res := testResolver(root, root, root)
		got := doctor.NewCockpitSecretsCheck(res, root).Run(ctx)
		if got.Status != doctor.StatusWarn {
			t.Fatalf("expected StatusWarn for missing bootstrap file, got %+v", got)
		}
		raw, _ := json.Marshal(got.Details)
		if !strings.Contains(string(raw), "BWS_ACCESS_TOKEN bootstrap failed") {
			t.Fatalf("expected NewCockpitSecretsCheck to wire equip.yaml BWS bootstrap, got details=%s", string(raw))
		}
	})

	t.Run("corrupt equip.yaml fails closed", func(t *testing.T) {
		root := t.TempDir()
		profileYAML := "version: 1\ncockpit:\n  api_url: https://cockpit.example.com\n  read_token_ref: env.OPSKIT_TEST_TOK\n"
		if err := os.WriteFile(filepath.Join(root, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "equip.yaml"), []byte("version: [broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := testResolver(root, root, root)
		got := doctor.NewCockpitSecretsCheck(res, root).Run(ctx)
		if got.Status != doctor.StatusFail || got.Mechanism != doctor.MechPresentInert {
			t.Fatalf("expected fail/present-inert on corrupt equip.yaml, got %+v", got)
		}
	})

	t.Run("symlinked equip.yaml fails closed", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		profileYAML := "version: 1\ncockpit:\n  api_url: https://cockpit.example.com\n  read_token_ref: bws:11111111-2222-3333-4444-555555555555\n"
		if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(root, "outside-equip.yaml")
		if err := os.WriteFile(outside, []byte("version: 1\nsecrets:\n  BWS_ACCESS_TOKEN: file:/tmp/tok#K\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(cfgDir, "equip.yaml")); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable on Windows without developer mode: %v", err)
			}
			t.Fatalf("os.Symlink equip.yaml: %v", err)
		}
		res := testResolver(root, cfgDir, root)
		got := doctor.NewCockpitSecretsCheck(res, cfgDir).Run(ctx)
		if got.Status != doctor.StatusFail || got.Mechanism != doctor.MechPresentInert || !strings.Contains(strings.ToLower(got.Message), "symlink") {
			t.Fatalf("expected fail-closed symlink rejection in NewCockpitSecretsCheck, got %+v", got)
		}
	})
}

func TestNewDaemonChecksRunsDeterministicallyViaRunner(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	res := testResolver(home, cfgDir, dataDir)

	chks := doctor.NewDaemonChecks(context.Background(), res, cfgDir, dataDir, home)
	if len(chks) != 4 {
		t.Fatalf("expected 4 daemon checks, got %d", len(chks))
	}

	runner := doctor.NewRunner(chks...)
	rep := runner.RunAll(context.Background())
	if rep.Summary.Total != 4 {
		t.Fatalf("expected 4 total checks in report, got %+v", rep.Summary)
	}
	wantOrder := []string{"cockpit.secrets", "daemon.legacy_relay", "daemon.service", "daemon.spool"}
	for i, wantID := range wantOrder {
		if rep.Checks[i].ID != wantID {
			t.Fatalf("check[%d].ID = %q, want %q", i, rep.Checks[i].ID, wantID)
		}
	}
}

func TestDaemonHealthCheckStaleness(t *testing.T) {
	ctx := context.Background()

	t.Run("active_daemon_binary_mismatch_warns", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		manifestDir := filepath.Join(root, "manifests")
		dPaths := daemon.StatePaths(dataDir)

		lock, err := daemon.AcquireDaemonLock(dPaths.Lock)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Release() }()

		if _, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{
			PID:          os.Getpid(),
			Port:         43211,
			BaseURL:      "http://127.0.0.1:43211",
			Version:      "0.1.0",
			Commit:       "952dee7",
			BinarySHA256: "old0000000000000",
		}); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, cfgDir, dataDir)
		chk := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
			Version:   "0.1.0",
			Commit:    "c019697",
			CLISHA256: "new1111111111111",
			ServiceOpts: []service.Options{{
				TargetOS:    "linux",
				ManifestDir: manifestDir,
				Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
					return []byte("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=" + strconv.Itoa(os.Getpid()) + "\n"), nil
				},
			}},
		})
		got := chk.Run(ctx)
		if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed || !strings.Contains(got.Message, "stale") {
			t.Fatalf("expected warn/armed for stale active daemon, got %+v", got)
		}
	})

	t.Run("dev_repo_head_lag_warns_only_inside_opskit_with_real_commit", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		repo := filepath.Join(root, "ops-kit")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module github.com/hive-controls/ops-kit\n\ngo 1.26.3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		res := testResolver(home, cfgDir, dataDir)

		chkLag := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
			Version:     "0.1.0-4-g952dee7",
			Commit:      "952dee7",
			RepoRoot:    repo,
			FullHeadSHA: "c019697a1b2c3d4e5f60718293a4b5c6d7e8f901",
			ServiceOpts: []service.Options{{
				TargetOS:    "linux",
				ManifestDir: filepath.Join(root, "manifests"),
				Exec:        func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
			}},
		})
		got := chkLag.Run(ctx)
		if got.Status != doctor.StatusWarn || !strings.Contains(got.Message, "make install") && !strings.Contains(got.Hint, "make install") {
			t.Fatalf("expected warn with make install hint, got %+v", got)
		}

		// A release install (what a stranger has) inside a clone whose HEAD differs gets no lag warning at all.
		chkRelease := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
			Version:     "0.1.0-rc1",
			Commit:      "952dee7",
			RepoRoot:    repo,
			FullHeadSHA: "c019697a1b2c3d4e5f60718293a4b5c6d7e8f901",
			ServiceOpts: []service.Options{{
				TargetOS:    "linux",
				ManifestDir: filepath.Join(root, "manifests"),
				Exec:        func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
			}},
		})
		gotRelease := chkRelease.Run(ctx)
		if gotRelease.Status == doctor.StatusWarn || strings.Contains(gotRelease.Message, "lags") ||
			strings.Contains(gotRelease.Message, "make install") || strings.Contains(gotRelease.Hint, "make install") {
			t.Fatalf("a release build must not warn about the clone's HEAD, got %+v", gotRelease)
		}

		// dev/none suppresses Check (c) cleanly.
		chkDev := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
			Version:     "dev",
			Commit:      "none",
			RepoRoot:    repo,
			FullHeadSHA: "c019697a1b2c3d4e5f60718293a4b5c6d7e8f901",
			ServiceOpts: []service.Options{{
				TargetOS:    "linux",
				ManifestDir: filepath.Join(root, "manifests"),
				Exec:        func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
			}},
		})
		gotDev := chkDev.Run(ctx)
		if gotDev.Status != doctor.StatusPass {
			t.Fatalf("expected StatusPass when Version=dev/Commit=none, got %+v", gotDev)
		}
	})
}

func TestDaemonHealthCheckUpdateNotice(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	manifestDir := filepath.Join(root, "manifests")
	res := testResolver(home, cfgDir, dataDir)

	if err := daemon.WriteUpdateCheck(dataDir, daemon.UpdateCheckState{
		Version:         1,
		CheckedAt:       "2026-12-05T00:00:00Z",
		CurrentVersion:  "0.1.0",
		LatestVersion:   "v0.2.0",
		ReleaseURL:      "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
		UpdateAvailable: true,
	}); err != nil {
		t.Fatalf("WriteUpdateCheck: %v", err)
	}

	svcOpts := []service.Options{{
		TargetOS:    "linux",
		ManifestDir: manifestDir,
		Exec:        func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
	}}

	// Exact 4 checks preserved.
	if chks := doctor.NewDaemonChecksWithConfig(ctx, res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
		Version:     "0.1.0",
		ServiceOpts: svcOpts,
	}); len(chks) != 4 {
		t.Fatalf("expected exact 4 daemon checks, got %d", len(chks))
	}

	// Older live Version emits non-fatal StatusWarn + opskit upgrade --dry-run hint.
	gotOld := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
		Version:     "0.1.0",
		ServiceOpts: svcOpts,
	}).Run(ctx)
	if gotOld.Status != doctor.StatusWarn {
		t.Fatalf("expected non-fatal StatusWarn when update available, got %+v", gotOld)
	}
	if !strings.Contains(gotOld.Message, "opskit update available: 0.1.0 -> v0.2.0") || !strings.Contains(gotOld.Hint, "opskit upgrade --dry-run") {
		t.Fatalf("expected update notice and upgrade hint, got msg=%q hint=%q", gotOld.Message, gotOld.Hint)
	}
	if _, ok := gotOld.Details["update_check"]; !ok {
		t.Fatalf("the build that made the stored result must show it, details=%v", gotOld.Details)
	}

	// Upgraded live Version suppresses stale cached update notice immediately.
	gotUpgraded := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
		Version:     "v0.2.0",
		ServiceOpts: svcOpts,
	}).Run(ctx)
	if gotUpgraded.Status != doctor.StatusPass {
		t.Fatalf("expected StatusPass after upgrade suppresses stale notice, got %+v", gotUpgraded)
	}
	if strings.Contains(gotUpgraded.Message, "update available") {
		t.Fatalf("unexpected stale update notice after upgrade: %q", gotUpgraded.Message)
	}

	// Non-semver dev Version also suppresses update notice.
	gotDev := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
		Version:     "dev",
		ServiceOpts: svcOpts,
	}).Run(ctx)
	if gotDev.Status != doctor.StatusPass || strings.Contains(gotDev.Message, "update available") {
		t.Fatalf("expected StatusPass without update notice for dev build, got %+v", gotDev)
	}
	// A stored result describes the build that made it: another build shows none.
	for name, got := range map[string]doctor.CheckResult{"dev": gotDev, "upgraded": gotUpgraded} {
		if _, ok := got.Details["update_check"]; ok {
			t.Fatalf("%s build shows the stored result of another build: %v", name, got.Details["update_check"])
		}
	}
}

func TestDaemonHealthCheckStoppedNonDuplicateReasonsAndPathShadowing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	manifestDir := filepath.Join(root, "manifests")
	for _, d := range []string{home, cfgDir, dataDir, manifestDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	manifestBin := filepath.Join(root, "old-opskit")
	pathBin := filepath.Join(root, "new-opskit")
	for _, p := range []string{manifestBin, pathBin} {
		if err := os.WriteFile(p, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	unit, err := service.RenderSystemdUnit(service.ServiceSpec{
		BinaryPath: manifestBin,
		DataDir:    dataDir,
		ConfigDir:  cfgDir,
		HomeDir:    home,
	})
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	if err := os.WriteFile(filepath.Join(manifestDir, service.SystemdUnitName), []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}

	res := testResolver(home, cfgDir, dataDir)
	got := doctor.NewDaemonHealthCheckWithConfig(res, cfgDir, dataDir, home, doctor.DaemonHealthConfig{
		Version:  "0.1.0",
		Commit:   "be95cdd",
		LookPath: func(string) (string, error) { return pathBin, nil },
		ServiceOpts: []service.Options{{
			TargetOS:    "linux",
			ManifestDir: manifestDir,
			Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
			},
		}},
	}).Run(ctx)

	if got.Status != doctor.StatusWarn || got.Mechanism != doctor.MechArmed {
		t.Fatalf("expected warn/armed for stopped shadowed manifest, got %+v", got)
	}
	if strings.Contains(got.Message, daemon.ReasonDaemonStopped) {
		t.Fatalf("expected NonStoppedReasons() to suppress duplicate stopped prose, got %q", got.Message)
	}
	if !strings.Contains(got.Message, "differs from daemon service binary") || !strings.Contains(got.Hint, "opskit daemon install") {
		t.Fatalf("expected PathShadowed detail and install hint, got msg=%q hint=%q", got.Message, got.Hint)
	}
}

// TestDaemonHealthCheckServiceIsPerDataDirectory pins the rule that the
// machine-wide OS service is evidence about a data directory only when its
// manifest names that directory, and that "live" needs a held daemon lock for
// this data directory. Each OS's unit format and status output is exercised.
func TestDaemonHealthCheckServiceIsPerDataDirectory(t *testing.T) {
	ctx := context.Background()
	// running status output per OS, with pid 0 (what Windows Task Scheduler gives).
	statusOut := map[string]string{
		"linux":   "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=0\n",
		"darwin":  "state = running\n",
		"windows": "Status:                               Running\n",
	}
	for _, targetOS := range []string{"linux", "darwin", "windows"} {
		targetOS := targetOS
		binary := "/opt/opskit/bin/opskit"
		if targetOS == "windows" {
			binary = `C:\opskit\opskit.exe`
		}
		setup := func(t *testing.T, serviceDataDir string, lock bool) (home, cfgDir, dataDir string, svc service.Options) {
			t.Helper()
			root := t.TempDir()
			home = filepath.Join(root, "home")
			cfgDir = filepath.Join(root, "cfg")
			dataDir = filepath.Join(root, "data")
			manifestDir := filepath.Join(root, "manifests")
			if err := os.MkdirAll(manifestDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if serviceDataDir == "" {
				serviceDataDir = dataDir
			} else if serviceDataDir == "other" {
				serviceDataDir = filepath.Join(root, "another-installation", "data")
			}
			svc = service.Options{
				TargetOS:    targetOS,
				HomeDir:     home,
				ManifestDir: manifestDir,
				Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
					return []byte(statusOut[targetOS]), nil
				},
			}
			install := svc
			// A fixed SID keeps the Windows task the same on every OS the test runs on.
			install.Spec = service.ServiceSpec{BinaryPath: binary, DataDir: serviceDataDir, ConfigDir: cfgDir, HomeDir: home, WindowsUserID: "S-1-5-21-1-2-3-1001"}
			if _, err := service.Install(ctx, install); err != nil {
				t.Fatalf("install manifest: %v", err)
			}
			if lock {
				l, err := daemon.AcquireDaemonLock(daemon.StatePaths(dataDir).Lock)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = l.Release() })
				if _, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{PID: os.Getpid(), Port: 43299, BaseURL: "http://127.0.0.1:43299"}); err != nil {
					t.Fatal(err)
				}
			}
			return home, cfgDir, dataDir, svc
		}
		run := func(home, cfgDir, dataDir string, svc service.Options) doctor.CheckResult {
			return doctor.NewDaemonHealthCheck(testResolver(home, cfgDir, dataDir), cfgDir, dataDir, home, svc).Run(ctx)
		}

		t.Run(targetOS+"/service of another data directory is not live", func(t *testing.T) {
			home, cfgDir, dataDir, svc := setup(t, "other", false)
			got := run(home, cfgDir, dataDir, svc)
			if got.Mechanism == doctor.MechLive || got.Mechanism != doctor.MechAbsent {
				t.Fatalf("a running service for another data directory must not read live, got %+v", got)
			}
			if !strings.Contains(got.Message, "different data directory") || strings.Contains(got.Message, "pid=0") {
				t.Fatalf("message must name the different data directory and never print pid=0: %q", got.Message)
			}
			if got.Details["service_data_dir_relation"] != string(service.DataDirOther) {
				t.Fatalf("details must carry the relation: %+v", got.Details)
			}
			if _, has := got.Details["pid"]; has {
				t.Fatalf("a foreign service's pid must not be attributed to this data directory: %+v", got.Details)
			}
		})

		t.Run(targetOS+"/service for this data directory without a lock is armed, not live", func(t *testing.T) {
			home, cfgDir, dataDir, svc := setup(t, "", false)
			got := run(home, cfgDir, dataDir, svc)
			if got.Mechanism != doctor.MechArmed || got.Status != doctor.StatusWarn {
				t.Fatalf("want warn/armed, got %+v", got)
			}
			if strings.Contains(got.Message, "pid=0") || !strings.Contains(got.Message, "no daemon lock") {
				t.Fatalf("message: %q", got.Message)
			}
		})

		t.Run(targetOS+"/held lock for this data directory is live", func(t *testing.T) {
			home, cfgDir, dataDir, svc := setup(t, "", true)
			got := run(home, cfgDir, dataDir, svc)
			if got.Mechanism != doctor.MechLive || got.Status != doctor.StatusPass {
				t.Fatalf("want pass/live with a held lock, got %+v", got)
			}
		})
	}
}

// On Windows the task's manifest lives in the data directory it serves. A task the
// OS runs with no manifest in this data directory is another installation's: this
// one has no daemon, and the check says so instead of reading the task as live.
func TestDaemonHealthCheckWindowsTaskWithNoManifestHereIsAnotherInstallations(t *testing.T) {
	root := t.TempDir()
	home, cfgDir, dataDir := filepath.Join(root, "home"), filepath.Join(root, "cfg"), filepath.Join(root, "data")
	chk := doctor.NewDaemonHealthCheck(testResolver(home, cfgDir, dataDir), cfgDir, dataDir, home, service.Options{
		TargetOS: "windows",
		HomeDir:  home,
		Exec: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("Status:                               Running\n"), nil
		},
	})
	got := chk.Run(context.Background())
	if got.Mechanism != doctor.MechAbsent || !strings.Contains(got.Message, "different data directory") || strings.Contains(got.Message, "pid=0") {
		t.Fatalf("got %+v", got)
	}
}
