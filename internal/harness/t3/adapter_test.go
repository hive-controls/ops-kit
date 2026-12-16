package t3_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func isolatedResolver(home, goos string, extraEnv map[string]string) paths.Resolver {
	return paths.Resolver{
		GOOS:    goos,
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			if v, ok := extraEnv[k]; ok {
				return v, true
			}
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return filepath.Join(home, ".config", "ops-kit"), true
			case "OPSKIT_DATA_DIR":
				return filepath.Join(home, ".local", "share", "ops-kit"), true
			default:
				return "", false
			}
		},
	}
}

func makeConformanceFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		userdata := filepath.Join(home, ".t3", "userdata")
		if err := os.MkdirAll(userdata, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		settingsPath := filepath.Join(userdata, "settings.json")
		if err := os.WriteFile(settingsPath, []byte("{\"theme\":\"dark\"}\n"), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		ad := t3.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("not on path") }

		return harness.FixtureSetup{
			Adapter:           ad,
			ExpectZeroChanges: true,
			Target: harness.Target{
				RepoRoot: repo,
				HomeDir:  home,
				Paths:    isolatedResolver(home, "darwin", nil),
			},
			Bundle: harness.IRBundle{
				Rules: []harness.RuleDoc{{Name: "01.md", Content: "# Core\n"}},
				UserMCPs: map[string]formats.MCPServerSpec{
					"opskit": {Command: "opskit", Args: []string{"mcp"}},
				},
			},
		}, nil
	}
}

func TestConformance(t *testing.T) {
	harness.RunConformanceSuite(t, makeConformanceFactory())
}

func TestCapabilitiesAndZeroMutationContract(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	userdata := filepath.Join(home, ".t3", "userdata")
	if err := os.MkdirAll(userdata, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(userdata, "settings.json")
	orig := []byte("{\"doNotTouch\": true}\n")
	if err := os.WriteFile(settingsPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	ad := t3.New()
	if ad.Name() != "t3" {
		t.Fatalf("Name() = %q, want t3", ad.Name())
	}
	wantCaps := harness.Capabilities{
		Rules:    false,
		Skills:   false,
		MCP:      false,
		Hooks:    false,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
	if got := ad.Capabilities(); got != wantCaps {
		t.Fatalf("Capabilities() = %+v, want %+v", got, wantCaps)
	}

	target := harness.Target{RepoRoot: t.TempDir(), HomeDir: home, Paths: isolatedResolver(home, "darwin", nil)}
	changes, err := ad.Plan(ctx, harness.IRBundle{}, target)
	if err != nil || changes != nil {
		t.Fatalf("Plan() = (%v, %v), want (nil, nil)", changes, err)
	}
	if err := ad.Apply(ctx, harness.PlannedChange{Path: settingsPath, NewContent: []byte("mutated")}); err != nil {
		t.Fatalf("Apply() err = %v, want nil", err)
	}
	pruneChanges, err := ad.Prune(ctx, []harness.PruneTarget{{Scope: harness.ScopeMachine, LockKey: "~/.t3/userdata/settings.json", Mode: harness.ModeFile}}, target)
	if err != nil || pruneChanges != nil {
		t.Fatalf("Prune() = (%v, %v), want (nil, nil)", pruneChanges, err)
	}

	got, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(orig) {
		t.Fatalf("settings.json mutated: got %q, want %q", string(got), string(orig))
	}
}

func TestDetect(t *testing.T) {
	ctx := context.Background()

	t.Run("not_installed", func(t *testing.T) {
		home := t.TempDir()
		ad := t3.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home, "darwin", nil)})
		if res.Installed {
			t.Fatalf("expected Installed=false, got %+v", res)
		}
	})

	t.Run("via_thread_env", func(t *testing.T) {
		home := t.TempDir()
		ad := t3.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{
			HomeDir: home,
			Paths:   isolatedResolver(home, "darwin", map[string]string{"T3CODE_THREAD_ID": "thr-123"}),
		})
		if !res.Installed {
			t.Fatalf("expected Installed=true when T3CODE_THREAD_ID is set, got %+v", res)
		}
	})

	t.Run("via_t3_dir_and_home_bin", func(t *testing.T) {
		home := t.TempDir()
		binPath := filepath.Join(home, ".t3", "bin", "t3")
		if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		ad := t3.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home, "darwin", nil)})
		if !res.Installed || res.BinaryPath != binPath || res.ConfigPath != filepath.Join(home, ".t3") {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})

	t.Run("via_windows_userprofile_cmd", func(t *testing.T) {
		home := t.TempDir()
		userProfile := t.TempDir()
		cmdPath := filepath.Join(userProfile, ".t3", "bin", "t3.cmd")
		if err := os.MkdirAll(filepath.Dir(cmdPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cmdPath, []byte("@echo off\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ad := t3.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{
			HomeDir: home,
			Paths:   isolatedResolver(home, "windows", map[string]string{"USERPROFILE": userProfile}),
		})
		if !res.Installed || res.BinaryPath != cmdPath {
			t.Fatalf("unexpected Windows Detect result: %+v", res)
		}
	})

	t.Run("via_lookpath", func(t *testing.T) {
		home := t.TempDir()
		ad := t3.New()
		ad.LookPath = func(bin string) (string, error) {
			if bin == "t3" {
				return "/usr/local/bin/t3", nil
			}
			return "", errors.New("missing")
		}
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home, "linux", nil)})
		if !res.Installed || res.BinaryPath != "/usr/local/bin/t3" {
			t.Fatalf("unexpected LookPath Detect result: %+v", res)
		}
	})
}

func TestWakeAdapter(t *testing.T) {
	ctx := context.Background()

	t.Run("pipes_multiline_message_via_stdin", func(t *testing.T) {
		home := t.TempDir()
		binPath := filepath.Join(home, ".t3", "bin", "t3")
		if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		var gotBin string
		var gotArgs []string
		var gotStdin string
		var gotDir string

		wk := t3.NewWakeAdapter(home)
		wk.GOOS = "darwin"
		wk.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		wk.LookupEnv = func(string) (string, bool) { return "", false }
		wk.Runner = func(_ context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error) {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotDir = dir
			data, err := io.ReadAll(stdin)
			if err != nil {
				return nil, err
			}
			gotStdin = string(data)
			return []byte(`{"ok":true}`), nil
		}

		if wk.Kind() != "t3" {
			t.Fatalf("Kind() = %q, want t3", wk.Kind())
		}
		if !wk.Available(ctx) {
			t.Fatal("expected Available() == true")
		}

		msg := "line 1\nline 2 with \"quotes\" and $vars"
		err := wk.Wake(ctx, harness.WakePayload{
			Runtime:    "t3",
			ThreadID:   "thread-abc-123",
			Message:    msg,
			WorkingDir: "/Users/example/repo",
		})
		if err != nil {
			t.Fatalf("Wake() failed: %v", err)
		}

		if gotBin != binPath {
			t.Fatalf("bin = %q, want %q", gotBin, binPath)
		}
		wantArgs := []string{"thread", "send", "thread-abc-123", "-"}
		if !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
		}
		if gotStdin != msg {
			t.Fatalf("stdin = %q, want %q", gotStdin, msg)
		}
		if gotDir != "/Users/example/repo" {
			t.Fatalf("dir = %q, want /Users/example/repo", gotDir)
		}
	})

	t.Run("uses_env_thread_id_fallback", func(t *testing.T) {
		home := t.TempDir()
		wk := t3.NewWakeAdapter(home)
		wk.LookPath = func(bin string) (string, error) { return "/opt/bin/t3", nil }
		wk.LookupEnv = func(k string) (string, bool) {
			if k == "T3CODE_THREAD_ID" {
				return "env-thread-99", true
			}
			return "", false
		}
		var gotArgs []string
		wk.Runner = func(_ context.Context, _ string, args []string, _ io.Reader, _ string) ([]byte, error) {
			gotArgs = append([]string(nil), args...)
			return nil, nil
		}
		if err := wk.Wake(ctx, harness.WakePayload{Message: "hello"}); err != nil {
			t.Fatalf("Wake() failed: %v", err)
		}
		wantArgs := []string{"thread", "send", "env-thread-99", "-"}
		if !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
		}
	})

	t.Run("validation_and_error_paths", func(t *testing.T) {
		home := t.TempDir()
		wk := t3.NewWakeAdapter(home)
		wk.GOOS = "darwin"
		wk.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		wk.LookupEnv = func(string) (string, bool) { return "", false }

		if wk.Available(ctx) {
			t.Fatal("expected Available() == false when binary missing")
		}
		if err := wk.Wake(ctx, harness.WakePayload{ThreadID: "thr-1", Message: "hi"}); err == nil {
			t.Fatal("expected error when t3 binary missing")
		}

		wk.LookPath = func(string) (string, error) { return "/usr/local/bin/t3", nil }
		if err := wk.Wake(ctx, harness.WakePayload{Message: "hi"}); err == nil {
			t.Fatal("expected error when thread_id missing")
		}
		if err := wk.Wake(ctx, harness.WakePayload{ThreadID: "thr-1"}); err == nil {
			t.Fatal("expected error when message empty")
		}

		wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
			return []byte("thread locked"), errors.New("exit status 1")
		}
		if err := wk.Wake(ctx, harness.WakePayload{ThreadID: "thr-1", Message: "hi"}); err == nil {
			t.Fatal("expected runner error to propagate")
		}
	})
}
