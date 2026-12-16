package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

func TestCLIHookAndOverrideCommands(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(homeDir, "cfg"))
	t.Setenv("OPSKIT_DATA_DIR", filepath.Join(homeDir, "data"))

	var stdout, stderr bytes.Buffer
	code := runWithStdin([]string{"hook", "claude", "PreToolUse"},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSONString(t, t.TempDir())+`}`),
		&stdout, &stderr)
	if code != 0 {
		t.Fatalf("opskit hook allow exit = %d, stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithStdin([]string{"hook", "claude", "PreToolUse"},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"env bash -c 'rm -rf /'"},"cwd":`+mustJSONString(t, t.TempDir())+`}`),
		&stdout, &stderr)
	if code != 2 || !strings.Contains(stdout.String(), "destructive-fs") {
		t.Fatalf("opskit hook deny exit=%d stdout=%s", code, stdout.String())
	}

	overDir := t.TempDir()
	// Non-TTY must refuse override.
	stdout.Reset()
	stderr.Reset()
	code = runOverrideWithDeps([]string{"--rule", "git-force-push", "--action", "git:push:force", "--reason", "test"},
		humanGate{isTTY: func() bool { return false }, ancestry: nil, answers: strings.NewReader("yes\n")},
		overDir,
		&stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("expected non-TTY override denial, got code=%d stderr=%s", code, stderr.String())
	}

	// Agent ancestor must refuse override even on TTY.
	stdout.Reset()
	stderr.Reset()
	code = runOverrideWithDeps([]string{"--rule", "git-force-push", "--action", "git:push:force", "--reason", "test"},
		humanGate{isTTY: func() bool { return true }, ancestry: func() ([]proctree.Ancestor, error) {
			return []proctree.Ancestor{
				{PID: os.Getpid(), PPID: 2, Name: "opskit"},
				{PID: 2, PPID: 1, Name: "claude"},
			}, nil
		}, answers: strings.NewReader("yes\n")},
		overDir,
		&stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "claude") {
		t.Fatalf("expected agent ancestor override denial, got code=%d stderr=%s", code, stderr.String())
	}

	// Human TTY without agent ancestor succeeds and creates 0600 token.
	stdout.Reset()
	stderr.Reset()
	code = runOverrideWithDeps([]string{"--rule", "git-force-push", "--action", "git:push:force", "--reason", "human rebase"},
		humanGate{isTTY: func() bool { return true }, ancestry: func() ([]proctree.Ancestor, error) {
			return []proctree.Ancestor{
				{PID: os.Getpid(), PPID: 2, Name: "opskit"},
				{PID: 2, PPID: 1, Name: "zsh"},
			}, nil
		}, answers: strings.NewReader("yes\n")},
		overDir,
		&stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "granted single-use override") {
		t.Fatalf("expected human TTY override grant, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestCLIHookTrustCommand(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overlayDir := filepath.Join(root, "overlay")
	repoDir := filepath.Join(root, "my-repo")
	overlayRepoDir := filepath.Join(overlayDir, "repos", "my-repo")
	for _, d := range []string{homeDir, cfgDir, dataDir, overlayRepoDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: fleet\n    path: "+overlayDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(
		"version: 1\nprofile: standard\nlifecycle_hooks:\n  pre_tool_use:\n    - name: lint-edit\n      argv: [\"echo\", \"pre\"]\n      matcher: \"Edit|Write\"\n      timeout_seconds: 5\n      on_failure: block\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overlayRepoDir, "repo.yaml"), []byte(
		"version: 1\nlifecycle_hooks:\n  stop:\n    - name: notify-stop\n      argv: [\"echo\", \"done\"]\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	envMap := map[string]string{
		"OPSKIT_CONFIG_DIR": cfgDir,
		"OPSKIT_DATA_DIR":   dataDir,
	}
	res := paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return homeDir, nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		},
	}

	var stdout, stderr bytes.Buffer

	// 1. CLI dispatch `opskit hook trust` with non-TTY stdin must fail closed.
	code := runWithStdin([]string{"hook", "trust", "--repo", repoDir}, strings.NewReader(""), &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("expected non-TTY refusal via runWithStdin, got code=%d stderr=%s", code, stderr.String())
	}

	// 2. Agent ancestor must refuse `opskit hook trust` even on TTY.
	stdout.Reset()
	stderr.Reset()
	code = runHookTrustWithDeps([]string{"--repo", repoDir}, res, dataDir,
		humanGate{isTTY: func() bool { return true }, ancestry: func() ([]proctree.Ancestor, error) {
			return []proctree.Ancestor{
				{PID: os.Getpid(), PPID: 2, Name: "opskit"},
				{PID: 2, PPID: 1, Name: "claude"},
			}, nil
		}, answers: strings.NewReader("yes\n")},
		&stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "claude") {
		t.Fatalf("expected agent ancestor refusal, got code=%d stderr=%s", code, stderr.String())
	}

	// 3. Human TTY without agent ancestor pins merged .opskit.yaml + overlay repo.yaml hooks.
	humanAncestry := func() ([]proctree.Ancestor, error) {
		return []proctree.Ancestor{
			{PID: os.Getpid(), PPID: 2, Name: "opskit"},
			{PID: 2, PPID: 1, Name: "zsh"},
		}, nil
	}
	stdout.Reset()
	stderr.Reset()
	code = runHookTrustWithDeps([]string{"--repo", repoDir}, res, dataDir,
		humanGate{isTTY: func() bool { return true }, ancestry: humanAncestry, answers: strings.NewReader("yes\n")},
		&stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected human TTY hook trust success, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "trusted 2 lifecycle hook(s)") || !strings.Contains(stdout.String(), "lint-edit") || !strings.Contains(stdout.String(), "notify-stop") {
		t.Fatalf("unexpected text output from opskit hook trust:\n%s", stdout.String())
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(hookrt.TrustLedgerPath(dataDir))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 ledger perms, got %o", info.Mode().Perm())
		}
	}

	// 4. --json output returns valid JSON matching VerifyTrustedLifecycleHooks.
	stdout.Reset()
	stderr.Reset()
	code = runHookTrustWithDeps([]string{"--repo", repoDir, "--json"}, res, dataDir,
		humanGate{isTTY: func() bool { return true }, ancestry: humanAncestry, answers: strings.NewReader("yes\n")},
		&stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected --json hook trust success, got code=%d stderr=%s", code, stderr.String())
	}
	var payload map[string]any
	if err := unmarshalEnvelopeData(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("invalid --json output: %v (%s)", err, stdout.String())
	}
	if payload["hook_count"] != float64(2) || payload["digest"] == "" {
		t.Fatalf("unexpected --json payload: %+v", payload)
	}
	cfg, err := hookrt.LoadEffectiveLifecycleHooks(t.Context(), res, repoDir)
	if err != nil {
		t.Fatal(err)
	}
	trusted, digest, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, cfg)
	if err != nil || !trusted || digest != payload["digest"] {
		t.Fatalf("expected verified trust ledger match: trusted=%v digest=%s err=%v", trusted, digest, err)
	}

	// 5. Explicit --repo validation rejects non-directory and symlinked repo root.
	notDir := filepath.Join(root, "not-a-dir.txt")
	if err := os.WriteFile(notDir, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runHookTrustWithDeps([]string{"--repo", notDir}, res, dataDir,
		humanGate{isTTY: func() bool { return true }, ancestry: humanAncestry, answers: strings.NewReader("yes\n")},
		&stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "not a directory") {
		t.Fatalf("expected non-dir --repo rejection, code=%d stderr=%s", code, stderr.String())
	}
	if runtime.GOOS != "windows" {
		symRepo := filepath.Join(root, "sym-repo")
		if err := os.Symlink(repoDir, symRepo); err == nil {
			stdout.Reset()
			stderr.Reset()
			code = runHookTrustWithDeps([]string{"--repo", symRepo}, res, dataDir,
				humanGate{isTTY: func() bool { return true }, ancestry: humanAncestry, answers: strings.NewReader("yes\n")},
				&stdout, &stderr)
			if code == 0 || (!strings.Contains(stderr.String(), "symlink") && !strings.Contains(stderr.String(), "escapes")) {
				t.Fatalf("expected symlinked --repo rejection, code=%d stderr=%s", code, stderr.String())
			}
		}
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := os.ReadFile(s)
	_ = b
	_ = err
	var buf bytes.Buffer
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			buf.WriteString(`\\`)
		case '"':
			buf.WriteString(`\"`)
		default:
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
	return buf.String()
}
