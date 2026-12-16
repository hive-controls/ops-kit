package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/proctree"
)

func TestCLIGitGateTrustAndPrePushEquipHardening(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{home, repo, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
		{"commit", "--allow-empty", "-m", "init"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}

	t.Setenv("HOME", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	marker := filepath.Join(root, "push-env.txt")
	var pushArgv string
	if runtime.GOOS == "windows" {
		pushArgv = `["go", "version"]`
	} else {
		pushArgv = fmt.Sprintf(`["sh", "-c", %q]`, fmt.Sprintf(`printf 'SECRET=%%s' "$MY_EQUIP_SECRET" > %q`, marker))
	}

	opskitYAML := fmt.Sprintf(`version: 1
profile: standard
policy:
  git_gate: true
  pre_commit_commands:
    - name: fmt-check
      argv: ["go", "version"]
  pre_push_commands:
    - name: push-check
      argv: %s
`, pushArgv)
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. `git-gate trust` records and displays both pre_commit_commands and pre_push_commands.
	var stdout, stderr bytes.Buffer
	cleanAncestry := func() ([]proctree.Ancestor, error) {
		return []proctree.Ancestor{{PID: 100, Name: "zsh"}}, nil
	}
	code := runGitGateTrustWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return true }, ancestry: cleanAncestry, answers: strings.NewReader("yes\n")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("git-gate trust failed: code=%d stderr=%s", code, stderr.String())
	}
	outStr := stdout.String()
	if !strings.Contains(outStr, "1 pre_commit_command(s) and 1 pre_push_command(s)") ||
		!strings.Contains(outStr, `fmt-check: ["go" "version"]`) ||
		!strings.Contains(outStr, "push-check:") {
		t.Fatalf("unexpected trust output:\n%s", outStr)
	}

	headOut, herr := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if herr != nil {
		t.Fatal(herr)
	}
	featPush := "refs/heads/feat/cli " + strings.TrimSpace(string(headOut)) + " refs/heads/feat/cli 0000000000000000000000000000000000000000\n"

	// 2. Valid equip.yaml secret key is stripped when `opskit git-gate pre-push` runs pre_push_commands.
	if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte("version: 1\nsecrets:\n  MY_EQUIP_SECRET: env.MY_EQUIP_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MY_EQUIP_SECRET", "super-secret-value")
	stdout.Reset()
	stderr.Reset()
	code = runGitGate([]string{"pre-push", "--repo", repo}, strings.NewReader(featPush), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("git-gate pre-push failed: code=%d stderr=%s", code, stderr.String())
	}
	if runtime.GOOS != "windows" {
		dumped, err := os.ReadFile(marker)
		if err != nil {
			t.Fatalf("read marker: %v", err)
		}
		if string(dumped) != "SECRET=" {
			t.Fatalf("expected MY_EQUIP_SECRET stripped in pre-push child env, got %q", string(dumped))
		}
	}

	// 3. Negative control: malformed equip.yaml MUST fail closed during `git-gate pre-push`.
	if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte("not: [valid: yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runGitGate([]string{"pre-push", "--repo", repo}, strings.NewReader(featPush), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "equip.yaml") {
		t.Fatalf("expected malformed equip.yaml to fail closed in pre-push, got code=%d stderr=%s", code, stderr.String())
	}
}
