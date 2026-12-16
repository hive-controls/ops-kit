package doctor_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
)

func TestGitGateDoctorCheckPrePushCommandsTrust(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{home, cfgDir, dataDir, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if out, err := exec.Command("git", "-C", repo, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if err := gitgate.Install(repo, "opskit"); err != nil {
		t.Fatalf("gitgate.Install: %v", err)
	}

	preCommit := []formats.PreCommitCommandSpec{{Name: "fmt", Argv: []string{"go", "version"}}}
	prePush := []formats.PreCommitCommandSpec{{Name: "test", Argv: []string{"go", "test", "./..."}}}

	// 1. Pinned v1 pre_commit_commands only -> pass [live].
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(`version: 1
profile: standard
policy:
  git_gate: true
  pre_commit_commands:
    - name: fmt
      argv: ["go", "version"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := gitgate.RecordTrustedHooks(dataDir, repo, preCommit); err != nil {
		t.Fatalf("RecordTrustedHooks: %v", err)
	}
	res := doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if res.Status != doctor.StatusPass || res.Mechanism != doctor.MechLive {
		t.Fatalf("expected pass/live for v1 pinned pre_commit_commands, got %+v", res)
	}

	// 2. Negative control: adding untrusted pre_push_commands must warn [armed].
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(`version: 1
profile: standard
policy:
  git_gate: true
  pre_commit_commands:
    - name: fmt
      argv: ["go", "version"]
  pre_push_commands:
    - name: test
      argv: ["go", "test", "./..."]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	res = doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if res.Status != doctor.StatusWarn || res.Mechanism != doctor.MechArmed || !strings.Contains(res.Message, "pre_push_command(s)") || !strings.Contains(res.Message, "untrusted") {
		t.Fatalf("expected warn/armed mentioning untrusted pre_push_command(s), got %+v", res)
	}

	// 3. Pinning both via RecordTrustedHooksAll -> pass [live].
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommit, prePush); err != nil {
		t.Fatalf("RecordTrustedHooksAll: %v", err)
	}
	res = doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if res.Status != doctor.StatusPass || res.Mechanism != doctor.MechLive {
		t.Fatalf("expected pass/live after RecordTrustedHooksAll, got %+v", res)
	}

	// 4. Negative control: pre_push_commands ONLY (empty pre_commit_commands) untrusted -> warn [armed].
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(`version: 1
profile: standard
policy:
  git_gate: true
  pre_push_commands:
    - name: test-tampered
      argv: ["go", "test", "./..."]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	res = doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if res.Status != doctor.StatusWarn || res.Mechanism != doctor.MechArmed || !strings.Contains(res.Message, "pre_push_command(s)") {
		t.Fatalf("expected warn/armed for untrusted pre_push_commands only, got %+v", res)
	}

	// 5. Absolute or ./ core.hooksPath resolving to <repo>/.githooks must pass cleanly.
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommit, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n  git_gate: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	absHooks := filepath.Join(repo, ".githooks")
	for _, hooksPathVal := range []string{absHooks, "./.githooks", ".githooks/"} {
		if out, err := exec.Command("git", "-C", repo, "config", "core.hooksPath", hooksPathVal).CombinedOutput(); err != nil {
			t.Fatalf("git config core.hooksPath=%s: %v (%s)", hooksPathVal, err, string(out))
		}
		res = doctor.NewGitGateHooksCheckWithOptions(repo, true, dataDir).Run(ctx)
		if res.Status != doctor.StatusPass || res.Mechanism != doctor.MechLive {
			t.Fatalf("expected pass/live for canonical core.hooksPath=%q, got %+v", hooksPathVal, res)
		}
	}
}
