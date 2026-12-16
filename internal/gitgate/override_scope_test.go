package gitgate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/policy"
)

func gateTokens(t *testing.T, dir string) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "override.*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(m)
}

func mintGate(t *testing.T, dir, rule, action, repo string) {
	t.Helper()
	if _, _, err := policy.CreateOverride(dir, rule, action, repo, "test", 5*time.Minute, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

// Pre-push overrides are checked for every protected ref first and consumed only after the whole push passes.
func TestPrePushSpendsNoOverrideWhenAnyRefOrCommandBlocks(t *testing.T) {
	repo := initTestGitRepo(t)
	overDir := t.TempDir()
	twoRefs := "refs/heads/main 1111111111111111111111111111111111111111 refs/heads/main 2222222222222222222222222222222222222222\n" +
		"refs/heads/release 1111111111111111111111111111111111111111 refs/heads/release 2222222222222222222222222222222222222222\n"

	// Nothing is covered: one refusal names every ref that needs an override.
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(twoRefs)); err == nil || !strings.Contains(err.Error(), `"main"`) || !strings.Contains(err.Error(), `"release"`) {
		t.Fatalf("want both refs named, got %v", err)
	}

	// Only main is covered: the push is blocked on release and main's override survives.
	mintGate(t, overDir, policy.RuleGitGatePrePush, "push:main", repo)
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(twoRefs)); err == nil || !strings.Contains(err.Error(), `"release"`) {
		t.Fatalf("want the release ref blocked, got %v", err)
	}
	if n := gateTokens(t, overDir); n != 1 {
		t.Fatalf("a blocked push must spend no override: %d left, want 1", n)
	}

	// Both covered, but untrusted pre_push_commands block the push: both overrides survive.
	mintGate(t, overDir, policy.RuleGitGatePrePush, "push:release", repo)
	yaml := "version: 1\nprofile: standard\npolicy:\n  protected_branches: [\"main\", \"release\"]\n  allow_direct_main: false\n  git_gate: true\n" +
		"  pre_push_commands:\n    - name: check\n      argv: [\"go\", \"version\"]\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(twoRefs), gitgate.PrePushOptions{DataDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("want untrusted pre_push_commands to block, got %v", err)
	}
	if n := gateTokens(t, overDir); n != 2 {
		t.Fatalf("a push blocked by its commands must spend no override: %d left, want 2", n)
	}

	// Control: with the commands gone the push passes and spends exactly both overrides.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(strings.SplitN(yaml, "  pre_push_commands", 2)[0]), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(twoRefs)); err != nil {
		t.Fatalf("control: covered push must pass, got %v", err)
	}
	if n := gateTokens(t, overDir); n != 0 {
		t.Fatalf("control: both overrides must be consumed, %d left", n)
	}
}

// The protected-branch commit override is consumed only after the staged-content checks pass.
func TestPreCommitSpendsNoOverrideWhenStagedChecksBlock(t *testing.T) {
	repo := initTestGitRepo(t)
	overDir := t.TempDir()
	yaml := "version: 1\nprofile: standard\npolicy:\n  block_commit_on_protected: true\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	mintGate(t, overDir, policy.RuleGitGatePreCommit, "commit:main", repo)
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("TOKEN=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-f", ".env")
	if err := gitgate.RunPreCommit(repo, overDir); err == nil || !strings.Contains(err.Error(), "secret-bearing") {
		t.Fatalf("want the staged secret blocked, got %v", err)
	}
	if n := gateTokens(t, overDir); n != 1 {
		t.Fatalf("a blocked commit must spend no override: %d left, want 1", n)
	}

	runGit(t, repo, "rm", "--cached", "-q", ".env")
	if err := gitgate.RunPreCommit(repo, overDir); err != nil {
		t.Fatalf("control: covered clean commit must pass, got %v", err)
	}
	if n := gateTokens(t, overDir); n != 0 {
		t.Fatalf("control: the override must be consumed, %d left", n)
	}
}
