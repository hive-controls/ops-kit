package gitgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// approvePolicy records items as the approved weakenings of repo in the ledger under OPSKIT_DATA_DIR, as
// opskit git-gate trust --policy does for a human at a terminal.
func approvePolicy(t *testing.T, repo string, items ...string) {
	t.Helper()
	dataDir := os.Getenv("OPSKIT_DATA_DIR")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RecordPolicyApproval(dataDir, repo, items); err != nil {
		t.Fatal(err)
	}
}

func writeOpskit(t *testing.T, dir, policyBody string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n"+policyBody), 0o644); err != nil {
		t.Fatal(err)
	}
}

func boolPtr(b bool) *bool { return &b }

func TestWeakeningsNormalizedSet(t *testing.T) {
	pol := formats.PolicyConfig{
		DisabledRules:     []string{" destructive-fs", "destructive-fs", "secret-file-access", "git-gate-pre-push", "rtk-compaction", "20-drop.md", "git-force-push"},
		AllowDirectMain:   true,
		GitGate:           boolPtr(false),
		ProtectedBranches: []string{"release"},
		ExtraSecretPaths:  []string{"custom.secret"},
	}
	want := []string{"allow_direct_main", "disabled_rules:destructive-fs", "disabled_rules:git-force-push", "git_gate:false"}
	if got := policy.Weakenings(pol); !reflect.DeepEqual(got, want) {
		t.Fatalf("Weakenings = %v, want %v", got, want)
	}
	tight := formats.PolicyConfig{ProtectedBranches: []string{"dev"}, ExtraSecretPaths: []string{"x"}, GitGate: boolPtr(true), BlockCommitOnProtected: true, StrictDoctor: true, DisabledRules: []string{"rtk-compaction", "override-tamper"}}
	if got := policy.Weakenings(tight); len(got) != 0 {
		t.Fatalf("tightening settings are not weakenings, got %v", got)
	}

	r := policy.RestrictWeakenings(pol, []string{"disabled_rules:git-force-push"})
	if r.AllowDirectMain || r.GitGate != nil {
		t.Fatalf("unapproved allow_direct_main / git_gate:false must be dropped: %+v", r)
	}
	wantRules := []string{"secret-file-access", "git-gate-pre-push", "rtk-compaction", "20-drop.md", "git-force-push"}
	if !reflect.DeepEqual(r.DisabledRules, wantRules) {
		t.Fatalf("DisabledRules = %v, want %v (only the unapproved weakening dropped)", r.DisabledRules, wantRules)
	}
	if !reflect.DeepEqual(r.ProtectedBranches, pol.ProtectedBranches) || !reflect.DeepEqual(r.ExtraSecretPaths, pol.ExtraSecretPaths) {
		t.Fatalf("tightening settings must be kept: %+v", r)
	}
}

func TestPrePushAllowDirectMainNeedsApproval(t *testing.T) {
	repo := initTestGitRepo(t)
	t.Setenv("OPSKIT_DATA_DIR", t.TempDir())
	writeOpskit(t, repo, "  allow_direct_main: true\n")
	head := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))
	push := func() error {
		return gitgate.RunPrePushWithOptions(repo, t.TempDir(), strings.NewReader("refs/heads/main "+head+" refs/heads/main "+strings.Repeat("0", 40)+"\n"),
			gitgate.PrePushOptions{DataDir: os.Getenv("OPSKIT_DATA_DIR")})
	}
	err := push()
	if err == nil || !strings.Contains(err.Error(), "protected branch") {
		t.Fatalf("unapproved allow_direct_main must leave the protected push blocked, got %v", err)
	}
	for _, want := range []string{"asks for allow_direct_main", "not approved on this machine", `opskit git-gate trust --policy --repo "` + repo + `"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("block message %q must contain %q", err, want)
		}
	}
	approvePolicy(t, repo, "allow_direct_main")
	if err := push(); err != nil {
		t.Fatalf("approved allow_direct_main must allow the direct push: %v", err)
	}
}

func TestPreCommitGitGateOffNeedsApproval(t *testing.T) {
	repo := initTestGitRepo(t)
	dataDir := t.TempDir()
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	writeOpskit(t, repo, "  git_gate: false\n")
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("token = "+"ghp_"+"1234567890abcdefghijABCDEFGHIJ123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "app.txt")
	commit := func() error {
		return gitgate.RunPreCommitWithOptions(repo, "", gitgate.PreCommitOptions{DataDir: dataDir})
	}
	if err := commit(); err == nil || !strings.Contains(err.Error(), "git_gate:false") {
		t.Fatalf("unapproved git_gate: false must leave the staged scan on and say why, got %v", err)
	}

	// Widening: an approval of a different item does not cover git_gate:false.
	approvePolicy(t, repo, "allow_direct_main")
	if err := commit(); err == nil {
		t.Fatal("an approval that does not list git_gate:false must not switch the gate off")
	}

	approvePolicy(t, repo, "git_gate:false", "allow_direct_main")
	if err := commit(); err != nil {
		t.Fatalf("approved git_gate: false switches the gate off: %v", err)
	}

	// Corrupt ledger: nothing is approved.
	if err := os.WriteFile(gitgate.TrustLedgerPath(dataDir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := commit()
	if err == nil {
		t.Fatal("a corrupt trust ledger must approve nothing")
	}
	// The message names the cause (the approvals could not be read, not that none was given) and the way out: the
	// file is fixed or removed first, since approving again fails while it cannot be parsed.
	if msg := err.Error(); !strings.Contains(msg, "could not be read") || !strings.Contains(msg, "Fix or remove the file") || strings.Contains(msg, "not approved on this machine") {
		t.Fatalf("a corrupt ledger must be named as the cause, got %v", err)
	}
	if err := gitgate.RecordPolicyApproval(dataDir, repo, []string{"git_gate:false"}); err == nil {
		t.Fatal("approving again over a corrupt ledger must fail, as the message says")
	}
	if err := os.Remove(gitgate.TrustLedgerPath(dataDir)); err != nil {
		t.Fatal(err)
	}
	approvePolicy(t, repo, "git_gate:false")
	if err := commit(); err != nil {
		t.Fatalf("once the file is removed, approving again works: %v", err)
	}
}

func TestPolicyApprovalIdentity(t *testing.T) {
	repo := initTestGitRepo(t)
	dataDir := t.TempDir()
	writeOpskit(t, repo, "  disabled_rules: [destructive-fs]\n  allow_direct_main: true\n")
	pol := formats.PolicyConfig{DisabledRules: []string{"destructive-fs"}, AllowDirectMain: true}
	if err := gitgate.RecordPolicyApproval(dataDir, repo, []string{"allow_direct_main", "disabled_rules:destructive-fs"}); err != nil {
		t.Fatal(err)
	}

	t.Run("approved repository", func(t *testing.T) {
		got, a := gitgate.ApplyPolicyApproval(dataDir, repo, pol)
		if len(a.Unapproved) != 0 || !got.AllowDirectMain || len(got.DisabledRules) != 1 {
			t.Fatalf("approved items must take effect: %+v %+v", got, a)
		}
	})

	t.Run("removing an item needs no new approval", func(t *testing.T) {
		got, a := gitgate.ApplyPolicyApproval(dataDir, repo, formats.PolicyConfig{AllowDirectMain: true})
		if len(a.Unapproved) != 0 || !got.AllowDirectMain {
			t.Fatalf("a narrower set stays approved: %+v %+v", got, a)
		}
	})

	t.Run("linked worktree shares the approval", func(t *testing.T) {
		wt := filepath.Join(t.TempDir(), "wt")
		runGit(t, repo, "worktree", "add", "-b", "topic", wt)
		got, a := gitgate.ApplyPolicyApproval(dataDir, wt, pol)
		if len(a.Unapproved) != 0 || !got.AllowDirectMain {
			t.Fatalf("a worktree of the approved repository shares its approval, like pre_commit_commands: %+v", a)
		}
	})

	t.Run("cloned repository is not approved", func(t *testing.T) {
		clone := filepath.Join(t.TempDir(), "clone")
		if out, err := exec.Command("git", "clone", "-q", repo, clone).CombinedOutput(); err != nil {
			t.Fatalf("git clone: %v (%s)", err, out)
		}
		got, a := gitgate.ApplyPolicyApproval(dataDir, clone, pol)
		if got.AllowDirectMain || len(got.DisabledRules) != 0 || len(a.Unapproved) != 2 {
			t.Fatalf("a clone shipping the same .opskit.yaml must not inherit the approval: %+v %+v", got, a)
		}
	})

	t.Run("nested .opskit.yaml cannot weaken what the root enforces", func(t *testing.T) {
		sub := filepath.Join(repo, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		nested := formats.PolicyConfig{DisabledRules: []string{"destructive-fs", "git-force-push"}, GitGate: boolPtr(false)}
		writeOpskit(t, sub, "  disabled_rules: [destructive-fs, git-force-push]\n  git_gate: false\n")
		// Even an approval recorded for the subdirectory's own path does not count: the identity is the git root.
		if err := gitgate.RecordPolicyApproval(dataDir, sub, []string{"disabled_rules:git-force-push", "git_gate:false"}); err != nil {
			t.Fatal(err)
		}
		got, a := gitgate.ApplyPolicyApproval(dataDir, sub, nested)
		if !reflect.DeepEqual(got.DisabledRules, []string{"destructive-fs"}) || got.GitGate != nil {
			t.Fatalf("only what the root asks for and is approved may apply in a subdirectory: %+v", got)
		}
		if !reflect.DeepEqual(a.Unapproved, []string{"disabled_rules:git-force-push", "git_gate:false"}) || a.Root != repo {
			t.Fatalf("approval = %+v", a)
		}

		// The root stops asking for destructive-fs: the stale approval no longer reaches the subdirectory.
		writeOpskit(t, repo, "  allow_direct_main: true\n")
		got, _ = gitgate.ApplyPolicyApproval(dataDir, sub, nested)
		if len(got.DisabledRules) != 0 {
			t.Fatalf("a subdirectory may not use an approval its root no longer asks for: %+v", got)
		}
	})
}

// A policy with no weakening never reads the ledger: a ledger path that cannot be read is not even noticed.
func TestPolicyApprovalSkipsLedgerWithoutWeakening(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.MkdirAll(gitgate.TrustLedgerPath(dataDir), 0o700); err != nil { // a directory: reading it fails
		t.Fatal(err)
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil { // its own root, whatever encloses the temp dir
		t.Fatal(err)
	}
	tight := formats.PolicyConfig{ExtraSecretPaths: []string{"x"}, ProtectedBranches: []string{"dev"}}
	got, a := gitgate.ApplyPolicyApproval(dataDir, repo, tight)
	if a.Err != nil || a.Root != "" || !reflect.DeepEqual(got, tight) {
		t.Fatalf("no weakening: policy unchanged and no ledger access, got %+v %+v", got, a)
	}
	_, a = gitgate.ApplyPolicyApproval(dataDir, repo, formats.PolicyConfig{AllowDirectMain: true})
	if a.Err == nil || len(a.Unapproved) != 1 {
		t.Fatalf("with a weakening the unreadable ledger approves nothing and is reported: %+v", a)
	}
}
