package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

// opskit git-gate trust --policy is the only writer of policy approvals: it refuses without a terminal and under an
// agent, and otherwise approves exactly the weakenings the repository root's .opskit.yaml asks for.
func TestGitGateTrustPolicyRequiresHumanTTY(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{filepath.Join(repo, ".git"), dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(root, "cfg"))
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	yaml := "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [destructive-fs, secret-file-access]\n  allow_direct_main: true\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	human := func() ([]proctree.Ancestor, error) { return []proctree.Ancestor{{PID: 100, Name: "zsh"}}, nil }
	agent := func() ([]proctree.Ancestor, error) { return []proctree.Ancestor{{PID: 100, Name: "claude"}}, nil }
	approved := func() []string {
		t.Helper()
		got, err := gitgate.ApprovedPolicyWeakenings(dataDir, repo)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	var stdout, stderr bytes.Buffer
	if code := runGitGateTrustPolicyWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return false }, ancestry: human, answers: strings.NewReader("yes\n")}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("without a terminal the approval must be refused, code=%d stderr=%s", code, stderr.String())
	}
	stderr.Reset()
	if code := runGitGateTrustPolicyWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return true }, ancestry: agent, answers: strings.NewReader("yes\n")}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "under the agent program") {
		t.Fatalf("under an agent the approval must be refused, code=%d stderr=%s", code, stderr.String())
	}
	if got := approved(); len(got) != 0 {
		t.Fatalf("a refused approval must record nothing, got %v", got)
	}
	// The non-terminal refusal also holds through the real command line (stdin is not a terminal under go test).
	stderr.Reset()
	if code := runGitGate([]string{"trust", "--policy", "--repo", repo}, strings.NewReader(""), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("opskit git-gate trust --policy must refuse without a terminal, code=%d stderr=%s", code, stderr.String())
	}

	// The person sees each item with what it switches off and the repository; anything but a typed yes records nothing.
	for _, answer := range []string{"n\n", "y\n", "\n", "", "yes please\n"} {
		stdout.Reset()
		stderr.Reset()
		if code := runGitGateTrustPolicyWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return true }, ancestry: human, answers: strings.NewReader(answer)}, &stdout, &stderr); code != 1 {
			t.Fatalf("answer %q must not approve, code=%d", answer, code)
		}
		if got := approved(); len(got) != 0 {
			t.Fatalf("answer %q must record nothing, got %v", answer, got)
		}
	}
	for _, want := range []string{repo, "Type yes", "disabled_rules:destructive-fs: Agents may delete or format", "allow_direct_main: Agents and git-gate allow"} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("the prompt must show %q:\n%s", want, stderr.String())
		}
	}

	stdout.Reset()
	if code := runGitGateTrustPolicyWithDeps(filepath.Join(repo, "sub"), dataDir, humanGate{isTTY: func() bool { return true }, ancestry: human, answers: strings.NewReader("yes\n")}, &stdout, &stderr); code != 0 {
		t.Fatalf("approval failed: %s", stderr.String())
	}
	if want := []string{"allow_direct_main", "disabled_rules:destructive-fs"}; !reflect.DeepEqual(approved(), want) {
		t.Fatalf("approved = %v, want %v (pinned to the git root, permanent rules never listed)", approved(), want)
	}
	if out := stdout.String(); !strings.Contains(out, "disabled_rules:destructive-fs") || !strings.Contains(out, "comes back takes effect again") {
		t.Fatalf("the approval must list what it approves and say a removed setting that comes back stays approved:\n%s", out)
	}

	// Removing every weakening needs no answer: the earlier approval goes.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runGitGateTrustPolicyWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return true }, ancestry: human, answers: strings.NewReader("")}, &stdout, &stderr); code != 0 {
		t.Fatalf("removing the approval failed: %s", stderr.String())
	}
	if got := approved(); len(got) != 0 {
		t.Fatalf("the approval must be removed, got %v", got)
	}
}
