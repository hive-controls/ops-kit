package gitgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/gitgate"
)

// initRepoAt makes a repository at dir with main protected, a commit gate on main, and one commit.
func initRepoAt(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-b", "main"}, {"config", "user.email", "dev@example.com"}, {"config", "user.name", "Test Dev"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	yaml := "version: 1\nprofile: standard\npolicy:\n  protected_branches: [\"main\"]\n  allow_direct_main: false\n  git_gate: true\n  block_commit_on_protected: true\n"
	if err := os.WriteFile(filepath.Join(dir, ".opskit.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

const pushMain = "refs/heads/main 1111111111111111111111111111111111111111 refs/heads/main 2222222222222222222222222222222222222222\n"

// git-gate prints its override command through the policy's formatter, so a repository directory whose name
// carries shell syntax gets no pasteable command (pasting one ran the embedded command), only a note naming the
// unsafe part. A plain directory still gets the command.
func TestGateOverrideLineIsNeverInjectable(t *testing.T) {
	parent := t.TempDir()
	bad := initRepoAt(t, filepath.Join(parent, "inj`echo PWNED`"))
	good := initRepoAt(t, filepath.Join(parent, "plain repo"))
	for _, c := range []struct {
		name string
		run  func(repo string) error
	}{
		{"pre-commit", func(repo string) error { return gitgate.RunPreCommit(repo, t.TempDir()) }},
		{"pre-push", func(repo string) error { return gitgate.RunPrePush(repo, t.TempDir(), strings.NewReader(pushMain)) }},
	} {
		err := c.run(bad)
		if err == nil {
			t.Fatalf("%s: want the protected branch blocked", c.name)
		}
		msg := err.Error()
		if strings.Contains(msg, "opskit override") || strings.Contains(msg, "echo PWNED") {
			t.Errorf("%s: the message carries a pasteable command or the directory's shell syntax: %s", c.name, msg)
		}
		if !strings.Contains(msg, "repository path") {
			t.Errorf("%s: the message does not name the unsafe part: %s", c.name, msg)
		}
		err = c.run(good)
		if err == nil || !strings.Contains(err.Error(), `opskit override --rule `) || !strings.Contains(err.Error(), `--cwd "`+good+`"`) {
			t.Errorf("%s: control: a plain directory must get the override command, got %v", c.name, err)
		}
	}
}
