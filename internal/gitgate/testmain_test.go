package gitgate_test

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
)

// TestMain keeps every test in this package off the developer's real opskit profile and
// private terms list: a public_repo fixture would otherwise read them. It also lets the test
// binary stand in for `git` (see installFailingGit).
func TestMain(m *testing.M) {
	if real := os.Getenv(fakeGitEnv); real != "" {
		os.Exit(fakeGit(real))
	}
	dir, err := os.MkdirTemp("", "gitgate-test-cfg-*")
	if err != nil {
		os.Exit(2)
	}
	os.Setenv("OPSKIT_CONFIG_DIR", dir)
	os.Setenv("OPSKIT_DATA_DIR", dir)
	os.Unsetenv(denylist.EnvTermsFile)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

const fakeGitEnv = "OPSKIT_TEST_FAKE_GIT"

// fakeGit runs the real git, except that `cat-file --batch-check` dies the way an
// out-of-memory kill does (exit 137).
func fakeGit(real string) int {
	for _, a := range os.Args[1:] {
		if a == "--batch-check" {
			return 137
		}
	}
	cmd := exec.Command(real, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}
