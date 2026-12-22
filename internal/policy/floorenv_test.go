package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// cwdEnv is a root folder that holds a data directory "data" (with the guard's files and its approvals folder) and
// a repository "repo" (with a build folder and a folder that shares the data directory's name).
func cwdEnv(t *testing.T) (root, data, repo string) {
	t.Helper()
	root = t.TempDir()
	data = filepath.Join(root, "data")
	repo = filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(data, policy.ApprovalsDirName, "inbox"), filepath.Join(repo, "build"), filepath.Join(repo, "data"), filepath.Join(repo, "src")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(data, "trusted-hooks.json"), filepath.Join(data, "daemon.token"), filepath.Join(data, "approvals-trust.json")} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, data, repo
}

func cwdDecide(d policy.Dialect, cwd, repo, data, cmd string) policy.Result {
	tool := "Bash"
	if d == policy.DialectPowerShell {
		tool = "PowerShell"
	}
	return policy.Evaluate(policy.Request{ToolName: tool, Command: cmd, Dialect: d, Cwd: cwd, RepoRoot: repo, DataDir: data, AnalysisTimeout: testAnalysisTimeout})
}

// psSpellings is a PowerShell text as written and, when it holds a "/", with every "/" written "\": PowerShell
// separates names with either on every system, so both must be judged alike on Linux, macOS and Windows.
func psSpellings(cmd string) []string {
	if !strings.Contains(cmd, "/") || strings.Contains(cmd, "://") {
		return []string{cmd}
	}
	return []string{cmd, strings.ReplaceAll(cmd, "/", `\`)}
}
