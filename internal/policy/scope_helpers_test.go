package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// scopeEnv is an isolated home, overrides directory and repository for tests of override scope.
type scopeEnv struct {
	home, ovr, repo string
}

func newScopeEnv(t *testing.T) scopeEnv {
	t.Helper()
	home := t.TempDir()
	e := scopeEnv{
		home: home,
		ovr:  filepath.Join(home, ".opskit"),
		repo: filepath.Join(home, "repo"),
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, d := range []string{e.ovr, e.repo, filepath.Join(e.repo, "sub")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// mint creates a single-use override token for rule/action scoped to the repo and returns its file path.
func (e scopeEnv) mint(t *testing.T, rule, action string) string {
	t.Helper()
	_, path, err := policy.CreateOverride(e.ovr, rule, action, e.repo, "test", 10*time.Minute, time.Time{})
	if err != nil {
		t.Fatalf("mint %s/%s: %v", rule, action, err)
	}
	return path
}

func (e scopeEnv) eval(cmd string) policy.Result {
	return policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: e.repo, RepoRoot: e.repo, OverridesDir: e.ovr, AnalysisTimeout: testAnalysisTimeout})
}

// tokens counts unconsumed override token files.
func (e scopeEnv) tokens(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir(e.ovr)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), "override.") && strings.HasSuffix(de.Name(), ".json") {
			n++
		}
	}
	return n
}

// isFloor reports whether rule is one of the permanent, never-overridable rules.
func isFloor(rule string) bool { return rule == "override-tamper" || rule == "secret-file-access" }
