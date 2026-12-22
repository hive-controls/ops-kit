package policy_test

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// Every git subcommand that throws away uncommitted work is refused by git-destructive-worktree, whatever the
// subcommand: switch -f as checkout -f, worktree remove --force, read-tree -u --reset and rm -f.
func TestGitDiscardsUncommittedWork(t *testing.T) {
	repo := t.TempDir()
	decide := func(d policy.Dialect, cmd string) policy.Result {
		tool := "Bash"
		if d == policy.DialectPowerShell {
			tool = "PowerShell"
		}
		return policy.Evaluate(policy.Request{ToolName: tool, Command: cmd, Dialect: d, Cwd: repo, RepoRoot: repo, AnalysisTimeout: testAnalysisTimeout})
	}
	refused := map[string]string{
		"git checkout -f feature":                   "git:checkout:force",
		"git checkout -- src/main.go":               "git:checkout:pathspec",
		"git checkout .":                            "git:checkout:dot",
		"git restore src/main.go":                   "git:restore:worktree",
		"git reset --hard":                          "git:reset:hard",
		"git reset --merge":                         "git:reset:merge",
		"git clean -fd":                             "git:clean:force",
		"git stash drop":                            "git:stash:drop",
		"git stash clear":                           "git:stash:clear",
		"git branch -D feature":                     "git:branch:delete-force",
		"git switch -f feature":                     "git:switch:force",
		"git switch --force feature":                "git:switch:force",
		"git switch --discard-changes feature":      "git:switch:force",
		"git switch --disc feature":                 "git:switch:force",
		"git switch -fc topic":                      "git:switch:force",
		"git worktree remove --force ../wt":         "git:worktree:remove-force",
		"git worktree remove -f -f ../wt":           "git:worktree:remove-force",
		"git worktree remove ../wt --force":         "git:worktree:remove-force",
		"git read-tree -u --reset HEAD":             "git:read-tree:reset",
		"git read-tree --reset -u HEAD":             "git:read-tree:reset",
		"git read-tree -u --res HEAD":               "git:read-tree:reset", // git takes a unique prefix of a long option
		"git -C . switch --discard-changes feature": "git:switch:force",
	}
	allowed := []string{
		"git switch feature",
		"git switch -c topic",
		"git switch -C topic",
		"git switch --force-create topic",
		"git switch --detach HEAD~1",
		"git worktree remove ../wt",
		"git worktree add ../wt feature",
		"git worktree prune",
		"git read-tree HEAD",
		"git read-tree -m -u HEAD feature",
		"git rm src/main.go",
		// git rm -f deletes no more than rm -rf of the same files, which is allowed: refusing it would protect nothing.
		"git rm -f src/main.go",
		"git rm -rf src",
		"git rm --force src/main.go",
		"git rm --cached -f src/main.go",
		"git rm -r --cached src",
		"git rebase --abort",
		"git branch -f feature HEAD~1",
		"git branch -M old new",
	}
	for _, d := range []policy.Dialect{policy.DialectBash, policy.DialectPowerShell} {
		for cmd, key := range refused {
			res := decide(d, cmd)
			if res.Decision != policy.DecisionDeny || res.RuleID != "git-destructive-worktree" || res.ActionKey != key || !res.Overridable {
				t.Errorf("%s %q: want the overridable git-destructive-worktree refusal %s, got %s %s %q (%s)", d, cmd, key, res.Decision, res.RuleID, res.ActionKey, res.Reason)
			}
		}
		for _, cmd := range allowed {
			if res := decide(d, cmd); res.Decision != policy.DecisionAllow {
				t.Errorf("%s %q: want allow, got %s %s (%s)", d, cmd, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
}
