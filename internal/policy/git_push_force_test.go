package policy_test

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// Every way a git push can overwrite or remove what the remote holds is refused by git-force-push, with the same
// action key as --force, however the option is spelled: with a value, abbreviated as git accepts, in a cluster of
// short options, after the refspecs or after "--", or set for the push by -c on the command line.
func TestGitPushForceEveryForm(t *testing.T) {
	repo := t.TempDir()
	decide := func(d policy.Dialect, cmd string) policy.Result {
		tool := "Bash"
		if d == policy.DialectPowerShell {
			tool = "PowerShell"
		}
		return policy.Evaluate(policy.Request{ToolName: tool, Command: cmd, Dialect: d, Cwd: repo, RepoRoot: repo,
			Policy: formats.PolicyConfig{ProtectedBranches: []string{"main"}}, AnalysisTimeout: testAnalysisTimeout})
	}
	force := []string{
		"git push --force origin feature",
		"git push -f origin feature",
		"git push -uf origin feature",
		"git push -fu origin feature",
		"git push -qvf origin feature",
		"git push --force-with-lease origin feature",
		"git push --force-with-lease=feature origin feature",
		"git push --force-with-lease=feature:0123abcd origin feature",
		"git push --force-with-lease=refs/heads/feature: origin feature",
		"git push --force-with-lease --force-if-includes origin feature",
		"git push --force-if-includes origin feature",
		"git push origin +feature",
		"git push origin +feature:feature",
		"git push origin 'refs/heads/*:refs/heads/*' +HEAD:feature",
		"git push --mirror origin",
		"git push --prune origin 'refs/heads/*:refs/heads/*'",
		"git push --all --force origin",
		"git push --tags -f origin",
		"git push --forc origin feature",
		"git push --force-w origin feature",
		"git push --force-with-l=feature origin feature",
		"git push --force-i origin feature",
		"git push --mir origin",
		"git push --pru origin feature",
		"git push origin feature --force",
		"git push origin feature -f",
		"git push origin -- +feature",
		"git -C . push --force origin feature",
		"git -c remote.origin.push=+refs/heads/*:refs/heads/* push origin",
		"git -c remote.origin.mirror=true push origin",
		"git -c push.default=current push --force-with-lease=feature",
		"git config remote.origin.push +refs/heads/*:refs/heads/*",
	}
	deleteMain := []string{
		"git push origin --delete main",
		"git push origin -d main",
		"git push -d origin main",
		"git push -ud origin main",
		"git push --del origin main",
		"git push origin :main",
		"git push origin :refs/heads/main",
		"git push origin -- :main",
	}
	allowed := []string{
		"git push origin feature",
		"git push -u origin feature",
		"git push --set-upstream origin feature",
		"git push --follow-tags origin feature",
		"git push --tags origin",
		"git push --no-force-with-lease origin feature",
		"git push -o ci.skip origin feature",
		"git push --push-option=x origin feature",
		"git push origin --delete feature",
		"git push origin :feature",
		"git push --dry-run origin feature",
		"git push --porcelain --progress origin feature",
		"git -c push.default=current push origin feature",
		"git -c remote.origin.push=refs/heads/feature:refs/heads/feature push origin",
		"git config remote.origin.push refs/heads/feature",
		"git config --get remote.origin.push",
		"git push origin -- -f",               // after "--", "-f" is a branch's name, not the option
		"git push origin -- --delete feature", // likewise "--delete"
	}
	for _, d := range []policy.Dialect{policy.DialectBash, policy.DialectPowerShell} {
		for _, cmd := range force {
			res := decide(d, cmd)
			if res.Decision != policy.DecisionDeny || res.RuleID != "git-force-push" || res.ActionKey != "git:push:force" || !res.Overridable {
				t.Errorf("%s %q: want the overridable git-force-push refusal with action git:push:force, got %s %s %q (%s)", d, cmd, res.Decision, res.RuleID, res.ActionKey, res.Reason)
			}
		}
		for _, cmd := range deleteMain {
			res := decide(d, cmd)
			if res.Decision != policy.DecisionDeny || res.RuleID != "git-force-push" || res.ActionKey != "git:push:delete:main" {
				t.Errorf("%s %q: want the git-force-push refusal of deleting main, got %s %s %q (%s)", d, cmd, res.Decision, res.RuleID, res.ActionKey, res.Reason)
			}
		}
		for _, cmd := range allowed {
			if res := decide(d, cmd); res.Decision != policy.DecisionAllow {
				t.Errorf("%s %q: want allow, got %s %s (%s)", d, cmd, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
}

// The force-push refusals main already made keep their text, byte for byte.
func TestGitPushForceTextUnchanged(t *testing.T) {
	repo := t.TempDir()
	for cmd, want := range map[string]string{
		"git push --force origin feature":            `[git-force-push] force/mirror git push (--force) can overwrite shared history`,
		"git push --force-with-lease origin feature": `[git-force-push] force/mirror git push (--force-with-lease) can overwrite shared history`,
		"git push -uf origin feature":                `[git-force-push] force/mirror git push (-uf) can overwrite shared history`,
		"git push origin +feature":                   `[git-force-push] forced refspec "+feature" can overwrite remote history`,
		"git push --mirror origin":                   `[git-force-push] force/mirror git push (--mirror) can overwrite shared history`,
	} {
		res := policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo, AnalysisTimeout: testAnalysisTimeout})
		wantFull := want + ` (To allow once from an interactive terminal: opskit override --rule git-force-push --action "git:push:force" --cwd "` + repo + `" --reason "<why>")`
		if res.Reason != wantFull {
			t.Errorf("%q:\n got %s\nwant %s", cmd, res.Reason, wantFull)
		}
	}
}
