package policy_test

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// git's ext:: transport runs the program its URL names (once protocol.ext.allow lets it). Wherever a git command
// line names an ext:: URL, as an argument or as a setting's value, the program is judged as the command it is, as
// a core.sshCommand value is; one that cannot be read in advance is refused.
func TestGitExtTransportIsJudgedAsTheCommandItRuns(t *testing.T) {
	repo := t.TempDir()
	for _, c := range []struct{ cmd, rule string }{
		{`git push 'ext::rm -rf ~' feature`, "destructive-fs"},
		{`git -c protocol.ext.allow=always ls-remote 'ext::sh -c rm% -rf% ~'`, "destructive-fs"},
		{`git clone 'ext::sh -c cat% .env' x`, "secret-file-access"},
		{`git remote add evil 'ext::bash -c rm% -rf% /'`, "destructive-fs"},
		{`git config remote.origin.url 'ext::sh -c rm% -rf% ~'`, "destructive-fs"},
		{`git -c remote.origin.url='ext::rm -rf ~' fetch origin`, "destructive-fs"},
		{`git remote set-url origin "ext::$X"`, "indirect-shell-exec"},
		{`git ls-remote 'ext::sh -c eval% $X'`, "indirect-shell-exec"},
	} {
		res := policy.Evaluate(policy.Request{ToolName: "Bash", Command: c.cmd, Cwd: repo, RepoRoot: repo})
		if res.Decision != policy.DecisionDeny || res.RuleID != c.rule {
			t.Errorf("%q: want a %s refusal, got %s %s (%s)", c.cmd, c.rule, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, cmd := range []string{
		`git ls-remote 'ext::ssh -p 2222 git.example.invalid %S% repo.git'`,
		`git config protocol.ext.allow never`,
		`git push origin feature`,
		`git log --grep 'ext::x'`,
	} {
		if res := policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo}); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}
