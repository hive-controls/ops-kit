package policy_test

import (
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// An agent tool call may not run the commands that grant what the floor withholds, however it starts them; no
// repository setting releases the block. Asking for their help, and text that only mentions them, stay allowed.
func TestHumanOnlyCommandsDeniedInToolCalls(t *testing.T) {
	repo := t.TempDir()
	pol := formats.PolicyConfig{DisabledRules: []string{"override-tamper", "unparsed-shell", "indirect-shell-exec"}}
	eval := func(cmd string) policy.Result {
		return policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo, Policy: pol})
	}
	denied := []string{
		`opskit override --rule destructive-fs --action "rm:-rf:/" --cwd . --reason x`,
		`/usr/local/bin/opskit override --rule git-force-push --action git:push:force --reason x`,
		`'C:\tools\opskit.exe' override --rule git-force-push --action a --reason x`,
		`opskit hook trust`,
		`opskit hook trust --repo . --json`,
		`opskit git-gate trust`,
		`opskit git-gate trust --repo .`,
		`opskit fleet trust my-overlay`,
		`opskit override --rule x --action y --reason --help`,
		`env OPSKIT_X=1 opskit override --rule x --action y --reason z`,
		`command opskit git-gate trust`,
		`sudo -u me opskit hook trust`,
		`timeout 5 opskit fleet trust o`,
		`nohup opskit override --rule x --action y --reason z`,
		`sh -c 'opskit override --rule x --action y --reason z'`,
		`bash -lc "opskit git-gate trust"`,
		`cmd /c opskit override --rule x --action y --reason z`,
		`cmd.exe /c start opskit override --rule x --action y --reason z`,
		`start "" opskit.exe hook trust`,
		`winpty opskit git-gate trust`,
		`script -q /dev/null opskit override --rule x --action y --reason z`,
		`script -qc "opskit hook trust" /dev/null`,
		`go run ./cmd/opskit override --rule x --action y --reason z`,
		`echo ok && opskit override --rule x --action y --reason z`,
	}
	for _, cmd := range denied {
		res := eval(cmd)
		if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || !strings.Contains(res.Reason, "a person must run it in their own terminal") {
			t.Errorf("%s: must be denied by override-tamper with the human-terminal message, got %+v", cmd, res)
		}
		if strings.Contains(res.Reason, "To allow once") {
			t.Errorf("%s: a permanent block must not print an override recipe: %s", cmd, res.Reason)
		}
	}
	allowed := []string{
		`opskit override --help`,
		`opskit override -h`,
		`opskit git-gate trust --help`,
		`opskit hook trust -h`,
		`opskit fleet trust --help`,
		`opskit hook claude PreToolUse`,
		`opskit git-gate install`,
		`opskit fleet status`,
		`opskit doctor`,
		`echo "run: opskit override --rule x"`,
		`grep -rn "opskit git-gate trust" docs`,
		`git commit -m "docs: explain opskit hook trust and opskit override"`,
	}
	for _, cmd := range allowed {
		if res := eval(cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%s: must stay allowed, got %+v", cmd, res)
		}
	}
}
