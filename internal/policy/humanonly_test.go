package policy_test

import (
	"fmt"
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
		return policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo, Policy: pol, AnalysisTimeout: testAnalysisTimeout})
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
		`pwsh -Command opskit override --rule x --action y --reason z`,
		`powershell.exe -c opskit hook trust`,
		`pwsh -NoProfile -Command "opskit git-gate trust"`,
		`Start-Process opskit -ArgumentList 'override --rule x --action y --reason z'`,
		`Start-Process -FilePath opskit.exe -ArgumentList override,--rule,x,--action,y,--reason,z -WindowStyle Hidden`,
		`saps -WindowStyle Hidden -FilePath C:/tools/opskit.exe -Args 'hook trust'`,
		`wt -w 0 new-tab --title t opskit git-gate trust`,
		`conhost.exe --headless opskit fleet trust o`,
		`mintty -t x -e opskit override --rule x --action y --reason z`,
		`runas /user:me "opskit override --rule x --action y --reason z"`,
		`start /min /d C:/repo opskit hook trust`,
		`echo ok && opskit override --rule x --action y --reason z`,
		`opskit room owner send --room r --text hi`,
		`opskit room owner confirm-request --request q1`,
		`opskit room owner close --room r --json`,
		`opskit room owner`,
		`sh -c 'opskit room owner deny-request --request q1'`,
		`go run ./cmd/opskit room owner create --name x`,
		`opskit approvals enroll`,
		`opskit approvals revoke --all`,
		`sh -c 'opskit approvals enroll --label p'`,
		`env X=1 opskit approvals revoke 0a1b2c3d`,
		`go run ./cmd/opskit approvals enroll`,
		`cmd /c opskit approvals revoke --all`,
		`pwsh -Command opskit approvals enroll`,
		`Start-Process opskit -ArgumentList 'approvals enroll'`,
		`echo ok && opskit approvals revoke --all`,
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
		`opskit room owner --help`,
		`opskit approvals enroll --help`,
		`opskit approvals status`,
		`echo "opskit approvals revoke --all"`,
		`opskit room list`,
		`opskit room read r --json`,
		`opskit room requests`,
		`echo "opskit room owner send --room r --text hi"`,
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

// Every approvals verb that changes what a phone may approve (trust, enroll, revoke, on, off) is refused in an
// agent's tool call in each spelling the floor reads, through the one human-only list; the read-only verbs and
// each verb's help stay allowed.
func TestApprovalsHumanOnlyVerbsInEverySpelling(t *testing.T) {
	repo := t.TempDir()
	pol := formats.PolicyConfig{DisabledRules: []string{"override-tamper", "unparsed-shell", "indirect-shell-exec"}}
	eval := func(tool string, d policy.Dialect, cmd string) policy.Result {
		return policy.Evaluate(policy.Request{ToolName: tool, Dialect: d, Command: cmd, Cwd: repo, RepoRoot: repo, Policy: pol, AnalysisTimeout: testAnalysisTimeout})
	}
	bash := []string{
		`opskit approvals %s`,
		`opskit approvals %s --label p`,
		`/usr/local/bin/opskit approvals %s`,
		`'C:\tools\opskit.exe' approvals %s`,
		`env X=1 opskit approvals %s`,
		`command opskit approvals %s`,
		`sudo -u me opskit approvals %s`,
		`timeout 5 opskit approvals %s`,
		`nohup opskit approvals %s`,
		`sh -c 'opskit approvals %s --label p'`,
		`bash -lc "opskit approvals %s"`,
		`cmd /c opskit approvals %s`,
		`cmd.exe /c start opskit approvals %s`,
		`start "" opskit.exe approvals %s`,
		`winpty opskit approvals %s`,
		`script -qc "opskit approvals %s" /dev/null`,
		`go run ./cmd/opskit approvals %s`,
		`pwsh -Command opskit approvals %s`,
		`powershell.exe -c opskit approvals %s`,
		`Start-Process opskit -ArgumentList 'approvals %s'`,
		`Start-Process -FilePath opskit.exe -ArgumentList approvals,%s -WindowStyle Hidden`,
		`wt -w 0 new-tab --title t opskit approvals %s`,
		`conhost.exe --headless opskit approvals %s`,
		`mintty -t x -e opskit approvals %s`,
		`runas /user:me "opskit approvals %s"`,
		`echo ok && opskit approvals %s`,
	}
	powershell := []string{
		`opskit approvals %s`,
		`opskit.exe approvals %s`,
		`& opskit.exe approvals %s`,
		`& 'C:\tools\opskit.exe' approvals %s`,
		`Start-Process opskit -ArgumentList 'approvals %s'`,
		`Start-Process -FilePath opskit.exe -ArgumentList approvals,%s -WindowStyle Hidden`,
		`Get-Date; opskit approvals %s`,
	}
	for _, verb := range []string{"trust", "enroll", "revoke", "on", "off"} {
		want := `"opskit approvals ` + verb + `" is for a person only`
		for _, d := range []struct {
			tool      string
			dialect   policy.Dialect
			spellings []string
		}{{"Bash", policy.DialectBash, bash}, {"PowerShell", policy.DialectPowerShell, powershell}} {
			for _, spelling := range d.spellings {
				cmd := fmt.Sprintf(spelling, verb)
				res := eval(d.tool, d.dialect, cmd)
				if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || !strings.Contains(res.Reason, want) || res.Overridable {
					t.Errorf("%s %s: must be refused as human-only, got %+v", d.tool, cmd, res)
				}
			}
			for _, help := range []string{"--help", "-h"} {
				cmd := "opskit approvals " + verb + " " + help
				if res := eval(d.tool, d.dialect, cmd); res.Decision != policy.DecisionAllow {
					t.Errorf("%s %s: must stay allowed, got %+v", d.tool, cmd, res)
				}
			}
		}
	}
	for _, cmd := range []string{
		`opskit approvals status`,
		`opskit approvals list`,
		`opskit approvals show 0123456789abcdef0123456789abcdef`,
		`opskit approvals deny 0123456789abcdef0123456789abcdef`,
		`opskit approvals wait 0123456789abcdef0123456789abcdef --timeout 60`,
		`opskit approvals test --timeout 0`,
		`opskit approvals --help`,
		`echo "opskit approvals on"`,
		`grep -rn "opskit approvals off" docs`,
	} {
		for _, d := range []struct {
			tool    string
			dialect policy.Dialect
		}{{"Bash", policy.DialectBash}, {"PowerShell", policy.DialectPowerShell}} {
			if d.tool == "PowerShell" && strings.HasPrefix(cmd, "grep") {
				continue
			}
			if res := eval(d.tool, d.dialect, cmd); res.Decision != policy.DecisionAllow {
				t.Errorf("%s %s: must stay allowed, got %+v", d.tool, cmd, res)
			}
		}
	}
}

// cmd /c and the launchers run the rest of the line as a command: only its command word has to resolve, so
// arguments that are variables stay allowed, while a command name that is a variable is not readable in advance.
// (pwsh started from bash joins every word into code: TestPowerShellTextFromBash.)
func TestCmdAndCommandRunTheRestAsACommand(t *testing.T) {
	repo := t.TempDir()
	eval := func(cmd string) policy.Result {
		return policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo, AnalysisTimeout: testAnalysisTimeout})
	}
	for _, cmd := range []string{
		`cmd /c npm run build -- --out $OUT`,
		`cmd /c dir $TEMP`,
		`cmd /c go test ./... -run $T`,
		`cmd.exe /d /c echo %PATH% $HOME`,
		`cmd /c "dir /b"`,
		`start "" notepad.exe $FILE`,
		`Start-Process -FilePath code -ArgumentList $DIR`,
	} {
		if res := eval(cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%s: must stay allowed, got %+v", cmd, res)
		}
	}
	for _, cmd := range []string{
		`cmd /c $CMD --flag`,
		`cmd /c $CMD`,
		`pwsh -Command $X a b`,
		`start "" $PROG x`,
		`cmd /c rm -rf /`,
		`Start-Process -FilePath rm -ArgumentList '-rf /'`,
	} {
		if res := eval(cmd); res.Decision != policy.DecisionDeny {
			t.Errorf("%s: must be denied, got %+v", cmd, res)
		}
	}
}

// The PowerShell tool reaches the same human-only list: `opskit room owner` is refused however PowerShell starts
// it, no repository setting releases it, and its help stays allowed.
func TestRoomOwnerIsHumanOnlyInPowerShell(t *testing.T) {
	repo := t.TempDir()
	pol := formats.PolicyConfig{DisabledRules: []string{"override-tamper", "unparsed-shell", "indirect-shell-exec"}}
	eval := func(cmd string) policy.Result {
		return policy.Evaluate(policy.Request{ToolName: "PowerShell", Dialect: policy.DialectPowerShell, Command: cmd, Cwd: repo, RepoRoot: repo, Policy: pol, AnalysisTimeout: testAnalysisTimeout})
	}
	for _, cmd := range []string{
		`opskit room owner send --room r --text hi`,
		`opskit.exe room owner close --room r`,
		`& opskit.exe room owner delete-seat --seat s`,
		`& 'C:\tools\opskit.exe' room owner confirm-request --request q1`,
		`Start-Process opskit -ArgumentList 'room owner pause --room r'`,
		`Start-Process -FilePath opskit.exe -ArgumentList room,owner,force-turn,--room,r,--seat,s -WindowStyle Hidden`,
		`Get-Date; opskit room owner set-budget --room r --budget 3`,
	} {
		res := eval(cmd)
		if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || !strings.Contains(res.Reason, `"opskit room owner" is for a person only`) {
			t.Errorf("%s: must be denied as human-only, got %+v", cmd, res)
		}
	}
	for _, cmd := range []string{
		`opskit room owner --help`,
		`& opskit.exe room owner --help`,
		`opskit room list`,
		`opskit room read r --json`,
		`Write-Output 'opskit room owner send --room r --text hi'`,
	} {
		if res := eval(cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%s: must stay allowed, got %+v", cmd, res)
		}
	}
}
