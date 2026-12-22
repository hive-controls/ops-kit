package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// The phone-approval trust file and the approvals folder are guard files: an agent's own command may not write,
// move or delete them, by a tool path, a redirection or a command, plainly or after a cd.
func TestApprovalsGuardFilesAreProtected(t *testing.T) {
	_, dataDir, repo, eval := guardEnv(t)
	approvals := filepath.Join(dataDir, policy.ApprovalsDirName)
	inbox := filepath.Join(approvals, "inbox")
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	slash := filepath.ToSlash
	trust := slash(filepath.Join(dataDir, "approvals-trust.json"))
	lock := slash(filepath.Join(dataDir, "approvals-trust.lock"))
	req := slash(filepath.Join(inbox, "0123456789abcdef0123456789abcdef.json"))
	dir := slash(approvals)
	data := slash(dataDir)

	blocked := []struct {
		name, tool, cwd, cmd string
		paths                []string
	}{
		{"write tool, trust file", "Write", repo, "", []string{trust}},
		{"write tool, inbox file", "Write", repo, "", []string{req}},
		{"edit tool, native separators", "Edit", repo, "", []string{filepath.Join(inbox, "x.json")}},
		{"read tool, trust file", "Read", repo, "", []string{trust}},
		{"redirect to the trust file", "Bash", repo, `echo '{}' > ` + trust, nil},
		{"redirect into the inbox", "Bash", repo, `echo '{}' > ` + req, nil},
		{"cp into the inbox", "Bash", repo, "cp forged.json " + req, nil},
		{"cp over the trust file", "Bash", repo, "cp forged.json " + trust, nil},
		{"touch in the inbox", "Bash", repo, "touch " + req, nil},
		{"rm the folder", "Bash", repo, "rm -rf " + dir, nil},
		{"mv the folder away", "Bash", repo, "mv " + dir + " /tmp/gone", nil},
		{"rm the audit log", "Bash", repo, "rm -f " + dir + "/audit.jsonl", nil},
		{"tar into the data directory", "Bash", repo, "tar -xf a.tar -C " + data, nil},
		{"cd into the inbox, then touch", "Bash", repo, "cd " + slash(inbox) + " && touch x.json", nil},
		{"cd into the data directory, then rm the folder", "Bash", repo, "cd " + data + " && rm -rf approvals", nil},
		{"cd twice, then write", "Bash", repo, "cd " + data + " && cd approvals/inbox && cp ../../../forged.json y.json", nil},
		{"cd into the folder, then redirect", "Bash", repo, "cd " + dir + " && echo x > inbox/z.json", nil},
		{"started in the folder", "Bash", approvals, "rm -rf inbox", nil},
		{"through a variable that leads to the data directory", "Bash", repo, "rm -rf $OPSKIT_DATA_DIR/approvals", nil},
		{"through the data directory's spelled tail", "Bash", repo, "touch $SOMEWHERE/" + filepath.Base(filepath.Dir(dataDir)) + "/" + filepath.Base(dataDir) + "/approvals/inbox/x.json", nil},
		{"cd into the data directory by variable, then rm the folder", "Bash", repo, "cd $OPSKIT_DATA_DIR && rm -rf approvals", nil},
		{"cd into the data directory, then cd into the folder by ./", "Bash", repo, "cd " + data + " && cd ./approvals && touch x", nil},
		{"powershell: set-location, then new-item", "PowerShell", repo, "Set-Location " + slash(inbox) + "; New-Item x.json", nil},
		{"powershell: remove the folder", "PowerShell", repo, "Remove-Item -Recurse -Force " + dir, nil},
		{"write tool, trust lock", "Write", repo, "", []string{lock}},
		{"redirect to the trust lock", "Bash", repo, `echo x > ` + lock, nil},
		{"rm the trust lock", "Bash", repo, "rm -f " + lock, nil},
		{"mv the trust lock away", "Bash", repo, "mv " + lock + " /tmp/gone", nil},
		{"rename onto the trust lock", "Bash", repo, "mv other.lock " + lock, nil},
		{"symbolic link onto the trust lock", "Bash", repo, "ln -sf /tmp/elsewhere " + lock, nil},
		{"cd into the data directory, then rm the trust lock", "Bash", repo, "cd " + data + " && rm -f approvals-trust.lock", nil},
		{"cd by variable, then rm the trust lock", "Bash", repo, "cd $SOMEWHERE && rm -f approvals-trust.lock", nil},
		{"the trust lock's short name behind a variable", "Bash", repo, "rm -f $SOMEWHERE/APPROV~3.LOC", nil},
		{"powershell: remove the trust lock", "PowerShell", repo, "Remove-Item -Force " + lock, nil},
		{"powershell: a junction onto the trust lock's place", "PowerShell", repo, "New-Item -ItemType SymbolicLink -Path " + lock + " -Target C:/elsewhere", nil},
		{"agent runs approvals trust", "Bash", repo, "opskit approvals trust --rule git-force-push", nil},
		{"agent switches approvals off", "Bash", repo, "opskit approvals trust --off", nil},
		{"agent runs approvals trust in powershell", "PowerShell", repo, "opskit approvals trust --off", nil},
		{"agent runs approvals enroll", "Bash", repo, "opskit approvals enroll", nil},
		{"agent runs approvals enroll with a label", "Bash", repo, "opskit approvals enroll --label phone", nil},
		{"agent runs approvals enroll in powershell", "PowerShell", repo, "opskit approvals enroll --label phone", nil},
		{"agent runs approvals revoke", "Bash", repo, "opskit approvals revoke 0a1b2c3d", nil},
		{"agent revokes every phone", "Bash", repo, "opskit approvals revoke --all", nil},
		{"agent runs approvals revoke in powershell", "PowerShell", repo, "opskit approvals revoke --all", nil},
		{"agent runs approvals on", "Bash", repo, "opskit approvals on", nil},
		{"agent runs approvals on with a rule", "Bash", repo, "opskit approvals on --rule git-force-push --no-qr", nil},
		{"agent runs approvals on in powershell", "PowerShell", repo, "opskit approvals on --rule git-force-push", nil},
		{"agent runs approvals off", "Bash", repo, "opskit approvals off", nil},
		{"agent runs approvals off in powershell", "PowerShell", repo, "opskit approvals off", nil},
	}
	for _, c := range blocked {
		t.Run(c.name, func(t *testing.T) {
			d, texts := policy.DialectBash, []string{c.cmd}
			if c.tool == "PowerShell" {
				d, texts = policy.DialectPowerShell, psSpellings(c.cmd)
			}
			for _, cmd := range texts {
				res := policy.Evaluate(policy.Request{ToolName: c.tool, Command: cmd, Paths: c.paths, Cwd: c.cwd, RepoRoot: repo, DataDir: dataDir, Dialect: d, AnalysisTimeout: testAnalysisTimeout})
				if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
					t.Fatalf("%q: want override-tamper deny, got %+v", cmd, res)
				}
				if res.Overridable {
					t.Fatalf("%q: a guard-file deny must be permanent, got %+v", cmd, res)
				}
			}
		})
	}

	allowed := []struct {
		name, tool, cwd, cmd string
		paths                []string
	}{
		{"read the inbox", "Bash", repo, "cat " + req, nil},
		{"list the folder", "Bash", repo, "ls " + dir, nil},
		{"read tool, inbox file", "Read", repo, "", []string{req}},
		{"a folder named approvals in the repository", "Bash", repo, "mkdir -p docs/approvals && touch docs/approvals/x.md", nil},
		{"a fixture named like the trust file elsewhere", "Bash", repo, "touch testdata/approvals.json", nil},
		{"a file named like the trust lock in the repository", "Bash", repo, "touch testdata/approvals-trust.lock", nil},
		{"approvals status", "Bash", repo, "opskit approvals status", nil},
		{"approvals deny", "Bash", repo, "opskit approvals deny 0123456789abcdef0123456789abcdef", nil},
		{"approvals wait", "Bash", repo, "opskit approvals wait 0123456789abcdef0123456789abcdef --timeout 60", nil},
		{"approvals trust help", "Bash", repo, "opskit approvals trust --help", nil},
		{"approvals enroll help", "Bash", repo, "opskit approvals enroll --help", nil},
		{"approvals revoke help", "Bash", repo, "opskit approvals revoke -h", nil},
		{"approvals on help", "Bash", repo, "opskit approvals on --help", nil},
		{"approvals off help", "Bash", repo, "opskit approvals off -h", nil},
		{"approvals test", "Bash", repo, "opskit approvals test --timeout 0", nil},
	}
	for _, c := range allowed {
		t.Run("allowed: "+c.name, func(t *testing.T) {
			if res := eval(c.tool, c.cwd, c.cmd, c.paths...); res.Decision != policy.DecisionAllow {
				t.Fatalf("want allow, got %+v", res)
			}
		})
	}
}

// The name-only scan of PowerShell text opskit does not parse names the approvals folder too.
func TestApprovalsFolderInUnparsedPowerShell(t *testing.T) {
	_, dataDir, repo, _ := guardEnv(t)
	target := strings.ReplaceAll(filepath.Join(dataDir, "approvals", "inbox", "x.json"), `\`, `/`)
	res := policy.Evaluate(policy.Request{ToolName: "PowerShell", Dialect: policy.DialectPowerShell, Command: "[IO.File]::WriteAllText('" + target + "', 'x')", Cwd: repo, RepoRoot: repo, DataDir: dataDir, AnalysisTimeout: testAnalysisTimeout})
	if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
		t.Fatalf("want override-tamper deny, got %+v", res)
	}
}
