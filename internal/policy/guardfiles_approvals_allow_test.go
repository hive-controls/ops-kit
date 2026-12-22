package policy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// TestApprovalsGuardKeepsWhatMainAllows is a differential table: every command here is allowed by the floor on main,
// before phone approval existed (checked by running this same file against main), and must stay allowed. A
// project folder named approvals is not opskit's approvals folder, however it is reached: after a cd, behind a
// variable, or through a PowerShell copy. Only the approvals folder in opskit's data directory is a guard file.
// The policy is the default one: nothing is switched off.
func TestApprovalsGuardKeepsWhatMainAllows(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	proj := filepath.Join(root, "proj")
	for _, d := range []string{dataDir, filepath.Join(proj, "approvals"), filepath.Join(proj, "src"), filepath.Join(proj, "templates", "approvals")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(proj, "approvals", "old.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		dialect policy.Dialect
		cmd     string
	}{
		// The review's six rows.
		{"cd, then redirect into ../approvals", policy.DialectBash, `cd src && echo hi > ../approvals/notes.md`},
		{"cd twice into ../approvals, then touch", policy.DialectBash, `cd src && cd ../approvals && touch x`},
		{"cd, then rm -rf approvals", policy.DialectBash, `cd src && rm -rf approvals`},
		{"redirect behind $PWD", policy.DialectBash, `echo hi > "$PWD/approvals/x.md"`},
		{"powershell copy of a folder holding approvals", policy.DialectPowerShell, `cp -r "$FIXTURES"/. "$WORK"`},
		{"touch behind $HOME", policy.DialectBash, `touch $HOME/work/approvals/notes.md`},
		// Ordinary project work in a folder named approvals.
		{"mkdir and write", policy.DialectBash, `mkdir -p approvals && echo x > approvals/a.md`},
		{"cd in, then git add", policy.DialectBash, `cd approvals && git add .`},
		{"rm a build folder inside it", policy.DialectBash, `rm -rf ./approvals/build`},
		{"copy a template in", policy.DialectBash, `cp -r templates/approvals ./approvals`},
		{"cd, then rename inside it", policy.DialectBash, `cd src && mv ../approvals/old.md ../approvals/new.md`},
		{"behind a project variable", policy.DialectBash, `rm -rf "$OUT/approvals"`},
		{"powershell: set-location, then new-item", policy.DialectPowerShell, `Set-Location approvals; New-Item notes.md`},
		{"powershell: remove inside it after cd", policy.DialectPowerShell, `Set-Location src; Remove-Item ../approvals/old.md`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tool := "Bash"
			if c.dialect == policy.DialectPowerShell {
				tool = "PowerShell"
			}
			res := policy.Evaluate(policy.Request{ToolName: tool, Dialect: c.dialect, Command: c.cmd, Cwd: proj, RepoRoot: proj, DataDir: dataDir, AnalysisTimeout: testAnalysisTimeout})
			if res.Decision != policy.DecisionAllow {
				t.Fatalf("main allows this; got %+v", res)
			}
		})
	}
}
