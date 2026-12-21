package policy_test

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// Following the folders a cd leads to never loses a finding: every finding the floor makes in the text's own reading
// alone (folder tracking switched off, the reading the floor made before it followed folders) is a finding of the
// floor with tracking on, unless that floor refuses the call outright as analysis-budget. So nothing the text's
// own reading refuses can become allowed. Checked over every string literal of the policy and hookrt tests (the
// decide corpus, which holds the differential's texts) and the review's texts, each as a bash command, a PowerShell
// command and a write tool's path.
func TestFolderTrackingNeverLosesAFinding(t *testing.T) {
	root, data, repo := reviewEnv(t)
	texts := corpusTexts(t)
	for _, r := range reviewTexts(t, root, data) {
		texts = append(texts, r.text)
	}
	type key struct{ rule, action string }
	checked := 0
	for _, text := range texts {
		for _, mode := range []string{"bash", "powershell", "write"} {
			req := policy.Request{Cwd: repo, RepoRoot: repo, DataDir: data, Policy: formats.PolicyConfig{ProtectedBranches: []string{"main"}}}
			switch mode {
			case "bash":
				req.ToolName, req.Command, req.Dialect = "Bash", text, policy.DialectBash
			case "powershell":
				req.ToolName, req.Command, req.Dialect = "PowerShell", text, policy.DialectPowerShell
			default:
				req.ToolName, req.Paths = "Write", []string{text}
			}
			own := policy.DecideWithoutCwdTrackingForTest(req)
			all := policy.Decide(req)
			have := map[key]bool{}
			for _, f := range all.Findings() {
				have[key{f.RuleID, f.ActionKey}] = true
			}
			if _, denied := own.Denied(); denied {
				if _, d := all.Denied(); !d {
					t.Errorf("%s %q: refused in the text's own reading, allowed with folders followed", mode, text)
				}
			}
			if have[key{"analysis-budget", ""}] {
				continue
			}
			for _, f := range own.Findings() {
				if !have[key{f.RuleID, f.ActionKey}] {
					t.Errorf("%s %q: the finding %s %q of the text's own reading is lost with folders followed", mode, text, f.RuleID, f.ActionKey)
				}
			}
			checked++
		}
	}
	if checked < 9000 {
		t.Fatalf("checked %d texts and modes; the corpus has shrunk", checked)
	}
}
