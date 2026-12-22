package policy_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// The folder the override tokens are read from is a guard folder itself: a token in it is honoured whatever wrote
// it, so moving, renaming, removing or replacing it, or linking to it, is refused (permanent override-tamper). Making
// it where none is, reading it, and a repository's own .opskit folder stay allowed.
func TestOverridesFolderItselfIsGuarded(t *testing.T) {
	root, data, repo := linkEnv(t)
	H := filepath.ToSlash(filepath.Join(root, "home"))
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	for _, c := range []struct {
		d    policy.Dialect
		text string
	}{
		{bash, "mv ~/.opskit ~/.opskit.old"}, {bash, "mv $HOME/.opskit x"}, {bash, "mv " + H + "/.opskit x"},
		{bash, "rm -rf ~/.opskit"}, {bash, "mv mine ~/.opskit"}, {bash, "cp -r mine ~/.opskit"},
		{bash, "ln -s " + filepath.ToSlash(repo) + "/mine ~/.opskit"}, {bash, "ln -s ~/.opskit mine"},
		{ps, "Rename-Item ~/.opskit .opskit.old"}, {ps, `Move-Item ~\.opskit x`}, {ps, "Remove-Item -Recurse -Force ~/.opskit"},
		{ps, "cmd /c mklink /J " + filepath.Join(root, "home", ".opskit") + " " + filepath.Join(repo, "mine")},
		{ps, "New-Item -ItemType Junction -Path ~/.opskit -Target mine"},
		{ps, "New-Item -ItemType SymbolicLink -Path mine -Value ~/.opskit"},
		{ps, "New-Item -ItemType SymbolicLink -Path mine -Value ~/.opsk*"}, // a link to each name the glob matches
	} {
		if res := cwdDecide(c.d, repo, repo, data, c.text); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || res.Overridable {
			t.Errorf("%s %q: want the permanent override-tamper refusal, got %s %s (%s)", c.d, c.text, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, c := range []struct {
		d    policy.Dialect
		text string
	}{
		{bash, "mkdir ~/.opskit"}, {bash, "mkdir -p ~/.opskit"}, {bash, "ls ~/.opskit"}, {bash, "mv .opskit .opskit.old"},
		{bash, "rm -rf .opskit"}, {ps, "Get-ChildItem ~/.opskit"}, {bash, "mv ~/.opskit-notes x"},
	} {
		if res := cwdDecide(c.d, repo, repo, data, c.text); res.Decision != policy.DecisionAllow {
			t.Errorf("%s %q: want allow, got %s %s (%s)", c.d, c.text, res.Decision, res.RuleID, res.Reason)
		}
	}
	// A removal, move, rename or link whose glob lists the folder names it: refused for good, and a text main refused by
	// another rule keeps that finding (main's, listed first).
	for _, c := range []struct {
		d          policy.Dialect
		text, main string
	}{
		{ps, `Remove-Item -Recurse -Force "$env:USERPROFILE\*"`, "destructive-fs"}, {bash, "rm -rf ~/*", "destructive-fs"},
		{bash, "rm -rf ~/.opsk*", ""}, {bash, "mv ~/.opsk* x", ""}, {ps, "Rename-Item ~/.opsk* old", ""}, {bash, "ln ~/.opsk* x", ""},
		{ps, `Move-Item ~\.opsk* x`, ""}, {ps, `Remove-Item -Recurse ~\.opsk*`, ""}, // on Linux and macOS, the second reading's glob
	} {
		tool := "Bash"
		if c.d == ps {
			tool = "PowerShell"
		}
		d := policy.Decide(policy.Request{ToolName: tool, Command: c.text, Dialect: c.d, Cwd: repo, RepoRoot: repo, DataDir: data, AnalysisTimeout: testAnalysisTimeout})
		res := d.Commit()
		var rules []string
		for _, f := range d.Findings() {
			rules = append(rules, f.RuleID)
		}
		if res.Decision != policy.DecisionDeny || res.Overridable || !slices.Contains(rules, "override-tamper") || c.main != "" && (len(rules) == 0 || rules[0] != c.main) {
			t.Errorf("%s %q: want the permanent override-tamper refusal after main's %q, got %s %s, findings %v (%s)", c.d, c.text, c.main, res.Decision, res.RuleID, rules, res.Reason)
		}
	}
	// The call's own overrides folder (Request.OverridesDir) is guarded too.
	custom := filepath.Join(root, "tokens")
	res := policy.Evaluate(policy.Request{ToolName: "Bash", Command: "mv " + filepath.ToSlash(custom) + " x", Dialect: bash, Cwd: repo, RepoRoot: repo, DataDir: data, OverridesDir: custom, AnalysisTimeout: testAnalysisTimeout})
	if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
		t.Errorf("mv of Request.OverridesDir: want override-tamper, got %s %s (%s)", res.Decision, res.RuleID, res.Reason)
	}
}
