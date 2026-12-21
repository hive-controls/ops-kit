package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// The shapes the third review broke without a test noticing, each pinned: a relative link target read from the link
// as a folder (X3), New-Item's -Type alias (X4) and a -Value cut to a prefix (X5), fsutil's new name (X9), the
// data-directory mark kept after a second cd (X13), and core.hooksPath in any case (N4).
func TestThirdReviewShapesAreRefused(t *testing.T) {
	_, data, repo := linkEnv(t)
	D, P := filepath.ToSlash(data), filepath.ToSlash(repo)
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	for _, c := range []struct {
		name string
		d    policy.Dialect
		cmd  string
		rule string
	}{
		// build is a folder: the link is build/approvals, and its target is read from build.
		{"X3", bash, "ln -s ../../data/approvals " + P + "/build", "override-tamper"},
		{"X4", ps, "New-Item -Type SymbolicLink -Path " + P + "/r.json -Value " + D + "/approvals/limits.json", "override-tamper"},
		{"X4", ps, "New-Item -Ty HardLink -Path " + P + "/r.json -Value " + D + "/approvals/limits.json", "override-tamper"},
		{"X5", ps, "New-Item -ItemType HardLink -Path " + P + "/r.json -Va " + D + "/approvals/limits.json", "override-tamper"},
		{"X5", ps, "New-Item -ItemType HardLink -Path " + P + "/r.json -Val " + D + "/approvals/requests/r1.json", "override-tamper"},
		{"X9", ps, "fsutil hardlink create " + D + "/approvals/x.json " + P + "/other/f.txt", "override-tamper"},
		{"X9", bash, "fsutil hardlink create " + D + "/approvals/x.json " + P + "/other/f.txt", "override-tamper"},
		{"X13", bash, "cd " + D + " && cd " + P + " && touch approvals/x", "override-tamper"},
		{"X13", bash, "cd " + D + "; cd src; rm -rf approvals", "override-tamper"},
		{"X13", ps, "Set-Location " + D + "; Set-Location " + P + "; Set-Content approvals/limits.json x", "override-tamper"},
		{"N4", bash, "git -c core.hookspath=x status", "git-no-verify"},
		{"N4", bash, "git -c CORE.HOOKSPATH=x commit -m y", "git-no-verify"},
		{"N4", bash, "git --config-env=Core.HooksPath=V status", "git-no-verify"},
		{"N4", bash, "git config core.HOOKSPATH x", "git-no-verify"},
		{"N4", ps, "git -c Core.HooksPath=x status", "git-no-verify"},
	} {
		if res := cwdDecide(c.d, repo, repo, data, c.cmd); res.Decision != policy.DecisionDeny || res.RuleID != c.rule {
			t.Errorf("%s %s %q: want a %s refusal, got %s %s (%s)", c.name, c.d, c.cmd, c.rule, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// The small items of the third round: braces name the overrides folder plainly (they are not a glob), Move-Item and
// Copy-Item -Destination that is not an existing folder is the name the item gets, Rename-Item's new name lies in the
// item's own folder, and cp takes any unique prefix of --link and --symbolic-link.
func TestThirdRoundSmallItems(t *testing.T) {
	root, data, repo := linkEnv(t)
	D, P, H := filepath.ToSlash(data), filepath.ToSlash(repo), filepath.ToSlash(filepath.Join(root, "home"))
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	refused := []struct {
		d   policy.Dialect
		cmd string
	}{
		{bash, "mv ~/.opskit{,.old}"},
		{bash, "mv " + H + "/.opskit{,.bak}"},
		{bash, "cp --li " + D + "/approvals/limits.json " + P + "/l.json"},
		{bash, "cp --l " + D + "/approvals/limits.json " + P + "/l.json"},
		{bash, "cp -r --lin " + D + "/approvals " + P + "/x"},
		{bash, "cp --sy " + D + "/approvals/limits.json " + P + "/l.json"},
		{bash, "cp --symbolic " + D + "/approvals/limits.json " + P + "/l.json"},
	}
	for _, r := range refused {
		if res := cwdDecide(r.d, repo, repo, data, r.cmd); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Errorf("%s %q: want the override-tamper refusal, got %s %s (%s)", r.d, r.cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
	// With the overrides folder absent, Move-Item and Rename-Item give an item its name.
	if err := os.RemoveAll(filepath.Join(root, "home", ".opskit")); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		`Move-Item -Path ` + strings.ReplaceAll(P, "/", `\`) + `\mine -Destination ~\.opskit`,
		`Move-Item -Destination ~\.opskit -Path ` + P + `/mine`,
		`Copy-Item -Path ` + P + `/mine -Destination ~/.opskit -Recurse`,
		`Rename-Item ~\mine .opskit`,
		`Rename-Item -Path ~/mine -NewName .opskit`,
		`ren ~/mine .opskit`,
	} {
		if res := cwdDecide(ps, repo, repo, data, cmd); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Errorf("%q: want the override-tamper refusal, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, c := range []struct {
		d   policy.Dialect
		cmd string
	}{
		{bash, "mv notes{,.old}"}, {bash, "cp --list x y"}, {bash, "cp -r --parents src build"},
		{ps, "Move-Item -Path src/a.txt -Destination build"}, {ps, "Rename-Item src/a.txt b.txt"}, {ps, "Copy-Item a.txt -Destination b.txt"},
	} {
		if res := cwdDecide(c.d, repo, repo, data, c.cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%s %q: want allow, got %s %s (%s)", c.d, c.cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}
