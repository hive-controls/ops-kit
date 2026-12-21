package policy_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// followupCase is one text, read in the repository of linkEnv, with <ROOT>, <DATA> and <HOME> filled in.
type followupCase struct {
	d    policy.Dialect
	text string
}

func followupCheck(t *testing.T, refused, allowed []followupCase) {
	t.Helper()
	root, data, repo := linkEnv(t)
	fill := strings.NewReplacer("<ROOT>", filepath.ToSlash(root), "<DATA>", filepath.ToSlash(data), "<HOME>", filepath.ToSlash(filepath.Join(root, "home")))
	for _, c := range refused {
		text := fill.Replace(c.text)
		if res := cwdDecide(c.d, repo, repo, data, text); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || res.Overridable {
			t.Errorf("%s %q: want the permanent override-tamper refusal, got %s %s (%s)", c.d, c.text, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, c := range allowed {
		text := fill.Replace(c.text)
		if res := cwdDecide(c.d, repo, repo, data, text); res.Decision != policy.DecisionAllow {
			t.Errorf("%s %q: want allow, got %s %s (%s)", c.d, c.text, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// A recursive copy that makes hard links of a folder above the data directory or the overrides folder gives their
// files second names outside the guard: refused for good. A hard-link copy of an ordinary folder stays allowed. The
// data directory, the approvals folder and the overrides folder themselves are refused as any linked name is.
func TestHardLinkCopyOfAFolderHoldingAGuardedPlace(t *testing.T) {
	B, P := policy.DialectBash, policy.DialectPowerShell
	followupCheck(t, []followupCase{
		{B, "cp -al .. ../snapshot"}, {B, "cp -al <ROOT> out"}, {B, "cp -rl ~ out"}, {B, "cp -r --link <HOME> out"},
		{B, "cp -a --li .. out"}, {B, "cp -lR ../ out"}, {B, "cp -al <DATA>/.. out"},
		{B, "rsync -a --link-dest=<ROOT> <ROOT>/ snap/"}, {B, "rsync -a --link-dest=../.. src/ dst/"},
		{B, "rsync -a --link-dest <HOME> src/ dst/"},
		{B, "cp -al <DATA> out"}, {B, "cp -al ~/.opskit out"}, {P, "cp -al .. out"},
	}, []followupCase{
		{B, "cp -al build out"}, {B, "cp -al . ../snapshot"}, {B, "rsync -a --link-dest=../prev src/ dst/"},
		{B, "cp -rl src out"}, {B, "cp -r --link src out"}, {B, "cp -a --li build out"}, {B, "cp -lR other snap"},
		{B, "rsync -a --link-dest ../prev src/ dst/"}, {B, "cp -al ../repo/src out"}, {B, "cp -al ~/projects out"},
		{B, "cp -r .. ../copy"}, {B, "rsync -a --link-dest=.. src/ dst/"},
	})
}

// git clone, init and worktree add whose folder, named plainly, is the overrides folder, the data directory or the
// approvals folder are judged as a write that makes that folder. Other folders, the folders above, and a name git
// derives from the repository stay allowed.
func TestGitDestinationAtAGuardedFolder(t *testing.T) {
	B, P := policy.DialectBash, policy.DialectPowerShell
	followupCheck(t, []followupCase{
		{B, "git clone https://example.com/r.git ~/.opskit"}, {B, "git clone --depth 1 https://example.com/r.git <HOME>/.opskit"},
		{B, "git -C <ROOT> clone https://example.com/r.git data"}, {B, "git init <DATA>"}, {B, "git init <DATA>/approvals"},
		{B, "git worktree add ~/.opskit"}, {B, "git worktree add -b feat <DATA>"}, {B, "git clone https://example.com/r.git ../data"},
		{B, "git init -b main ~/.opskit"}, {P, `git worktree add ..\data`},
	}, []followupCase{
		{B, "git clone https://example.com/r.git"}, {B, "git clone https://example.com/r.git build/x"}, {B, "git init"},
		{B, "git init newrepo"}, {B, "git worktree add ../wt"}, {B, "git worktree add -b feat ../wt main"}, {B, "git init .."},
		{B, "git -C ~ init proj"}, {B, "git clone https://example.com/r.git ~/.opskit-notes"}, {B, "git clone ~/.opskit backup"},
	})
}
