package gitgate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// If git cannot answer "which of these objects exist", the gate cannot tell whether the
// repository is public, and it must scan rather than let the push through.
func TestPrePushGitFailureIsNotAPass(t *testing.T) {
	f := newFixture(t, false, "") // checked out: private
	f.setProfileTerms(secretTerm + "\n")
	tip := f.commit(commitSpec{Msg: "feat: publish", Files: map[string]string{
		".opskit.yaml": "version: 1\nprofile: standard\npublic_repo: true\n", // the pushed tip says public
		"leak.txt":     "owner Zorbo\n",
	}})
	f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", f.base)
	push := func() error {
		return gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
			gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote})
	}
	if err := push(); err == nil || !strings.Contains(err.Error(), "content leak.txt:1") {
		t.Fatalf("control: the pushed tip says public, so the leak is found: %v", err)
	}
	installFailingGit(t)
	if err := push(); err == nil {
		t.Fatal("git failing on cat-file --batch-check must not let a push through")
	}
}

// An address typed into the name field is published like any other.
func TestIdentityNameHoldingAnEmailIsRefused(t *testing.T) {
	f := newFixture(t, true, "")
	f.commit(commitSpec{Msg: "feat: x", Author: identity{personalEmail, "dev@example.com"}, Committer: identity{"Test Dev", "dev@example.com"}})
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true})
	if got := findingFor(rep, gitgate.ChanAuthorName); err != nil || got == nil || got.Scrub != "email" {
		t.Fatalf("an email in the author name must be refused: %v %s", err, describe(rep))
	}
	assertNoLeak(t, rep, nil, personalEmail, "mail-corp")
	// Controls: not a public repository; a placeholder address in the name.
	if rep, _ = f.scan(f.base+"..HEAD", gitgate.RangeOptions{}); len(rep.Findings) != 0 {
		t.Fatalf("private repositories are not subject to the metadata rule: %s", describe(rep))
	}
	g := newFixture(t, true, "")
	g.commit(commitSpec{Msg: "feat: x", Author: identity{"dev@example.com", "dev@example.com"}})
	if rep, _ = g.scan(g.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true}); len(rep.Findings) != 0 {
		t.Fatalf("a placeholder address in the name is fine: %s", describe(rep))
	}
}

// Dependabot signs its commits off with GitHub's support address. Exactly that address.
func TestDependabotSignoffIsNotAFinding(t *testing.T) {
	f := newFixture(t, true, "")
	f.commit(commitSpec{
		Msg:    "build(deps): bump x\n\nSigned-off-by: dependabot[bot] <support" + "@github.com>\n",
		Author: identity{"dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com"}, Committer: identity{"GitHub", "noreply@github.com"},
	})
	rep, err := f.scan(f.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true})
	if err != nil || len(rep.Findings) != 0 {
		t.Fatalf("a Dependabot commit must pass: %v %s", err, describe(rep))
	}
	g := newFixture(t, true, "")
	g.commit(commitSpec{Msg: "feat: x\n\nSigned-off-by: someone <other" + "@github.com>\n"})
	if rep, _ = g.scan(g.base+"..HEAD", gitgate.RangeOptions{PublicRepo: true}); findingFor(rep, gitgate.ChanMessage) == nil {
		t.Fatal("only the one Dependabot address is allowed, not the whole domain")
	}
}

// policy.denylist_ignore never hides a private term, on either gate.
func TestDenylistIgnoreNeverHidesATerm(t *testing.T) {
	f := newFixture(t, false, "policy:\n  denylist_ignore:\n    - \"vendor/**\"\n")
	f.setTerms(secretTerm + "\n")
	f.commit(commitSpec{Msg: "chore: vendor", Files: map[string]string{"vendor/ok.txt": "fine\n"}})

	if err := os.WriteFile(filepath.Join(f.repo, "vendor", "ip.txt"), []byte("h="+"10."+"1.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.git(nil, "", "-C", f.repo, "add", "vendor/ip.txt")
	pc := func() error {
		return gitgate.RunPreCommitWithOptions(f.repo, "", gitgate.PreCommitOptions{DataDir: t.TempDir()})
	}
	if err := pc(); err != nil {
		t.Fatalf("control: an ignored path still hides universal findings in a private repository: %v", err)
	}
	f.git(nil, "", "-C", f.repo, "reset", "-q", "vendor/ip.txt")
	for name, body := range map[string]string{"text": "owner Zorbo\n", "utf16": "o\x00w\x00n\x00e\x00r\x00 \x00Z\x00o\x00r\x00b\x00o\x00"} {
		if err := os.WriteFile(filepath.Join(f.repo, "vendor", name+".txt"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		f.git(nil, "", "-C", f.repo, "add", "vendor/"+name+".txt")
		if err := pc(); err == nil || !strings.Contains(err.Error(), "[literal]") {
			t.Fatalf("%s: the staged gate must block a term under an ignored path: %v", name, err)
		}
		f.git(nil, "", "-C", f.repo, "reset", "-q", "vendor/"+name+".txt")
		if err := os.Remove(filepath.Join(f.repo, "vendor", name+".txt")); err != nil {
			t.Fatal(err)
		}
	}
	tip := f.commit(commitSpec{Msg: "feat: x", Files: map[string]string{"vendor/x.txt": "owner Zorbo\n", "vendor/ip.txt": "h=" + "10." + "1.2.3\n"}})
	err := gitgate.RunPrePushWithOptions(f.repo, "", strings.NewReader(updateLine("refs/heads/topic", tip, "refs/heads/topic", zeroSHAForTest)),
		gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote})
	if err == nil || !strings.Contains(err.Error(), "vendor/x.txt:1 [literal]") || strings.Contains(err.Error(), "vendor/ip.txt") {
		t.Fatalf("the push scan blocks the term and still ignores the IP: %v", err)
	}
}

// An override for a protected-branch push is spent only when the push goes through: a push the
// override covers but the privacy scan blocks keeps it for the corrected push.
func TestOverrideNotSpentWhenThePrivacyScanBlocks(t *testing.T) {
	f := newFixture(t, true, "")
	f.setTerms(secretTerm + "\n")
	overDir := t.TempDir()
	if _, _, err := policy.CreateOverride(overDir, "git-gate-pre-push", "push:main", f.repo, "release", 5*time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("CreateOverride: %v", err)
	}
	push := func(tip string) error {
		return gitgate.RunPrePushWithOptions(f.repo, overDir, strings.NewReader(updateLine("refs/heads/main", tip, "refs/heads/main", f.base)),
			gitgate.PrePushOptions{RemoteName: "origin", RemoteURL: f.remote})
	}
	bad := f.commit(commitSpec{Msg: "feat: leak", Files: map[string]string{"x.txt": "owner Zorbo\n"}})
	if err := push(bad); err == nil || !strings.Contains(err.Error(), "content x.txt:1") {
		t.Fatalf("the privacy scan must block the covered push: %v", err)
	}
	f.git(nil, "", "-C", f.repo, "reset", "-q", "--hard", f.base)
	clean := f.commit(commitSpec{Msg: "feat: fixed", Files: map[string]string{"x.txt": "fine\n"}})
	if err := push(clean); err != nil {
		t.Fatalf("the override was not spent by the blocked push, the corrected push goes through: %v", err)
	}
	if err := push(clean); err == nil || !strings.Contains(err.Error(), "protected branch") {
		t.Fatalf("control: the override is spent once the push succeeds: %v", err)
	}
}
