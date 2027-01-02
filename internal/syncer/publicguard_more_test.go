package syncer_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// TestPublicGuardInterruptedSyncCompletes: a sync stopped after it made a private target's empty
// placeholder and before it wrote the content leaves an empty file that no ledger records. The next
// sync completes on its own: no --force, no protect_modified for a file that holds nothing. Relies
// on no file system behavior.
func TestPublicGuardInterruptedSyncCompletes(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.privateSkill()
	f.writeAt(f.repo, guardSkillKey, "") // the state a stopped sync leaves: the folder and an empty file
	res := f.applyRes(false)
	if it, _ := findItem(res.Items, guardSkillKey); it.Action != syncer.ActionCreate {
		t.Fatalf("the empty placeholder is not written over: %s (%s)", it.Action, it.Reason)
	}
	if res.Refused != 0 || res.Protected != 0 {
		t.Fatalf("refused=%d protected=%d:%s", res.Refused, res.Protected, rows(res.Items))
	}
	if !strings.Contains(f.read(guardSkillKey), privateText) {
		t.Fatalf("content not written:\n%s", f.read(guardSkillKey))
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
	// A person's empty file where opskit writes no private text keeps its protection.
	g := newPubFixture(t, "claude")
	g.opskit(true, "")
	g.writeAt(g.repo, "CLAUDE.md", "")
	if it, _ := findItem(g.applyRes(false).Items, "CLAUDE.md"); it.Action != syncer.ActionProtectModified {
		t.Fatalf("an empty CLAUDE.md with public content planned: %s, want protect_modified", it.Action)
	}
}

// withDataDir points the fixture's data folder (kit.lock of the machine, backups) at dir.
func (f *pubFixture) withDataDir(dir string) {
	look := f.res.LookupEnv
	f.res.LookupEnv = func(k string) (string, bool) {
		if k == "OPSKIT_DATA_DIR" {
			return dir, true
		}
		return look(k)
	}
}

// TestPublicGuardBackupsInsideTheRepository: when opskit's data folder lies inside the public
// repository, its backups (earlier copies of what opskit overwrites) are files of that repository.
// A private row is refused unless git reports the backups folder ignored; following the fix line
// syncs clean. Relies on no file system behavior.
func TestPublicGuardBackupsInsideTheRepository(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.withDataDir(filepath.Join(f.repo, "data"))
	f.privateSkill()
	it, ok := refusedKey(f.applyRes(false), guardSkillKey)
	if !ok || !strings.Contains(it.Reason, "earlier copies of "+guardSkillKey) || !strings.Contains(it.Fix, "make git ignore the folder data/backups/ itself") {
		t.Fatalf("want a refusal through the backups folder, got %s (%s)", it.Action, it.Reason)
	}
	f.writeAt(f.repo, ".git/info/exclude", f.read(".git/info/exclude")+"/data/\n")
	f.syncClean("private-skill")
}

// TestPublicGuardHomeRepositoryWhitelist: a home folder that is the public repository, with a
// whitelist .gitignore (every file ignored, folders and one skill file un-ignored). The ordinary
// machine targets are written; a private machine skill git ignores is written and kept out; the one
// a rule un-ignores is refused, naming that rule, with a fix that is true for a machine file (no
// preserve_paths), and doing it syncs clean. Relies on no file system behavior.
func TestPublicGuardHomeRepositoryWhitelist(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.repo, ".gitignore", "*\n!*/\n!/.claude/skills/private-b/SKILL.md\n")
	f.git("add", "-f", "--", ".gitignore")
	for _, n := range []string{"private-a", "private-b"} {
		f.writeAt(f.ov, "skills/"+n+"/SKILL.md", "---\nname: "+n+"\ndescription: d.\n---\n"+privateText+"\n")
	}
	opts := f.opts(false)
	opts.RepoOnly, opts.HomeDir = false, f.repo
	res, err := f.engine(claude.New()).Apply(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range res.Items {
		if it.Action == syncer.ActionRefusePrivate && it.LockKey != "~/.claude/skills/private-b/SKILL.md" {
			t.Errorf("refused %s: %s", it.LockKey, it.Reason)
		}
	}
	it, ok := refusedKey(res, "~/.claude/skills/private-b/SKILL.md")
	if !ok || !strings.Contains(it.Reason, "line 3 of .gitignore") || it.Fix != "remove or narrow that rule (line 3 of .gitignore); then run `opskit sync`." {
		t.Fatalf("private-b: %s (%s) fix %q", it.Action, it.Reason, it.Fix)
	}
	if !strings.Contains(f.read(".claude/skills/private-a/SKILL.md"), privateText) || res.Applied < 3 {
		t.Fatalf("the ignored private skill or the ordinary targets were not written: applied=%d%s", res.Applied, rows(res.Items))
	}
	if hits := f.stagedPrivate("private-a"); len(hits) > 0 { // the person's own .gitignore names private-b
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
	f.writeAt(f.repo, ".gitignore", "*\n!*/\n")
	f.git("add", "-f", "--", ".gitignore")
	if res, err := f.engine(claude.New()).Apply(context.Background(), opts); err != nil || res.Refused != 0 {
		t.Fatalf("after the fix: refused=%d err=%v%s", res.Refused, err, rows(res.Items))
	}
	if hits := f.stagedPrivate("private-a", "private-b"); len(hits) > 0 {
		t.Fatalf("after the fix, `git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardMachineTargetsOutsideAskNoGit: in the usual setup the repository lies below the
// home folder and machine targets lie outside it: private machine text adds no git process and no
// refusal. Relies on no file system behavior.
func TestPublicGuardMachineTargetsOutsideAskNoGit(t *testing.T) {
	for _, repoPrivate := range []bool{false, true} {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.writeAt(f.ov, "skills/private-machine/SKILL.md", "---\nname: private-machine\ndescription: d.\n---\n"+privateText+"\n")
		if repoPrivate {
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
		}
		git := &countingGit{inner: repos.NewGit(testGitTimeout)}
		eng := f.engine(claude.New())
		eng.Git = git
		opts := f.opts(false)
		opts.RepoOnly = false
		res, err := eng.Apply(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if repoPrivate {
			want = 1
		}
		if git.index != want || git.ignores != want || res.Refused != 0 {
			t.Fatalf("repo private=%v: index=%d ignore=%d refused=%d, want %d, %d, 0", repoPrivate, git.index, git.ignores, res.Refused, want, want)
		}
	}
}

// TestPublicGuardRefusalsShareOneMessage: one deciding rule that refuses several files is reported
// once, naming the files and the one fix; each JSON row keeps its own reason. Relies on no file
// system behavior.
func TestPublicGuardRefusalsShareOneMessage(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	for _, n := range []string{"skill-a", "skill-b", "skill-c"} {
		f.writeAt(f.ov, "repos/pubrepo/skills/"+n+"/SKILL.md", "---\nname: "+n+"\ndescription: d.\n---\n"+privateText+"\n")
	}
	f.writeAt(f.repo, ".gitignore", "!SKILL.md\n")
	f.git("add", "-f", "--", ".gitignore")
	res := f.applyRes(false)
	if res.Refused != 3 {
		t.Fatalf("refused=%d:%s", res.Refused, rows(res.Items))
	}
	lines := syncer.RefusalLines(res.Items)
	if len(lines) != 1 {
		t.Fatalf("want one message, got %d:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, n := range []string{"skill-a", "skill-b", "skill-c"} {
		if strings.Count(lines[0], ".claude/skills/"+n+"/SKILL.md") < 2 {
			t.Errorf("the message does not name %s in its keys and its fix:\n%s", n, lines[0])
		}
	}
	if strings.Count(lines[0], "Fix:") != 1 || strings.Count(lines[0], "line 1 of .gitignore") != 2 {
		t.Errorf("want one reason and one fix naming the rule:\n%s", lines[0])
	}
	if fix := syncer.RefusalFix(res.Items); !strings.Contains(fix, "skill-a") || !strings.Contains(fix, "skill-c") {
		t.Errorf("the fix does not cover every file: %s", fix)
	}
	for _, it := range res.Items {
		if it.Action == syncer.ActionRefusePrivate && strings.Count(it.Reason, "skill-") != 2 {
			t.Errorf("row %s does not keep its own reason: %s", it.LockKey, it.Reason)
		}
	}
	if hits := f.stagedPrivate(); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
	_ = os.Remove
}
