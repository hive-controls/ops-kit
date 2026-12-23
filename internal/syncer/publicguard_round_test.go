package syncer_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

const machineSkillKey = "~/.claude/skills/private-machine/SKILL.md"

// skillDoc is a skill file named name that carries the private marker.
func skillDoc(name string) string {
	return "---\nname: " + name + "\ndescription: d.\n---\n" + privateText + "\n"
}

// machineSkill writes a private skill of the overlay that opskit projects to every machine.
func (f *pubFixture) machineSkill() {
	f.t.Helper()
	f.writeAt(f.ov, "skills/private-machine/SKILL.md", skillDoc("private-machine"))
}

// homeOpts syncs the machine too, with home as the home folder.
func (f *pubFixture) homeOpts(home string) syncer.Options {
	opts := f.opts(false)
	opts.RepoOnly, opts.HomeDir = false, home
	return opts
}

// aliases reports whether this file system finds a folder made as a under the name b too (another
// letter case, a dropped trailing dot): asked of the file system itself.
func aliases(t *testing.T, a, b string) bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, a), 0o755); err != nil {
		t.Fatal(err)
	}
	x, err := os.Lstat(filepath.Join(dir, a))
	if err != nil {
		t.Fatal(err)
	}
	y, err := os.Lstat(filepath.Join(dir, b))
	return err == nil && os.SameFile(x, y)
}

// checkTwinRefused checks that the rows of the second skill (files) are refused exactly when the
// file system treats its folder as first's, with the fix for two skills of this sync.
func checkTwinRefused(t *testing.T, res syncer.ApplyResult, first, second string, files ...string) {
	t.Helper()
	want := aliases(t, first, second)
	for _, file := range files {
		key := ".claude/skills/" + second + "/" + file
		it, refused := refusedKey(res, key)
		if refused != want {
			t.Fatalf("%s: refused=%v, want %v (the file system finds %q as %q: %v):%s", key, refused, want, first, second, want, rows(res.Items))
		}
		if refused && (!strings.Contains(it.Fix, "rename one of them") || strings.Contains(it.Fix, "rename \""+first+"\"")) {
			t.Errorf("%s: the fix is not the one for two skills of this sync: %s", key, it.Fix)
		}
	}
}

// TestPublicGuardTwinsInOneRun: two private skills of one sync whose folders the file system treats
// as one (Foo and foo., Foo and foo with core.ignorecase=false). The first one's folder is made and
// checked; the second one's files went into it (a file only the second skill has was published,
// under a name opskit's entry does not match, and the shared SKILL.md failed the sync). Every part
// on the way is now checked against a fresh listing right before the write: the second skill's rows
// are refused, sync does not fail, nothing private is staged. Relies on: how this file system finds
// the second name, asked of it with aliases (Windows: both; macOS: letter case; Linux: neither).
func TestPublicGuardTwinsInOneRun(t *testing.T) {
	for _, tc := range []struct{ first, second, ignoreCase string }{
		{"Foo", "foo.", ""},
		{"Foo", "foo", "false"},
	} {
		t.Run(tc.second+"/ignorecase="+tc.ignoreCase, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			if tc.ignoreCase != "" {
				f.git("config", "core.ignorecase", tc.ignoreCase)
			}
			f.writeAt(f.ov, "repos/pubrepo/skills/s1/SKILL.md", skillDoc(tc.first))
			f.writeAt(f.ov, "repos/pubrepo/skills/s2/SKILL.md", skillDoc(tc.second))
			f.writeAt(f.ov, "repos/pubrepo/skills/s2/extra.md", privateText+"\n")
			res, err := f.engine(claude.New()).Apply(context.Background(), f.opts(false))
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			checkTwinRefused(t, res, tc.first, tc.second, "SKILL.md", "extra.md")
			if hits := f.stagedPrivate(); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
		})
	}
}

// TestPublicGuardTwinOfAPublicFolder: a public skill (a tracked local skill) whose folder an adapter
// writes first, and a private skill whose folder the file system treats as the same one. The private
// rows are refused at the write; the public one is written. Relies on: case-insensitive lookup,
// asked with aliases.
func TestPublicGuardTwinOfAPublicFolder(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.git("config", "core.ignorecase", "false")
	f.opskit(true, "track_local_authored: true\n")
	f.writeAt(f.repo, ".opskit/local-skills/Foo/SKILL.md", "---\nname: Foo\ndescription: Public.\n---\nPublic text.\n")
	f.git("add", "--", ".opskit/local-skills/Foo/SKILL.md")
	f.commit()
	f.writeAt(f.ov, "repos/pubrepo/skills/s2/SKILL.md", skillDoc("foo"))
	f.writeAt(f.ov, "repos/pubrepo/skills/s2/extra.md", privateText+"\n")
	res, err := f.engine(claude.New()).Apply(context.Background(), f.opts(false))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if it, _ := findItem(res.Items, ".claude/skills/Foo/SKILL.md"); it.Action != syncer.ActionCreate {
		t.Fatalf("the public skill is not written: %s (%s)%s", it.Action, it.Reason, rows(res.Items))
	}
	checkTwinRefused(t, res, "Foo", "foo", "SKILL.md", "extra.md")
	if hits := f.stagedPrivate(); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// checkMachineRefused syncs with opts and checks that the private machine skill is refused as a
// file of the public repository and that nothing private is staged.
func (f *pubFixture) checkMachineRefused(opts syncer.Options) syncer.PlanItem {
	f.t.Helper()
	res, err := f.engine(claude.New()).Apply(context.Background(), opts)
	if err != nil {
		f.t.Fatalf("Apply: %v", err)
	}
	it, ok := refusedKey(res, machineSkillKey)
	if !ok {
		f.t.Fatalf("the private machine skill is not refused:%s", rows(res.Items))
	}
	if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
		f.t.Fatalf("`git add -A` stages private text: %v", hits)
	}
	return it
}

// TestPublicGuardHomeInsideByIdentity: whether the home folder lies inside the public repository was
// decided by spelling, so a home that reaches the repository under another spelling (a link or a
// short name on either side, another letter case on a case-insensitive file system, a home deeper
// inside through a link) was not judged and a private machine skill was published. It is decided by
// the file system's identity now. Relies on: links (a junction on Windows, a symbolic link
// elsewhere), 8.3 short names (Windows; skipped where the volume makes none), case-insensitive
// lookup (asked with caseInsensitive; skipped where names are case-sensitive). A root that is a
// symbolic link never reaches the guard: TestPublicGuardSymlinkRootStopsTheSync.
func TestPublicGuardHomeInsideByIdentity(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, f *pubFixture) syncer.Options
	}{
		{"root-through-junction", func(t *testing.T, f *pubFixture) syncer.Options {
			if runtime.GOOS != "windows" {
				t.Skip("junctions exist only on Windows; elsewhere a linked root is a symbolic link")
			}
			link := filepath.Join(t.TempDir(), "root-link")
			makeDirLink(t, link, f.repo)
			opts := f.homeOpts(f.repo)
			opts.RepoRoot = link
			return opts
		}},
		{"home-through-link", func(t *testing.T, f *pubFixture) syncer.Options {
			link := filepath.Join(t.TempDir(), "home-link")
			makeDirLink(t, link, f.repo)
			return f.homeOpts(link)
		}},
		{"root-short-name", func(t *testing.T, f *pubFixture) syncer.Options {
			tmp := filepath.Dir(f.repo)
			parent, long := filepath.Dir(filepath.Dir(tmp)), filepath.Base(filepath.Dir(tmp))
			sn := shortNameOf(t, parent, long)
			opts := f.homeOpts(f.repo)
			opts.RepoRoot = filepath.Join(parent, sn, filepath.Base(tmp), filepath.Base(f.repo))
			return opts
		}},
		{"root-other-case", func(t *testing.T, f *pubFixture) syncer.Options {
			if !caseInsensitive(t) {
				t.Skip("this file system finds no name in another letter case")
			}
			opts := f.homeOpts(f.repo)
			opts.RepoRoot = filepath.Join(filepath.Dir(f.repo), strings.ToUpper(filepath.Base(f.repo)))
			return opts
		}},
		{"home-deeper-through-link", func(t *testing.T, f *pubFixture) syncer.Options {
			if err := os.MkdirAll(filepath.Join(f.repo, "home"), 0o755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(t.TempDir(), "home-link")
			makeDirLink(t, link, filepath.Join(f.repo, "home"))
			return f.homeOpts(link)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.machineSkill()
			it := f.checkMachineRefused(tc.setup(t, f))
			if !strings.Contains(it.Reason, "machine file") {
				t.Errorf("reason does not say it is a machine file inside the repository: %s", it.Reason)
			}
		})
	}
}

// TestPublicGuardSymlinkRootStopsTheSync: a repository root given through a symbolic link is refused
// by the engine while it loads the repository's own skills (the path check refuses a symbolic-link
// root), before any adapter plans and before the guard runs: plan and sync both fail with that error,
// nothing private is written into the repository and nothing is staged. Relies on: symbolic links
// (skipped where this account may not make one, such as Windows without the privilege).
func TestPublicGuardSymlinkRootStopsTheSync(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.machineSkill()
	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(f.repo, link); err != nil {
		t.Skipf("this account may not make a symbolic link: %v", err)
	}
	opts := f.homeOpts(f.repo)
	opts.RepoRoot = link
	if _, err := f.engine(claude.New()).Plan(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "refusing symlink root") {
		t.Fatalf("plan: %v, want the symbolic-link root refused", err)
	}
	if _, err := f.engine(claude.New()).Apply(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "refusing symlink root") {
		t.Fatalf("sync: %v, want the symbolic-link root refused", err)
	}
	if _, err := os.Lstat(filepath.Join(f.repo, ".claude", "skills", "private-machine")); !os.IsNotExist(err) {
		t.Fatalf("the private machine skill's folder exists in the repository (%v)", err)
	}
	if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardHomeLinkInsideTheRepository: a home folder spelled inside the repository through a
// link there. A symbolic link git records as a link: what it leads to (outside the repository) is
// not published, so nothing is judged and no git process runs. A junction (Windows) git walks into
// and publishes what it leads to, so that home is judged and refused as reached through a link.
// Relies on: symbolic links (skipped where this account may not make one), junctions (Windows).
func TestPublicGuardHomeLinkInsideTheRepository(t *testing.T) {
	t.Run("symbolic-link", func(t *testing.T) {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.machineSkill()
		outside := t.TempDir()
		link := filepath.Join(f.repo, "home-link")
		if err := os.Symlink(outside, link); err != nil {
			t.Skipf("this account may not make a symbolic link: %v", err)
		}
		git := &countingGit{inner: repos.NewGit(testGitTimeout)}
		eng := f.engine(claude.New())
		eng.Git = git
		res, err := eng.Apply(context.Background(), f.homeOpts(link))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if res.Refused != 0 || git.index != 0 || git.ignores != 0 {
			t.Fatalf("refused=%d index=%d ignore=%d, want 0, 0, 0:%s", res.Refused, git.index, git.ignores, rows(res.Items))
		}
		if raw, _ := os.ReadFile(filepath.Join(outside, ".claude", "skills", "private-machine", "SKILL.md")); !strings.Contains(string(raw), privateText) {
			t.Fatal("the machine skill was not written outside the repository")
		}
		if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
			t.Fatalf("`git add -A` stages private text: %v", hits)
		}
	})
	t.Run("junction", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("junctions exist only on Windows")
		}
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.machineSkill()
		link := filepath.Join(f.repo, "home-link")
		makeDirLink(t, link, t.TempDir())
		if it := f.checkMachineRefused(f.homeOpts(link)); !strings.Contains(it.Reason, "link") {
			t.Errorf("reason does not name the link: %s", it.Reason)
		}
	})
}

// TestPublicGuardTempFilesNegated: a tracked .gitignore that un-ignores every dot file (`!.*`)
// outranks the .opskit-tmp-* line of opskit's block, so a temporary file an interrupted write
// leaves beside a private target is published while the target is ignored. git is now asked about
// a temporary name in each such folder, in the same one check: refused, in plan too, naming the
// rule; following the fix syncs clean. Relies on no file system behavior.
func TestPublicGuardTempFilesNegated(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.repo, ".gitignore", "*\n!.*\n!*/\n")
	f.git("add", "-f", "--", ".gitignore")
	f.privateSkill()
	plan, err := f.engine(claude.New()).Plan(context.Background(), f.opts(false))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := findItem(plan.Items, guardSkillKey); p.Action != syncer.ActionRefusePrivate {
		t.Fatalf("plan: %s, want refuse_private", p.Action)
	}
	it, ok := refusedKey(f.applyRes(false), guardSkillKey)
	if !ok || !strings.Contains(it.Reason, "temporary files") || it.Fix != "remove or narrow that rule (line 2 of .gitignore); then run `opskit sync`." {
		t.Fatalf("want a refusal through the temporary files naming line 2, got %s (%s) fix %q", it.Action, it.Reason, it.Fix)
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
	f.writeAt(f.repo, ".gitignore", "*\n!*/\n")
	f.git("add", "-f", "--", ".gitignore")
	f.syncClean("private-skill")
}

// TestPublicGuardTempFilesWithoutTheBlock: with projection: committed opskit writes no block, so
// nothing lists its temporary files. A private machine file inside the repository whose own name
// the person's rule ignores is refused, in plan too, until their temporary files are ignored as
// well; following the fix syncs clean. Relies on no file system behavior.
func TestPublicGuardTempFilesWithoutTheBlock(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "projection: committed\n")
	f.writeAt(f.repo, ".git/info/exclude", "/.claude/skills/private-machine/SKILL.md\n")
	f.machineSkill()
	plan, err := f.engine(claude.New()).Plan(context.Background(), f.homeOpts(f.repo))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := findItem(plan.Items, machineSkillKey); p.Action != syncer.ActionRefusePrivate {
		t.Fatalf("plan: %s, want refuse_private", p.Action)
	}
	it := f.checkMachineRefused(f.homeOpts(f.repo))
	if !strings.Contains(it.Reason, "temporary files") || !strings.Contains(it.Fix, "add the line .opskit-tmp-* to .git/info/exclude") {
		t.Fatalf("not refused through the temporary files: %s (fix %q)", it.Reason, it.Fix)
	}
	f.writeAt(f.repo, ".git/info/exclude", f.read(".git/info/exclude")+".opskit-tmp-*\n")
	if res, err := f.engine(claude.New()).Apply(context.Background(), f.homeOpts(f.repo)); err != nil || res.Refused != 0 {
		t.Fatalf("after the fix: refused=%d err=%v\n%s", res.Refused, err, strings.Join(syncer.RefusalLines(res.Items), "\n"))
	}
	if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
		t.Fatalf("after the fix, `git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardBackupsFolderItself: the backups folder is judged as a folder: only a rule that
// ignores the folder itself keeps git out of it. A rule naming one file in it, or only the files in
// it, is refused with the fix to ignore the folder; a rule for the folder syncs clean. Relies on no
// file system behavior.
func TestPublicGuardBackupsFolderItself(t *testing.T) {
	for _, tc := range []struct {
		rule    string
		refused bool
	}{
		{"/data/backups/opskit-backup", true},
		{"/data/backups/*", true},
		{"/data/backups/", false},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.withDataDir(filepath.Join(f.repo, "data"))
			f.writeAt(f.repo, ".git/info/exclude", tc.rule+"\n")
			f.privateSkill()
			it, refused := refusedKey(f.applyRes(false), guardSkillKey)
			if refused != tc.refused {
				t.Fatalf("refused=%v, want %v: %s", refused, tc.refused, it.Reason)
			}
			if refused && !strings.Contains(it.Fix, "the folder data/backups/ itself") {
				t.Errorf("the fix does not say to ignore the folder: %s", it.Fix)
			}
			if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
		})
	}
}

// TestPublicGuardCommittedProjectionMachineFile: with projection: committed opskit writes no exclude
// block, yet a machine file inside the repository must still be confirmed by git before it is
// written: home is the repository, a private machine skill, no rule: refused. Relies on no file
// system behavior.
func TestPublicGuardCommittedProjectionMachineFile(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "projection: committed\n")
	f.machineSkill()
	f.checkMachineRefused(f.homeOpts(f.repo))
}

// TestPublicGuardMachineLockInsideTheRepository: with the data folder inside the public repository,
// the machine kit.lock records the name of every machine file opskit writes. A private machine skill
// that git ignores, beside a kit.lock git does not ignore, is refused through the kit.lock; ignoring
// it syncs clean. The second case reaches the home and data folders through a link to the
// repository, so the machine kit.lock is found by identity, not by spelling. Relies on: a link to a
// folder (a junction on Windows, a symbolic link elsewhere) in the second case.
func TestPublicGuardMachineLockInsideTheRepository(t *testing.T) {
	for _, throughLink := range []bool{false, true} {
		name := "home-is-the-repository"
		if throughLink {
			name = "home-and-data-through-a-link"
		}
		t.Run(name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			home := f.repo
			if throughLink {
				home = filepath.Join(t.TempDir(), "home-link")
				makeDirLink(t, home, f.repo)
			}
			f.withDataDir(filepath.Join(home, "data"))
			f.writeAt(f.repo, ".git/info/exclude", "/data/backups/\n/.claude/skills/private-machine/\n")
			f.machineSkill()
			// Nothing is staged before the fix: `git add -A` would put the kit.lock in git's index,
			// and a tracked kit.lock is refused as published (rightly).
			res, err := f.engine(claude.New()).Apply(context.Background(), f.homeOpts(home))
			if err != nil {
				t.Fatal(err)
			}
			if it, _ := refusedKey(res, machineSkillKey); !strings.Contains(it.Reason, "data/kit.lock") || !strings.Contains(it.Reason, "would record") {
				t.Fatalf("not refused through the machine kit.lock: %s (%s)", it.Action, it.Reason)
			}
			f.writeAt(f.repo, ".git/info/exclude", f.read(".git/info/exclude")+"/data/kit.lock\n")
			if res, err := f.engine(claude.New()).Apply(context.Background(), f.homeOpts(home)); err != nil || res.Refused != 0 {
				t.Fatalf("after the fix: refused=%d err=%v\n%s", res.Refused, err, strings.Join(syncer.RefusalLines(res.Items), "\n"))
			}
			if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
				t.Fatalf("after the fix, `git add -A` stages private text: %v", hits)
			}
		})
	}
}

// unreadable takes away only the right to list dir until the test ends: a deny rule for listing
// (icacls, by its full path) on Windows; elsewhere mode 0333, which drops the read bits and keeps
// search, so a name in dir can still be looked up (without search, the adapter's own stat fails
// before the guard runs). The case cannot run as root, which every right is granted to.
func unreadable(t *testing.T, dir string) (restore func()) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
		if out, err := exec.Command(icacls, dir, "/deny", "*S-1-1-0:(RD)").CombinedOutput(); err != nil {
			t.Skipf("icacls: %v %s", err, out)
		}
		restore = func() { _ = exec.Command(icacls, dir, "/remove:d", "*S-1-1-0").Run() }
	} else {
		if os.Geteuid() == 0 {
			t.Skip("root may read every folder")
		}
		if err := os.Chmod(dir, 0o333); err != nil {
			t.Fatal(err)
		}
		restore = func() { _ = os.Chmod(dir, 0o755) }
	}
	t.Cleanup(restore)
	if _, err := os.ReadDir(dir); err == nil {
		t.Skip("the folder can still be listed on this machine")
	}
	return restore
}

// TestPublicGuardUnreadableFolder: a folder on the way to a private target that opskit may not read
// was reported as a name to rename. It is refused, in plan and in sync, naming the folder, with a fix
// about its permissions. Relies on: folder permissions (chmod 0333, listing only; an icacls deny
// rule for listing on Windows).
func TestPublicGuardUnreadableFolder(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.privateSkill()
	restore := unreadable(t, filepath.Join(f.repo, ".claude", "skills"))
	plan, err := f.engine(claude.New()).Plan(context.Background(), f.opts(false))
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range []syncer.PlanItem{mustFind(t, plan.Items, guardSkillKey), mustFind(t, f.applyRes(false).Items, guardSkillKey)} {
		if it.Action != syncer.ActionRefusePrivate || !strings.Contains(it.Reason, "could not read or create entries in .claude/skills/") ||
			!strings.Contains(it.Fix, "check that .claude/skills/ can be read") || strings.Contains(it.Fix, "rename") {
			t.Fatalf("want a refusal naming the folder, got %s (%s) fix %q", it.Action, it.Reason, it.Fix)
		}
	}
	restore()
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardUnwritableFolder: a folder opskit may list but not create entries in fails the
// exclusive create of the placeholder with a permission error, which was reported as a name to
// rename. It is refused at the write naming the folder, with a fix about its permissions, and
// nothing is left behind. Relies on: folder permissions (chmod 0555; an icacls deny rule for adding
// files and folders on Windows).
func TestPublicGuardUnwritableFolder(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.privateSkill()
	dir := filepath.Join(f.repo, ".claude", "skills", "private-skill")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var restore func()
	if runtime.GOOS == "windows" {
		icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
		if out, err := exec.Command(icacls, dir, "/deny", "*S-1-1-0:(WD,AD)").CombinedOutput(); err != nil {
			t.Skipf("icacls: %v %s", err, out)
		}
		restore = func() { _ = exec.Command(icacls, dir, "/remove:d", "*S-1-1-0").Run() }
	} else {
		if os.Geteuid() == 0 {
			t.Skip("root may write every folder")
		}
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		restore = func() { _ = os.Chmod(dir, 0o755) }
	}
	t.Cleanup(restore)
	if fh, err := os.Create(filepath.Join(dir, "probe")); err == nil {
		_ = fh.Close()
		t.Skip("the folder still takes new entries on this machine")
	}
	it := mustFind(t, f.applyRes(false).Items, guardSkillKey)
	if it.Action != syncer.ActionRefusePrivate || !strings.Contains(it.Reason, "could not read or create entries in .claude/skills/private-skill/") ||
		!strings.Contains(it.Fix, "check that .claude/skills/private-skill/ can be read") || strings.Contains(it.Fix, "rename") {
		t.Fatalf("want a refusal naming the folder, got %s (%s) fix %q", it.Action, it.Reason, it.Fix)
	}
	restore()
	if names, _ := os.ReadDir(dir); len(names) != 0 {
		t.Fatalf("the folder holds %d entries after the refusal, want 0", len(names))
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

func mustFind(t *testing.T, items []syncer.PlanItem, key string) syncer.PlanItem {
	t.Helper()
	it, ok := findItem(items, key)
	if !ok {
		t.Fatalf("no row %s:%s", key, rows(items))
	}
	return it
}

// TestPublicGuardEveryCauseInOneRound: a private machine file inside the repository with the data
// folder inside it too fails three ways (the file, the machine kit.lock, the backups). Each was
// shown only once the one before it was fixed; all three are in the first refusal now, and doing
// all three fixes syncs clean in one more round. Relies on no file system behavior.
func TestPublicGuardEveryCauseInOneRound(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.withDataDir(filepath.Join(f.repo, "data"))
	f.machineSkill()
	res, err := f.engine(claude.New()).Apply(context.Background(), f.homeOpts(f.repo))
	if err != nil {
		t.Fatal(err)
	}
	msg := strings.Join(syncer.RefusalLines(res.Items), "\n") + "\n" + syncer.RefusalFix(res.Items)
	for _, want := range []string{"make git ignore .claude/skills/private-machine/SKILL.md", "data/kit.lock", "data/backups/"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the first refusal does not name %q:\n%s", want, msg)
		}
	}
	f.writeAt(f.repo, ".git/info/exclude", f.read(".git/info/exclude")+"/.claude/skills/private-machine/SKILL.md\n/data/kit.lock\n/data/backups/\n")
	if res, err := f.engine(claude.New()).Apply(context.Background(), f.homeOpts(f.repo)); err != nil || res.Refused != 0 {
		t.Fatalf("after the three fixes: refused=%d err=%v%s", res.Refused, err, rows(res.Items))
	}
	if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}
