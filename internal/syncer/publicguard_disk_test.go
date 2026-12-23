package syncer_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// These tests hold the guard to the file the file system really holds, not the name opskit means
// to write. Each ends with `git add -A` and checks that nothing private is staged.

// skillNamed writes an overlay skill whose frontmatter name is name, carrying the private marker.
func (f *pubFixture) skillNamed(name string) {
	f.t.Helper()
	f.writeAt(f.ov, "repos/pubrepo/skills/s1/SKILL.md", "---\nname: "+name+"\ndescription: Overlay skill.\n---\n"+privateText+"\n")
}

// commit records the index as the first commit, as a repository someone cloned would have.
func (f *pubFixture) commit() {
	f.t.Helper()
	f.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init")
}

// storedAs creates name in a new folder below dir and returns the name the file system lists for
// it: what this machine's file system does with that name, asked of the file system itself.
func storedAs(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "probe")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
		return ""
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 1 {
		t.Fatalf("probe listing: %v %v", ents, err)
	}
	return ents[0].Name()
}

// caseInsensitive reports whether the file system under the test's temporary folder finds a name
// in another letter case (Windows and macOS by default; Linux does not).
func caseInsensitive(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := os.Lstat(filepath.Join(dir, "PROBE"))
	return err == nil
}

func (f *pubFixture) applyRes(force bool) syncer.ApplyResult {
	f.t.Helper()
	res, err := f.engine(claude.New()).Apply(context.Background(), f.opts(force))
	if err != nil {
		f.t.Fatalf("Apply: %v", err)
	}
	return res
}

// refusedKey reports whether res refused the row with lock key key.
func refusedKey(res syncer.ApplyResult, key string) (syncer.PlanItem, bool) {
	it, ok := findItem(res.Items, key)
	return it, ok && it.Action == syncer.ActionRefusePrivate
}

// listNames returns the names dir holds (none when it does not exist).
func listNames(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// TestPublicGuardNameTheSystemRewrites: a skill name the file system stores under another name (on
// Windows a trailing dot is dropped) was kept out under the name
// opskit meant, while the real file was published. Now the stored name must be the judged name:
// refused whether the folder is new (made empty, found stored otherwise, removed again: the skills
// folder lists what it listed before) or already there. Where the system keeps the name as written
// (Linux, macOS), the file is written and kept out. The fix line (rename the skill) then syncs
// clean. Relies on: how this file system stores the name, asked of it with storedAs.
func TestPublicGuardNameTheSystemRewrites(t *testing.T) {
	for _, tc := range []struct{ name, pre string }{
		{"private-skill.", ""},
		{"private-skill.", ".claude/skills/private-skill"},
	} {
		t.Run(tc.name+"/pre="+tc.pre, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			skills := filepath.Join(f.repo, ".claude", "skills")
			if err := os.MkdirAll(skills, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.pre != "" {
				if err := os.MkdirAll(filepath.Join(f.repo, filepath.FromSlash(tc.pre)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			before := strings.Join(listNames(skills), "|")
			f.skillNamed(tc.name)
			res := f.applyRes(false)
			rewrites := storedAs(t, tc.name) != tc.name
			it, refused := refusedKey(res, ".claude/skills/"+tc.name+"/SKILL.md")
			if refused != rewrites {
				t.Fatalf("system stores %q as %q; refused=%v, want %v:%s", tc.name, storedAs(t, tc.name), refused, rewrites, rows(res.Items))
			}
			if refused {
				if !strings.Contains(it.Reason, "under another name") && !strings.Contains(it.Reason, "refused the path") {
					t.Errorf("reason does not say the file system stores the name otherwise: %s", it.Reason)
				}
				if !strings.Contains(it.Fix, "rename the skill") {
					t.Errorf("fix does not say to rename the skill: %s", it.Fix)
				}
				if after := strings.Join(listNames(skills), "|"); after != before {
					t.Errorf("the skills folder held %q before and %q after: opskit left what it made", before, after)
				}
			}
			if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
			if refused {
				f.skillNamed("private-skill")
				f.syncClean("private-skill")
			}
		})
	}
}

// shortNameOf returns the 8.3 short name of dir/long, as `dir /x` lists it (cmd.exe by its full
// path under %SystemRoot%, never through PATH). The case cannot run where the volume makes no
// short names (an option an administrator can turn off), and nowhere but Windows.
func shortNameOf(t *testing.T, dir, long string) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("8.3 short names exist only on Windows volumes")
	}
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "dir", "/x", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("dir /x: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fs := strings.Fields(line)
		if len(fs) >= 5 && fs[len(fs)-1] == long && strings.Contains(fs[len(fs)-2], "~") {
			return fs[len(fs)-2]
		}
	}
	t.Skipf("this volume made no 8.3 name for %s", long)
	return ""
}

// TestPublicGuardShortNameOfATrackedFolder: a private skill named the 8.3 short name of a tracked
// public skill folder reached that folder: a new SKILL.md beside its README was published, and with
// --force its tracked SKILL.md was overwritten. Both are refused before anything is written, and
// the tracked file keeps its bytes. Windows only (8.3 names).
func TestPublicGuardShortNameOfATrackedFolder(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		force      bool
	}{
		{"readme-only", "README.md", false},
		{"tracked-skill-force", "SKILL.md", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			tracked := ".claude/skills/review-helper/" + tc.file
			const public = "---\nname: review-helper\ndescription: public.\n---\nPublic text.\n"
			f.writeAt(f.repo, tracked, public)
			f.git("add", "--", tracked)
			f.commit()
			sn := shortNameOf(t, filepath.Join(f.repo, ".claude", "skills"), "review-helper")
			f.skillNamed(sn)
			res := f.applyRes(tc.force)
			if _, ok := refusedKey(res, ".claude/skills/"+sn+"/SKILL.md"); !ok {
				t.Fatalf("short name %s not refused:%s", sn, rows(res.Items))
			}
			if got := f.read(tracked); got != public {
				t.Fatalf("tracked %s changed:\n%s", tracked, got)
			}
			if hits := f.stagedPrivate(); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
			// The fix line: rename the skill.
			f.skillNamed("private-skill")
			f.syncClean()
			if got := f.read(tracked); got != public {
				t.Fatalf("tracked %s changed after the fix:\n%s", tracked, got)
			}
		})
	}
}

// TestPublicGuardCaseTwinFolder: a folder on disk that differs in case from the target's (.Claude,
// .claude/Skills, a skill folder) took the file, and with core.ignorecase=false git saw it under
// the folder's name, which opskit's entry does not match. Where the file system finds the other
// case (Windows, macOS) the target is refused, whatever core.ignorecase says; where it does not
// (Linux) the target is a file of its own, written and kept out. Relies on: case-insensitive name
// lookup, probed with caseInsensitive.
func TestPublicGuardCaseTwinFolder(t *testing.T) {
	for _, tc := range []struct{ pre, ignoreCase string }{
		{".Claude", "false"},
		{".claude/Skills", "false"},
		{".claude/skills/Private-Skill", "false"},
		{".Claude", "true"},
	} {
		t.Run(tc.pre+"/ignorecase="+tc.ignoreCase, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.git("config", "core.ignorecase", tc.ignoreCase)
			if err := os.MkdirAll(filepath.Join(f.repo, filepath.FromSlash(tc.pre)), 0o755); err != nil {
				t.Fatal(err)
			}
			f.privateSkill()
			res := f.applyRes(false)
			want := caseInsensitive(t)
			it, refused := refusedKey(res, guardSkillKey)
			if refused != want {
				t.Fatalf("refused=%v, want %v (case-insensitive file system: %v):%s", refused, want, want, rows(res.Items))
			}
			if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
			if !refused {
				return
			}
			// The fix line: rename the folder on disk to the target's letter case.
			parts := strings.Split(tc.pre, "/")
			stored, part := parts[len(parts)-1], strings.Split(guardSkillKey, "/")[len(parts)-1]
			if want := fmt.Sprintf("rename %q to %q", stored, part); !strings.Contains(it.Fix, want) {
				t.Fatalf("fix does not say %s: %s", want, it.Fix)
			}
			from := filepath.Join(f.repo, filepath.FromSlash(tc.pre))
			if err := os.Rename(from, filepath.Join(filepath.Dir(from), part)); err != nil {
				t.Fatal(err)
			}
			f.syncClean("private-skill")
		})
	}
}

// TestPublicGuardUnicodeForm: with core.precomposeunicode (on by default on macOS) git reads a
// decomposed name from disk as its composed form, which opskit's entry, written decomposed, does
// not match; a listing cannot show that. A path part that is not in composed form (NFC) is refused
// on every system, so one overlay gives one result everywhere; a composed name is written and kept
// out. Relies on no file system behavior.
func TestPublicGuardUnicodeForm(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refused bool
	}{
		{"cafe\u0301-notes", true},
		{"caf\u00e9-notes", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.skillNamed(tc.name)
			res := f.applyRes(false)
			it, refused := refusedKey(res, ".claude/skills/"+tc.name+"/SKILL.md")
			if refused != tc.refused {
				t.Fatalf("refused=%v, want %v:%s", refused, tc.refused, rows(res.Items))
			}
			if hits := f.stagedPrivate("-notes"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
			if refused {
				if !strings.Contains(it.Fix, "composed characters (NFC)") {
					t.Fatalf("fix does not name the composed form: %s", it.Fix)
				}
				f.skillNamed("caf\u00e9-notes")
				f.syncClean("-notes")
			}
		})
	}
}

// caseSensitiveFolder makes dir a folder whose names are case-sensitive: native on Linux, through
// `fsutil file setCaseSensitiveInfo` on Windows (no elevation needed; it needs the Windows feature
// behind it). macOS has no per-folder switch, so the case cannot run there on a default volume.
func caseSensitiveFolder(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "fsutil.exe"), "file", "setCaseSensitiveInfo", dir, "enable").CombinedOutput()
		if err != nil {
			t.Skipf("this machine cannot make a case-sensitive folder: %v %s", err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := os.Lstat(filepath.Join(dir, "PROBE"))
	_ = os.Remove(filepath.Join(dir, "probe"))
	if err == nil {
		t.Skip("no case-sensitive folder on this file system")
	}
}

// TestPublicGuardCaseTwinSourceIsPrivate: an untracked local rule, ignored by a tracked rule, whose
// name differs only in letter case from a tracked one counted as tracked, so as public, and its
// text went into the tracked AGENTS.md. Sources are now looked up in exact case. Relies on a
// case-sensitive folder (Linux natively, Windows through fsutil; not on a default macOS volume).
func TestPublicGuardCaseTwinSourceIsPrivate(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.git("config", "core.ignorecase", "false")
	f.opskit(true, "track_local_authored: true\n")
	caseSensitiveFolder(t, filepath.Join(f.repo, ".opskit", "local-rules"))
	f.writeAt(f.repo, ".opskit/local-rules/notes.md", "# Notes\n\nCommitted on purpose.\n")
	f.git("add", "--", ".opskit/local-rules/notes.md")
	f.writeAt(f.repo, ".gitignore", "/.opskit/local-rules/NOTES.md\n")
	f.git("add", "--", ".gitignore")
	f.commit()
	f.writeAt(f.repo, ".opskit/local-rules/NOTES.md", privateRule("Private Notes"))
	f.track("AGENTS.md")
	res := f.applyRes(false)
	if _, ok := refusedKey(res, "AGENTS.md"); !ok {
		t.Fatalf("AGENTS.md not refused:%s", rows(res.Items))
	}
	if strings.Contains(f.read("AGENTS.md"), privateText) {
		t.Fatalf("private text in tracked AGENTS.md:\n%s", f.read("AGENTS.md"))
	}
	if hits := f.stagedPrivate(); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardTempFilesKeptOut: an interrupted write leaves opskit's temporary file (prefix
// .opskit-tmp-) with the text it was writing, next to a target or next to .opskit/kit.lock. One
// line of opskit's block keeps every such file out, as git itself reports, and the line matches no
// other file of the fixture. Relies on no file system behavior.
func TestPublicGuardTempFilesKeptOut(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.privateSkill()
	f.track("notes/.opskit-tmp.md")
	f.writeAt(f.repo, "notes/opskit-tmp-1", "public\n")
	f.syncClean("private-skill")
	temps := []string{".claude/skills/private-skill/.opskit-tmp-123", ".opskit/.opskit-tmp-456"}
	for _, rel := range temps {
		f.writeAt(f.repo, rel, privateText+"\n")
	}
	var all []string
	_ = filepath.WalkDir(f.repo, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(f.repo, p)
			all = append(all, filepath.ToSlash(rel))
		}
		return nil
	})
	out, _ := exec.Command("git", append([]string{"-C", f.repo, "check-ignore", "-v", "-n", "--no-index", "--"}, all...)...).Output()
	matched := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		src, path, ok := strings.Cut(line, "\t")
		if ok && strings.HasSuffix(src, ":.opskit-tmp-*") {
			matched[path] = true
		}
	}
	for _, rel := range all {
		isTemp := strings.HasPrefix(filepath.Base(rel), ".opskit-tmp-")
		if matched[rel] != isTemp {
			t.Errorf("%s: matched by the temp line=%v, want %v\n%s", rel, matched[rel], isTemp, out)
		}
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardMachineFileInsideTheRepository: when the home folder is the public repository,
// machine-scope targets are files of that repository, and a private machine skill was published.
// It is now judged: refused unless git reports it ignored by the person's own rule (opskit's block
// does not list machine files). Kit skills carry no private text and are written. Relies on no file
// system behavior.
func TestPublicGuardMachineFileInsideTheRepository(t *testing.T) {
	for _, ownRule := range []bool{false, true} {
		t.Run("own-rule="+map[bool]string{false: "no", true: "yes"}[ownRule], func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.writeAt(f.ov, "skills/private-machine/SKILL.md", "---\nname: private-machine\ndescription: d.\n---\n"+privateText+"\n")
			if ownRule {
				f.writeAt(f.repo, ".git/info/exclude", "/.claude/skills/private-machine/\n")
			}
			opts := f.opts(false)
			opts.RepoOnly = false
			opts.HomeDir = f.repo
			// Predicting (plan, --dry-run, doctor) gives the same answer: opskit's block names no
			// machine file, so no rule means published there too.
			plan, err := f.engine(claude.New()).Plan(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if p, _ := findItem(plan.Items, "~/.claude/skills/private-machine/SKILL.md"); (p.Action == syncer.ActionRefusePrivate) == ownRule {
				t.Fatalf("plan: %s with own rule=%v", p.Action, ownRule)
			}
			res, err := f.engine(claude.New()).Apply(context.Background(), opts)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			it, refused := refusedKey(res, "~/.claude/skills/private-machine/SKILL.md")
			if refused == ownRule {
				t.Fatalf("refused=%v with own rule=%v:%s", refused, ownRule, rows(res.Items))
			}
			if refused && !strings.Contains(it.Reason, "machine file") {
				t.Errorf("reason does not say it is a machine file inside the repository: %s", it.Reason)
			}
			for _, r := range res.Items {
				if r.Action == syncer.ActionRefusePrivate && !strings.Contains(r.LockKey, "private-machine") {
					t.Errorf("refused a target with no private text: %s: %s", r.LockKey, r.Reason)
				}
			}
			if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
			if !refused {
				return
			}
			// The fix line: make git ignore the file in .git/info/exclude.
			if want := "make git ignore .claude/skills/private-machine/SKILL.md: add a line for it to .git/info/exclude"; !strings.Contains(it.Fix, want) || strings.Contains(it.Fix, "preserve_paths") {
				t.Fatalf("fix is not the machine-file fix: %s", it.Fix)
			}
			exclude := f.read(".git/info/exclude")
			f.writeAt(f.repo, ".git/info/exclude", exclude+"/.claude/skills/private-machine/SKILL.md\n")
			if res, err := f.engine(claude.New()).Apply(context.Background(), opts); err != nil || res.Refused != 0 {
				t.Fatalf("after the fix: refused=%d err=%v%s", res.Refused, err, rows(res.Items))
			}
			if hits := f.stagedPrivate("private-machine"); len(hits) > 0 {
				t.Fatalf("after the fix, `git add -A` stages private text: %v", hits)
			}
		})
	}
}

// TestPublicGuardPathRefusedIsNotALink: a path the path check refuses for a reason other than a
// link (a "$" in a skill name reads as an unexpanded variable) was reported as "reached through a
// link". It is refused with a reason that says what happened. Relies on no file system behavior.
func TestPublicGuardPathRefusedIsNotALink(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.skillNamed("x$y")
	res := f.applyRes(false)
	it, ok := refusedKey(res, ".claude/skills/x$y/SKILL.md")
	if !ok {
		t.Fatalf("not refused:%s", rows(res.Items))
	}
	if strings.Contains(it.Reason, "link") || !strings.Contains(it.Reason, "path check") || !strings.Contains(it.Reason, "refused a name") {
		t.Errorf("reason does not say the path check refused a name: %s", it.Reason)
	}
	if !strings.Contains(it.Fix, "rename the skill") {
		t.Errorf("fix does not say to rename the skill: %s", it.Fix)
	}
	if hits := f.stagedPrivate("x$y"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
	f.skillNamed("x-y")
	f.syncClean("x-y")
}
