package syncer_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// These tests replay the ways past the public-repo guard that its security review found, each as
// a person would meet it: the check is what git would publish afterwards, not only the plan row.

// stagedPrivate stages everything with `git add -A`, as a contributor would, and returns the
// staged files whose text names the private marker or the given names.
func (f *pubFixture) stagedPrivate(names ...string) []string {
	f.t.Helper()
	f.git("add", "-A")
	out, err := exec.Command("git", "-C", f.repo, "ls-files", "--cached", "-z").Output()
	if err != nil {
		f.t.Fatalf("git ls-files: %v", err)
	}
	var hits []string
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel == "" {
			continue
		}
		body := f.read(rel)
		for _, needle := range append([]string{privateText}, names...) {
			if strings.Contains(body, needle) || strings.Contains(rel, needle) {
				hits = append(hits, rel)
				break
			}
		}
	}
	return hits
}

// removeDotGit deletes the fixture's .git folder: a folder marked public that git has not started.
func (f *pubFixture) removeDotGit() {
	f.t.Helper()
	dir := filepath.Join(f.repo, ".git")
	_ = filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err == nil {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	if err := os.RemoveAll(dir); err != nil {
		f.t.Fatal(err)
	}
}

// makeDirLink links link to the folder target: a symbolic link on Unix, a junction on Windows (no
// privilege needed). cmd.exe is called by its full path under %SystemRoot%, never through PATH.
func makeDirLink(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		return
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		t.Fatal("SystemRoot is not set; cannot find cmd.exe to make a junction")
	}
	out, err := exec.Command(filepath.Join(sysRoot, "System32", "cmd.exe"), "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J: %v\n%s", err, out)
	}
}

// TestPublicGuardEndMarkerRuleNeverReachesAFile: a private rule that contains the end marker of
// opskit's block once hid its tail from the guard. The rule is now refused when the bundle is
// compiled, so nothing is written, and the error names the rule file and the marker.
func TestPublicGuardEndMarkerRuleNeverReachesAFile(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", "# How opskit splices\n\nThe block ends at "+harness.RuleEndMarker+" and then:\n"+privateText+"\n")
	f.track("AGENTS.md")
	_, err := f.engine(claude.New()).Apply(ctx, f.opts(false))
	if strings.Contains(f.read("AGENTS.md"), privateText) {
		t.Fatalf("private text reached the tracked AGENTS.md of a public repository:\n%s", f.read("AGENTS.md"))
	}
	if err == nil || !strings.Contains(err.Error(), "rule rules/private-a.md from the overlay") || !strings.Contains(err.Error(), harness.RuleEndMarker) {
		t.Fatalf("want an error naming rules/private-a.md and %s, got %v", harness.RuleEndMarker, err)
	}
	if strings.Contains(err.Error(), f.ov) || strings.Contains(err.Error(), filepath.ToSlash(f.ov)) {
		t.Fatalf("the error names an absolute path: %v", err)
	}
}

// TestEndMarkerOnlyInSplicedText: only text spliced into opskit's marked block is checked for its
// end marker. With projection: local the rules go to whole local files, and an included file's
// own text is never spliced, so an AGENTS.md that still holds an old opskit block can be included:
// sync works, and the old block is pruned from AGENTS.md. Relies on no file system behavior.
func TestEndMarkerOnlyInSplicedText(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(false, "")
	f.writeAt(f.repo, "AGENTS.md", "# Contributors\n")
	if _, err := f.engine(claude.New()).Apply(ctx, f.opts(false)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read("AGENTS.md"), harness.RuleEndMarker) {
		t.Fatalf("setup: no opskit block in AGENTS.md:\n%s", f.read("AGENTS.md"))
	}
	f.opskit(true, "projection: local\ninclude_instructions:\n  - AGENTS.md\n")
	for i := 0; i < 2; i++ {
		res, err := f.engine(claude.New()).Apply(ctx, f.opts(false))
		if err != nil {
			t.Fatalf("sync %d: %v", i+1, err)
		}
		if res.Refused != 0 {
			t.Fatalf("sync %d refused:%s", i+1, rows(res.Items))
		}
	}
	if got := f.read("AGENTS.md"); got != "# Contributors\n" {
		t.Fatalf("the old block was not pruned from AGENTS.md:\n%s", got)
	}
	if got := f.read("CLAUDE.local.md"); !strings.Contains(got, "# Contributors") || strings.Contains(got, harness.RuleEndMarker) {
		t.Fatalf("CLAUDE.local.md does not include the pruned AGENTS.md:\n%s", got)
	}
}

// TestRuleWithSpliceMarker pins what each marker does inside a rule. The end marker corrupts the
// splice (the next sync sees only part of its block, and removal leaves rule text behind), so a
// rule holding it is refused at compile; the begin marker does not, so such a rule still syncs
// and stays stable.
func TestRuleWithSpliceMarker(t *testing.T) {
	ctx := context.Background()
	for _, marker := range []string{harness.RuleBeginMarker, harness.RuleEndMarker} {
		t.Run(marker, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(false, "")
			f.writeAt(f.repo, "AGENTS.md", "# Contributors\n")
			f.writeAt(f.ov, "rules/marker.md", "# Splice\n\nThe block ends at "+marker+" here.\n")
			eng := f.engine(claude.New())
			_, err := eng.Apply(ctx, f.opts(false))
			if marker == harness.RuleEndMarker {
				if err == nil || !strings.Contains(err.Error(), "rules/marker.md") || !strings.Contains(err.Error(), marker) || !strings.Contains(err.Error(), "reword") {
					t.Fatalf("want a compile error naming marker.md, %s and what to change, got %v", marker, err)
				}
				if got := f.read("AGENTS.md"); got != "# Contributors\n" {
					t.Fatalf("AGENTS.md was written:\n%s", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			first := f.read("AGENTS.md")
			res, err := eng.Apply(ctx, f.opts(true))
			if err != nil {
				t.Fatal(err)
			}
			if item, _ := findItem(res.Items, "AGENTS.md"); item.Action != syncer.ActionSkipUnchanged || f.read("AGENTS.md") != first {
				t.Fatalf("second sync changed AGENTS.md (%s):\n%s", item.Action, f.read("AGENTS.md"))
			}
		})
	}
}

// TestPublicGuardCommittedProjectionIsPublished: with projection: committed opskit keeps nothing
// out of git, so a new, untracked target is published by the next `git add -A` and must be refused.
func TestPublicGuardCommittedProjectionIsPublished(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "projection: committed\n")
	f.writeAt(f.ov, "repos/pubrepo/skills/private-skill/SKILL.md", "---\nname: private-skill\ndescription: Overlay skill.\n---\n"+privateText+"\n")
	res, err := f.engine(claude.New()).Apply(ctx, f.opts(false))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	item, _ := findItem(res.Items, ".claude/skills/private-skill/SKILL.md")
	if item.Action != syncer.ActionRefusePrivate {
		t.Errorf("want refuse_private, got %s (%s)", item.Action, item.Reason)
	}
	if !strings.Contains(item.Reason, "projection: committed") || !strings.Contains(item.Reason, "projection: local") {
		t.Errorf("reason does not name projection: committed and the fix: %s", item.Reason)
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardNoGitYetIsPublished: a folder marked public before `git init` has no index and
// no exclude file, so everything opskit writes there is published by `git init && git add -A`.
func TestPublicGuardNoGitYetIsPublished(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	f.writeAt(f.repo, "AGENTS.md", "# Contributors\n")
	f.removeDotGit()
	res, err := f.engine(claude.New()).Apply(ctx, f.opts(false))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	item, _ := findItem(res.Items, "AGENTS.md")
	if item.Action != syncer.ActionRefusePrivate {
		t.Errorf("want refuse_private, got %s (%s)", item.Action, item.Reason)
	}
	if !strings.Contains(item.Reason, "not a git repository") || !strings.Contains(item.Reason, "git init") {
		t.Errorf("reason does not say there is no repository yet and how to start it: %s", item.Reason)
	}
	f.git("init", "-q")
	if hits := f.stagedPrivate(); len(hits) > 0 {
		t.Fatalf("`git init && git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardRefusesTextThroughALink: .claude is an untracked link to a tracked folder, so the
// lock key looks untracked while the write would land in a tracked file. No private text goes
// through a link in a public repository. Folder links are symbolic links on Linux and macOS and
// junctions on Windows (makeDirLink).
func TestPublicGuardRefusesTextThroughALink(t *testing.T) {
	ctx := context.Background()
	t.Run("linked-harness-folder", func(t *testing.T) {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.writeAt(f.ov, "repos/pubrepo/skills/private-skill/SKILL.md", "---\nname: private-skill\ndescription: Overlay skill.\n---\n"+privateText+"\n")
		f.writeAt(f.repo, "shared/skills/private-skill/SKILL.md", "public placeholder\n")
		f.git("add", "--", "shared/skills/private-skill/SKILL.md")
		makeDirLink(t, filepath.Join(f.repo, ".claude"), filepath.Join(f.repo, "shared"))
		res, err := f.engine(claude.New()).Apply(ctx, f.opts(true))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		item, _ := findItem(res.Items, ".claude/skills/private-skill/SKILL.md")
		if item.Action != syncer.ActionRefusePrivate {
			t.Errorf("want refuse_private, got %s (%s)", item.Action, item.Reason)
		}
		if got := f.read("shared/skills/private-skill/SKILL.md"); got != "public placeholder\n" {
			t.Fatalf("private skill written through the linked .claude folder into a tracked file:\n%s", got)
		}
	})
	// The root itself through a link. On Linux and macOS the containment check refuses a symbolic
	// link root before anything is planned, so sync fails and writes nothing. On Windows a junction
	// root passes that check (it refuses only a symbolic link), the guard does not resolve the root,
	// git runs in the same folder, and the file is written and kept out of git.
	t.Run("root-through-link", func(t *testing.T) {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
		linkRoot := filepath.Join(filepath.Dir(f.repo), "linked-root")
		makeDirLink(t, linkRoot, f.repo)
		opts := f.opts(false)
		opts.RepoRoot = linkRoot
		res, err := f.engine(claude.New()).Apply(ctx, opts)
		if runtime.GOOS != "windows" {
			if err == nil || !strings.Contains(err.Error(), "symlink root") {
				t.Fatalf("want the symbolic link root refused, got %v%s", err, rows(res.Items))
			}
			if strings.Contains(f.read("AGENTS.md"), privateText) {
				t.Fatal("AGENTS.md written through a linked root")
			}
			if hits := f.stagedPrivate(); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
			return
		}
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if res.Refused != 0 {
			t.Fatalf("untracked, excluded targets refused through a linked root:%s", rows(res.Items))
		}
		if !strings.Contains(f.read("AGENTS.md"), privateText) {
			t.Fatal("rules were not written into the untracked AGENTS.md")
		}
		if hits := f.stagedPrivate(); len(hits) > 0 {
			t.Fatalf("`git add -A` stages private text: %v", hits)
		}
	})
}

// TestPublicGuardTrackedKitLockRefuses: opskit records every file it writes in .opskit/kit.lock.
// When git tracks kit.lock in a public repository, a private file's name would be published there
// even though the file itself is kept out of git, so the private file is refused.
func TestPublicGuardTrackedKitLockRefuses(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	eng := f.engine(claude.New())
	if _, err := eng.Apply(ctx, f.opts(false)); err != nil {
		t.Fatal(err)
	}
	f.git("add", "-f", "--", ".opskit/kit.lock")
	f.writeAt(f.ov, "repos/pubrepo/skills/private-skill/SKILL.md", "---\nname: private-skill\ndescription: Overlay skill.\n---\n"+privateText+"\n")
	res, err := f.engine(claude.New()).Apply(ctx, f.opts(false))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	item, _ := findItem(res.Items, ".claude/skills/private-skill/SKILL.md")
	if item.Action != syncer.ActionRefusePrivate {
		t.Fatalf("want refuse_private, got %s (%s)", item.Action, item.Reason)
	}
	for _, want := range []string{".opskit/kit.lock", "git rm --cached .opskit/kit.lock"} {
		if !strings.Contains(item.Reason, want) {
			t.Errorf("reason lacks %q: %s", want, item.Reason)
		}
	}
	if strings.Contains(f.read(".opskit/kit.lock"), "private-skill") {
		t.Fatal("kit.lock names the private skill")
	}
}

// TestPublicGuardGitFailureNamesNoPath: when git fails in a public repository the target counts as
// tracked, and the reason names only the kind of failure: no absolute path, no git output, and a
// fix about git rather than preserve_paths.
func TestPublicGuardGitFailureNamesNoPath(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	f.writeAt(f.repo, ".git/index", "this is not a git index\n")
	plan, err := f.realGitEngine(claude.New()).Plan(ctx, f.opts(false))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	item, _ := findItem(plan.Items, "AGENTS.md")
	if item.Action != syncer.ActionRefusePrivate {
		t.Fatalf("want refuse_private when git fails, got %s (%s)", item.Action, item.Reason)
	}
	root := filepath.Dir(f.repo)
	for _, bad := range []string{root, filepath.ToSlash(root), "fatal", "index file"} {
		if strings.Contains(item.Reason, bad) {
			t.Errorf("reason contains %q: %s", bad, item.Reason)
		}
	}
	if !strings.Contains(item.Reason, "git refused this folder") || !strings.Contains(item.Reason, "git status") || strings.Contains(item.Reason, "preserve_paths") {
		t.Errorf("reason does not name the git failure and a git fix: %s", item.Reason)
	}
}

// TestPublicGuardSubfolderRoot: a repository root below the top of a git repository has no .git
// of its own, so opskit keeps nothing out of git there: an untracked target is published too.
func TestPublicGuardSubfolderRoot(t *testing.T) {
	ctx := context.Background()
	for _, tracked := range []bool{true, false} {
		f := newPubFixture(t, "claude")
		sub := filepath.Join(f.repo, "pkg")
		f.writeAt(sub, ".opskit.yaml", "version: 1\nprofile: standard\npublic_repo: true\n")
		f.git("add", "--", "pkg/.opskit.yaml")
		if tracked {
			f.writeAt(sub, "AGENTS.md", "seed\n")
			f.git("add", "--", "pkg/AGENTS.md")
		}
		f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
		eng := f.engine(claude.New())
		opts := f.opts(false)
		opts.RepoRoot = sub
		plan, err := eng.Plan(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		item, _ := findItem(plan.Items, "AGENTS.md")
		if item.Action != syncer.ActionRefusePrivate {
			t.Fatalf("tracked=%t: want refuse_private, got %s (%s)", tracked, item.Action, item.Reason)
		}
	}
}
