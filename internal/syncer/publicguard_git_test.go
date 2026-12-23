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
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// These tests hold the guard to what git itself decides. Each ends as a contributor would, with
// `git add -A`, and checks that nothing private is staged.

const (
	guardSkillKey = ".claude/skills/private-skill/SKILL.md"
	guardSkill    = "---\nname: private-skill\ndescription: Overlay skill.\n---\n" + privateText + "\n"
)

func (f *pubFixture) privateSkill() {
	f.t.Helper()
	f.writeAt(f.ov, "repos/pubrepo/skills/private-skill/SKILL.md", guardSkill)
}

func (f *pubFixture) apply() syncer.ApplyResult {
	f.t.Helper()
	res, err := f.engine(claude.New()).Apply(context.Background(), f.opts(false))
	if err != nil {
		f.t.Fatalf("Apply: %v", err)
	}
	return res
}

// syncClean syncs, then checks that nothing was refused and nothing private is staged.
func (f *pubFixture) syncClean(names ...string) {
	f.t.Helper()
	if res := f.apply(); res.Refused != 0 {
		f.t.Fatalf("still refused:%s", rows(res.Items))
	}
	if hits := f.stagedPrivate(names...); len(hits) > 0 {
		f.t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardIgnoreNegationIsPublished: a negation git applies after opskit's entry (a tracked
// .gitignore outranks .git/info/exclude; a later line in info/exclude outranks an earlier one)
// makes git publish the file, so the guard refuses it and names the rule. A rule that only
// re-includes a folder decides nothing for the file, and the file is written and kept out. Relies
// on no file system behavior: the same on Linux, macOS and Windows.
func TestPublicGuardIgnoreNegationIsPublished(t *testing.T) {
	for _, tc := range []struct {
		name, gitignore, rule string
		refused               bool
	}{
		{"unignore-skills-globstar", "!.claude/skills/**\n", "line 1 of .gitignore", true},
		{"unignore-SKILL.md", "!SKILL.md\n", "line 1 of .gitignore", true},
		{"whitelist-md", "*\n!*/\n!*.md\n", "line 3 of .gitignore", true},
		{"control: re-include the folder only", ".claude/*\n!.claude/skills/\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.writeAt(f.repo, ".gitignore", tc.gitignore)
			f.git("add", "-f", "--", ".gitignore")
			f.privateSkill()
			// Plan, --dry-run and doctor predict it from the rules on disk; sync decides it with the
			// block written.
			plan, err := f.engine(claude.New()).Plan(context.Background(), f.opts(false))
			if err != nil {
				t.Fatal(err)
			}
			if pi, _ := findItem(plan.Items, guardSkillKey); (pi.Action == syncer.ActionRefusePrivate) != tc.refused {
				t.Fatalf("plan: refused=%t, want %t: %s", pi.Action == syncer.ActionRefusePrivate, tc.refused, pi.Reason)
			}
			res := f.apply()
			item, _ := findItem(res.Items, guardSkillKey)
			if got := item.Action == syncer.ActionRefusePrivate; got != tc.refused {
				t.Fatalf("refused=%t, want %t: %s", got, tc.refused, item.Reason)
			}
			if tc.refused && !strings.Contains(item.Reason, tc.rule) {
				t.Errorf("reason does not name the deciding rule %q: %s", tc.rule, item.Reason)
			}
			if !tc.refused && !strings.Contains(f.read(guardSkillKey), privateText) {
				t.Fatal("the control was not written")
			}
			if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
		})
	}
	t.Run("info/exclude negation after the block", func(t *testing.T) {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.apply()
		excl := filepath.Join(f.repo, ".git", "info", "exclude")
		raw, err := os.ReadFile(excl)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(excl, append(raw, []byte("!.claude/skills/**\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		f.privateSkill()
		item, _ := findItem(f.apply().Items, guardSkillKey)
		if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Reason, "of .git/info/exclude") {
			t.Fatalf("want a refusal naming the info/exclude rule, got %s (%s)", item.Action, item.Reason)
		}
		if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
			t.Fatalf("`git add -A` stages private text: %v", hits)
		}
	})
}

// TestPublicGuardExcludeNamesAreLiteral: a file name holding characters git reads as a pattern is
// kept out by its exact name. A name ending in a space loses that space in opskit's lock key, so
// the block cannot name it and the file is refused (TestPublicGuardJudgesTheNameGitSees proves
// that rule on every OS). Windows forbids "*", "?" and a trailing space in a name, so those three
// run on Linux and macOS only; "[1]" runs everywhere.
func TestPublicGuardExcludeNamesAreLiteral(t *testing.T) {
	names := map[string]bool{"notes[1].md": false} // name -> refused
	if runtime.GOOS != "windows" {
		names["star*.md"], names["what?.md"], names["space.md "] = false, false, true
	}
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.privateSkill()
	for n := range names {
		f.writeAt(f.ov, "repos/pubrepo/skills/private-skill/references/"+n, privateText+"\n")
	}
	res := f.apply()
	for n, refused := range names {
		rel := ".claude/skills/private-skill/references/" + n
		item, _ := findItem(res.Items, strings.TrimSpace(rel))
		if got := item.Action == syncer.ActionRefusePrivate; got != refused {
			t.Errorf("%q: refused=%t, want %t (%s)", n, got, refused, item.Reason)
		}
		if written := strings.Contains(f.read(rel), privateText); written == refused {
			t.Errorf("%q: written=%t, refused=%t", n, written, refused)
		}
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardExcludeWriteFailsWritesNothing: the exclude block goes on disk before any file;
// when it cannot be written, sync fails and writes nothing. A read-only file stops the write on
// Windows; on Linux and macOS a rename replaces a read-only file, so the info folder is made
// read-only there (the test cannot hold for root, which ignores file modes).
func TestPublicGuardExcludeWriteFailsWritesNothing(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	info := filepath.Join(f.repo, ".git", "info")
	excl := filepath.Join(info, "exclude")
	if err := os.WriteFile(excl, []byte("# user\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	locked := excl
	if runtime.GOOS != "windows" {
		locked = info
	}
	mode := os.FileMode(0o444)
	if locked == info {
		mode = 0o555
	}
	if err := os.Chmod(locked, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	_, err := f.engine(claude.New()).Apply(context.Background(), f.opts(false))
	_ = os.Chmod(locked, 0o755)
	if err == nil || !strings.Contains(err.Error(), "info/exclude") {
		t.Fatalf("want the exclude write error, got %v", err)
	}
	if strings.Contains(f.read("AGENTS.md"), privateText) {
		t.Fatal("AGENTS.md written before the exclude block")
	}
	if hits := f.stagedPrivate(); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardOtherRepositoryIsPublished: a harness folder that is a submodule (checked out, or
// registered but not checked out, which only git's index shows), or a nested repository of its
// own, is another repository: this one's exclude block does not reach into it, so a private file
// there is refused and that repository stages nothing private. Uses git only.
func TestPublicGuardOtherRepositoryIsPublished(t *testing.T) {
	run := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=x", "-c", "user.email=x@example.invalid", "-c", "protocol.file.allow=always"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for _, kind := range []string{"submodule", "submodule not checked out", "nested"} {
		t.Run(kind, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			sub := filepath.Join(f.repo, ".claude")
			if strings.HasPrefix(kind, "submodule") {
				shared := filepath.Join(filepath.Dir(f.repo), "shared-claude")
				if err := os.MkdirAll(shared, 0o755); err != nil {
					t.Fatal(err)
				}
				run(t, shared, "init", "-q")
				f.writeAt(shared, "settings.json", "{}\n")
				run(t, shared, "add", "-A")
				run(t, shared, "commit", "-q", "-m", "init")
				run(t, f.repo, "submodule", "add", "-q", shared, ".claude")
				if kind == "submodule not checked out" {
					run(t, f.repo, "submodule", "deinit", "-q", "-f", ".claude")
				}
			} else {
				if err := os.MkdirAll(sub, 0o755); err != nil {
					t.Fatal(err)
				}
				run(t, sub, "init", "-q")
				f.writeAt(sub, "settings.json", "{}\n")
				run(t, sub, "add", "-A")
				run(t, sub, "commit", "-q", "-m", "init")
			}
			f.privateSkill()
			item, _ := findItem(f.apply().Items, guardSkillKey)
			if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Reason, "another git repository") {
				t.Fatalf("want a refusal naming another repository, got %s (%s)", item.Action, item.Reason)
			}
			if strings.Contains(f.read(guardSkillKey), privateText) {
				t.Fatal("the private skill was written into the other repository")
			}
			if kind != "submodule not checked out" {
				run(t, sub, "add", "-A")
				out, err := exec.Command("git", "-C", sub, "diff", "--cached", "--name-only").Output()
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(out), "private-skill") {
					t.Fatalf("the inner repository stages the private skill: %s", out)
				}
			}
			if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
		})
	}
}

// TestPublicGuardHiddenIndexEntryIsPrivate: a tracked local rule marked skip-worktree holds text git
// does not compare with what it publishes, so it counts as private. Uses git only.
func TestPublicGuardHiddenIndexEntryIsPrivate(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "track_local_authored: true\n")
	f.writeAt(f.repo, ".opskit/local-rules/l.md", "# Local\n\nCommitted on purpose.\n")
	f.git("add", "--", ".opskit/local-rules/l.md")
	f.git("-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit", "-q", "-m", "init")
	f.git("update-index", "--skip-worktree", "--", ".opskit/local-rules/l.md")
	f.writeAt(f.repo, ".opskit/local-rules/l.md", privateRule("Local Rule"))
	f.track("AGENTS.md")
	item, _ := findItem(f.apply().Items, "AGENTS.md")
	if item.Action != syncer.ActionRefusePrivate {
		t.Fatalf("want refuse_private, got %s (%s)", item.Action, item.Reason)
	}
	if strings.Contains(f.read("AGENTS.md"), privateText) {
		t.Fatal("the hidden rule's text reached the tracked AGENTS.md")
	}
}

// TestPublicGuardOldExcludeBlockIsReplaced: a block written by an earlier opskit (unanchored,
// unescaped lines) is replaced whole by the next sync, with no line of it left over.
func TestPublicGuardOldExcludeBlockIsReplaced(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	f.writeAt(f.repo, ".git/info/exclude", "# user line\n*.log\n\n# ops-kit (public_repo)\n.opskit/kit.lock\n.opskit/local-rules/\nAGENTS.md\nstale[1].md\n# end ops-kit (public_repo)\n")
	f.syncClean()
	got := f.read(".git/info/exclude")
	for _, old := range []string{"\n.opskit/kit.lock\n", "\nAGENTS.md\n", "stale[1].md", "\n.opskit/local-rules/\n"} {
		if strings.Contains(got, old) {
			t.Errorf("old line %q left over:\n%s", strings.TrimSpace(old), got)
		}
	}
	for _, want := range []string{"# user line\n*.log\n", "/.opskit/kit.lock\n", "/AGENTS.md\n", "/.opskit/local-rules/\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "# ops-kit (public_repo)") != 1 {
		t.Errorf("want one block:\n%s", got)
	}
}

// TestPublicGuardLinkedLeafIsPublished: the target file itself is a symbolic link to a tracked
// file, so writing it would change that file. Linux and macOS: a file symbolic link needs a
// privilege on Windows, and the folder case runs there with a junction.
func TestPublicGuardLinkedLeafIsPublished(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a file symbolic link needs a privilege on Windows; the folder case covers junctions there")
	}
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.track("shared.md")
	f.privateSkill()
	leaf := filepath.Join(f.repo, filepath.FromSlash(guardSkillKey))
	if err := os.MkdirAll(filepath.Dir(leaf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.repo, "shared.md"), leaf); err != nil {
		t.Fatal(err)
	}
	item, _ := findItem(f.apply().Items, guardSkillKey)
	if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Reason, "link") {
		t.Fatalf("want a refusal naming the link, got %s (%s)", item.Action, item.Reason)
	}
	if got := f.read("shared.md"); got != "seed\n" {
		t.Fatalf("the tracked file behind the link was written:\n%s", got)
	}
}

// TestPublicGuardEveryFixLineSyncsClean: for each refusal, doing exactly what its fix line says
// and syncing again ends with nothing refused and nothing private staged. Folder links are
// symbolic links on Linux and macOS and junctions on Windows (makeDirLink).
func TestPublicGuardEveryFixLineSyncsClean(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(f *pubFixture)
		target string
		fix    string // the fix line names this
		follow func(f *pubFixture)
	}{
		{"no repository yet", func(f *pubFixture) {
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
			f.removeDotGit()
		}, "AGENTS.md", "git init", func(f *pubFixture) { f.git("init", "-q") }},
		{"tracked AGENTS.md, preserve_paths", func(f *pubFixture) {
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
			f.track("AGENTS.md")
		}, "AGENTS.md", "add AGENTS.md to preserve_paths", func(f *pubFixture) { f.opskit(true, "preserve_paths:\n  - AGENTS.md\n") }},
		{"tracked AGENTS.md, projection local", func(f *pubFixture) {
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
			f.track("AGENTS.md")
		}, "AGENTS.md", "projection: local", func(f *pubFixture) { f.opskit(true, "projection: local\n") }},
		{"tracked skill", func(f *pubFixture) {
			f.privateSkill()
			f.track(guardSkillKey)
		}, guardSkillKey, "add " + guardSkillKey + " to preserve_paths", func(f *pubFixture) {
			f.opskit(true, "preserve_paths:\n  - "+guardSkillKey+"\n")
		}},
		{"linked harness folder", func(f *pubFixture) {
			f.privateSkill()
			if err := os.MkdirAll(filepath.Join(f.repo, "elsewhere"), 0o755); err != nil {
				f.t.Fatal(err)
			}
			makeDirLink(f.t, filepath.Join(f.repo, ".claude"), filepath.Join(f.repo, "elsewhere"))
		}, guardSkillKey, "a plain folder", func(f *pubFixture) {
			if err := os.Remove(filepath.Join(f.repo, ".claude")); err != nil {
				f.t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(f.repo, ".claude"), 0o755); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"nested repository", func(f *pubFixture) {
			f.privateSkill()
			if err := os.MkdirAll(filepath.Join(f.repo, ".claude"), 0o755); err != nil {
				f.t.Fatal(err)
			}
			inner := filepath.Join(f.repo, ".claude")
			f.writeAt(inner, "settings.json", "{}\n")
			for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=x", "-c", "user.email=x@example.invalid", "commit", "-q", "-m", "init"}} {
				if out, err := exec.Command("git", append([]string{"-C", inner}, args...)...).CombinedOutput(); err != nil {
					f.t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
		}, guardSkillKey, "add " + guardSkillKey + " to preserve_paths", func(f *pubFixture) {
			f.opskit(true, "preserve_paths:\n  - "+guardSkillKey+"\n")
		}},
		{"projection committed", func(f *pubFixture) {
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
			f.opskit(true, "projection: committed\n")
		}, "AGENTS.md", "set projection: local", func(f *pubFixture) { f.opskit(true, "projection: local\n") }},
		{"gitignore negation", func(f *pubFixture) {
			f.privateSkill()
			f.writeAt(f.repo, ".gitignore", "!.claude/skills/**\n")
			f.git("add", "-f", "--", ".gitignore")
		}, guardSkillKey, "remove or narrow that rule (line 1 of .gitignore)", func(f *pubFixture) {
			f.writeAt(f.repo, ".gitignore", "")
			f.git("add", "--", ".gitignore")
		}},
		{"kit.lock negation", func(f *pubFixture) {
			f.privateSkill()
			f.writeAt(f.repo, ".gitignore", "!.opskit/kit.lock\n")
			f.git("add", "-f", "--", ".gitignore")
		}, guardSkillKey, "remove or narrow that rule", func(f *pubFixture) {
			f.writeAt(f.repo, ".gitignore", "")
			f.git("add", "--", ".gitignore")
		}},
		{"tracked kit.lock", func(f *pubFixture) {
			f.apply()
			f.git("add", "-f", "--", ".opskit/kit.lock")
			f.privateSkill()
		}, guardSkillKey, "git rm --cached .opskit/kit.lock", func(f *pubFixture) { f.git("rm", "-q", "--cached", ".opskit/kit.lock") }},
	}
	// These fixes name the skill in .opskit.yaml on purpose, so only its text is checked.
	namePublic := map[string]bool{"tracked skill": true, "nested repository": true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			tc.setup(f)
			item, _ := findItem(f.apply().Items, tc.target)
			if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Fix, tc.fix) {
				t.Fatalf("want a refusal whose fix names %q, got %s (fix %q; %s)", tc.fix, item.Action, item.Fix, item.Reason)
			}
			tc.follow(f)
			if namePublic[tc.name] {
				f.syncClean()
			} else {
				f.syncClean("private-skill")
			}
		})
	}
	t.Run("folder below the top of the repository", func(t *testing.T) {
		f := newPubFixture(t, "claude")
		sub := filepath.Join(f.repo, "pkg")
		f.writeAt(sub, ".opskit.yaml", "version: 1\nprofile: standard\npublic_repo: true\n")
		f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
		opts := f.opts(false)
		opts.RepoRoot = sub
		plan, err := f.engine(claude.New()).Plan(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		item, _ := findItem(plan.Items, "AGENTS.md")
		if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Fix, "enroll the top folder of the repository") {
			t.Fatalf("want the top-folder fix, got %s (fix %q)", item.Action, item.Fix)
		}
		// Enroll the top folder instead: its .opskit.yaml, synced there.
		if err := os.Remove(filepath.Join(sub, ".opskit.yaml")); err != nil {
			t.Fatal(err)
		}
		f.opskit(true, "")
		f.syncClean()
	})
}
