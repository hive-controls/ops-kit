package syncer_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// gitState is what git itself says of rel: "!!" ignored, "??" untracked, "" nothing (no such file),
// from `git status --porcelain --ignored -uall`.
func (f *pubFixture) gitState(rel string) string {
	f.t.Helper()
	out, err := exec.Command("git", "-C", f.repo, "status", "--porcelain", "--ignored", "-uall", "--", rel).Output()
	if err != nil {
		f.t.Fatalf("git status: %v", err)
	}
	line := strings.TrimSpace(string(out))
	if !strings.HasSuffix(line, " "+rel) {
		return ""
	}
	return line[:2]
}

// ignoredByAnyRule reports whether git would ignore a file at rel, whether or not one is there.
func (f *pubFixture) ignoredByAnyRule(rel string) bool {
	f.t.Helper()
	err := exec.Command("git", "-C", f.repo, "check-ignore", "-q", "--no-index", "--", rel).Run()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1) {
		f.t.Fatalf("git check-ignore: %v", err)
	}
	return err == nil
}

// TestPublicGuardEditedFileKeepsItsLine: a private skill was written and kept out of git by its line
// in opskit's exclude block; the person edited the file, then the skill left the overlay, or the
// harness was turned off, or the harness is no longer one this opskit knows. The next sync keeps the
// edited file (it refuses to prune it without --force) and used to drop its line, so git stopped
// ignoring the private text still on disk: `git add -A` staged it. The line stays now for every file
// the prune leaves on disk; an unedited file is pruned and its line goes. Asked of git, not of the
// block's text. Relies on no file system behavior.
func TestPublicGuardEditedFileKeepsItsLine(t *testing.T) {
	claudeAd := func() harness.HarnessAdapter { return claude.New() }
	removeSkill := func(f *pubFixture) {
		if err := os.RemoveAll(filepath.Join(f.ov, "repos", "pubrepo", "skills", "private-skill")); err != nil {
			f.t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		edit    bool
		then    func(f *pubFixture)
		adapter func() harness.HarnessAdapter
		kept    bool
	}{
		{"skill-leaves-the-overlay", true, removeSkill, claudeAd, true},
		{"harness-turned-off", true, func(f *pubFixture) {
			raw, err := os.ReadFile(filepath.Join(f.cfgDir, "profile.yaml"))
			if err != nil {
				f.t.Fatal(err)
			}
			off := strings.Replace(string(raw), "  claude:\n    enabled: true\n", "  claude:\n    enabled: false\n", 1)
			if off == string(raw) {
				f.t.Fatal("the profile does not list claude as enabled")
			}
			f.writeAt(f.cfgDir, "profile.yaml", off)
		}, claudeAd, true},
		// No adapter of that name in this engine: opskit cannot tell what the file is, keeps it,
		// and so keeps its line.
		{"harness-not-registered", false, func(*pubFixture) {}, func() harness.HarnessAdapter { return codex.New() }, true},
		{"control-unedited", false, removeSkill, claudeAd, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPubFixture(t, "claude")
			f.opskit(true, "")
			f.privateSkill()
			f.commit()
			if it, _ := findItem(f.apply().Items, guardSkillKey); it.Action != syncer.ActionCreate {
				t.Fatalf("first sync: %s (%s)", it.Action, it.Reason)
			}
			if st := f.gitState(guardSkillKey); st != "!!" {
				t.Fatalf("after the first sync git says %q of the skill, want !!", st)
			}
			p := filepath.Join(f.repo, filepath.FromSlash(guardSkillKey))
			if tc.edit {
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, append(raw, "my own note\n"...), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			tc.then(f)
			res, err := f.engine(tc.adapter()).Apply(context.Background(), f.opts(false))
			if err != nil {
				t.Fatalf("second sync: %v", err)
			}
			_, statErr := os.Stat(p)
			if tc.kept {
				if it, _ := findItem(res.Items, guardSkillKey); it.Action != syncer.ActionProtectModified || statErr != nil {
					t.Fatalf("second sync: %s (%s), file: %v; want it kept", it.Action, it.Reason, statErr)
				}
				if st := f.gitState(guardSkillKey); st != "!!" {
					t.Errorf("git says %q of the private file left on disk, want !! (ignored)", st)
				}
				if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
					t.Fatalf("`git add -A` stages private text: %v", hits)
				}
				return
			}
			if !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("the unedited file was not pruned (%v)%s", statErr, rows(res.Items))
			}
			if f.ignoredByAnyRule(guardSkillKey) {
				t.Errorf("the pruned file's line is still in the exclude block:\n%s", f.read(".git/info/exclude"))
			}
		})
	}
}

// TestPublicGuardRefusalOfAFileOnDisk: a private skill was written and kept out; then a tracked
// .gitignore tells git not to ignore it. The next sync refuses the row, and its refusal said
// "nothing was written" while the file from the first sync sat there, now publishable. It says that
// this sync did not write it, that the file an earlier sync wrote is still there and git would
// publish it now, and to delete it; the rule to remove is named once, not again for the temporary
// files beside it. What it says is checked against git. Relies on no file system behavior.
func TestPublicGuardRefusalOfAFileOnDisk(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.privateSkill()
	f.commit()
	f.apply()
	f.writeAt(f.repo, ".gitignore", "!.claude/skills/**\n")
	f.git("add", "--", ".gitignore")
	it, refused := refusedKey(f.applyRes(false), guardSkillKey)
	if !refused {
		t.Fatalf("not refused: %s (%s)", it.Action, it.Reason)
	}
	k := guardSkillKey
	for _, want := range []string{
		"so this sync did not write it. But " + k + ", which an earlier sync wrote, is still there, and git would publish it now.",
		"Fix: delete " + k + " now, or remove or narrow that rule (line 1 of .gitignore), or add " + k + " to preserve_paths in .opskit.yaml; then run `opskit sync`.",
	} {
		if !strings.Contains(it.Reason, want) {
			t.Errorf("the refusal does not say %q:\n%s", want, it.Reason)
		}
	}
	if strings.Contains(it.Reason, "nothing was written") || strings.Contains(it.Reason, "Also: remove or narrow that rule") {
		t.Errorf("the refusal says nothing was written, or names the rule twice:\n%s", it.Reason)
	}
	if !strings.HasPrefix(it.Fix, "delete "+k+" now, or ") {
		t.Errorf("the fix does not start with deleting the file: %s", it.Fix)
	}
	if st := f.gitState(k); st != "??" {
		t.Errorf("git says %q of the file the refusal calls publishable, want ??", st)
	}
	// The person follows the fix's first step: the next refusal no longer says the file is there.
	if err := os.Remove(filepath.Join(f.repo, filepath.FromSlash(k))); err != nil {
		t.Fatal(err)
	}
	if it, _ := refusedKey(f.applyRes(false), k); !strings.Contains(it.Reason, "so nothing was written.") || strings.Contains(it.Reason, "earlier sync") {
		t.Errorf("after the file was deleted: %s", it.Reason)
	}
	if st := f.gitState(k); st != "" {
		t.Errorf("git says %q of the deleted file, want nothing", st)
	}
}

// TestPublicGuardRefusalOfEntriesOnDisk: the same for a config file opskit shares with the person
// (.mcp.json, where opskit writes only its own entries): the refusal says the entries an earlier sync
// wrote are still there and git would publish them now, and the fix starts with removing them, not
// with deleting the person's file. Relies on no file system behavior.
func TestPublicGuardRefusalOfEntriesOnDisk(t *testing.T) {
	const k = ".mcp.json"
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "repos/pubrepo/repo.yaml", "version: 1\nmcps:\n  private-mcp:\n    command: private-mcp-bin\n")
	f.commit()
	if it, _ := findItem(f.apply().Items, k); it.Action != syncer.ActionCreate {
		t.Fatalf("first sync: %s (%s)", it.Action, it.Reason)
	}
	f.writeAt(f.repo, ".gitignore", "!/"+k+"\n")
	f.git("add", "--", ".gitignore")
	it, refused := refusedKey(f.applyRes(false), k)
	if !refused {
		t.Fatalf("not refused: %s (%s)", it.Action, it.Reason)
	}
	if want := "But the entries an earlier sync wrote into " + k + " are still there, and git would publish them now."; !strings.Contains(it.Reason, want) {
		t.Errorf("the refusal does not say %q:\n%s", want, it.Reason)
	}
	if !strings.HasPrefix(it.Fix, "remove opskit's entries from "+k+" now, or ") {
		t.Errorf("the fix does not start with removing opskit's entries: %s", it.Fix)
	}
	if st := f.gitState(k); st != "??" {
		t.Errorf("git says %q of the file the refusal calls publishable, want ??", st)
	}
}

// otherSpelling is repo reached under another spelling whose last part is still a plain folder (a
// root that is a symbolic link is refused before the guard runs): on Windows the 8.3 short name of
// a folder above it (skipped where the volume makes none); elsewhere a symbolic link to the folder
// that holds it. The writer's resolver names files by their real path, so a target under this root
// is found inside it only by identity.
func otherSpelling(t *testing.T, repo string) string {
	t.Helper()
	tmp := filepath.Dir(repo)
	if runtime.GOOS == "windows" {
		parent, long := filepath.Dir(filepath.Dir(tmp)), filepath.Base(filepath.Dir(tmp))
		return filepath.Join(parent, shortNameOf(t, parent, long), filepath.Base(tmp), filepath.Base(repo))
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(tmp, alias); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	return filepath.Join(alias, filepath.Base(repo))
}

// TestPublicGuardLinkedTargetOtherSpelling: the codex machine config is a symbolic link to a tracked
// file of the public repository under another base name (dot/codex.toml), and the root is given in
// another spelling, so the guard finds the file inside the repository by identity. It must judge the
// file the link leads to, by that file's own name: a .gitignore rule for dot/config.toml (the link's
// base name) must not let it through. Refused as tracked, the repository file keeps its bytes.
// Relies on: a symbolic link to a file (privilege or developer mode on Windows, else skipped); the
// other spelling (Windows: an 8.3 short name, skipped where the volume makes none; Linux and macOS: a
// symbolic link to the folder above the root; on macOS the temporary folder's own /var ->
// /private/var is a second one).
func TestPublicGuardLinkedTargetOtherSpelling(t *testing.T) {
	const inRepo, seed = "dot/codex.toml", "model = \"m\"\n"
	f := newPubFixture(t, "codex")
	f.withUserMCP()
	f.opskit(true, "")
	f.writeAt(f.repo, inRepo, seed)
	f.writeAt(f.repo, ".gitignore", "/dot/config.toml\n")
	f.git("add", "--", inRepo, ".gitignore")
	f.commit()
	repoFile := filepath.Join(f.repo, filepath.FromSlash(inRepo))
	home := t.TempDir()
	linkFile(t, filepath.Join(home, ".codex", "config.toml"), repoFile)
	opts := f.homeOpts(home)
	opts.RepoRoot = otherSpelling(t, f.repo)
	res, err := f.engine(codex.New()).Apply(context.Background(), opts)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	it, ok := refusedKey(res, "~/.codex/config.toml")
	if !ok {
		t.Fatalf("not refused: %s (%s)%s", it.Action, it.Reason, rows(res.Items))
	}
	if !strings.Contains(it.Reason, "git tracks "+inRepo+" ") {
		t.Errorf("not judged as the file the link leads to: %s", it.Reason)
	}
	if raw, _ := os.ReadFile(repoFile); !bytes.Equal(raw, []byte(seed)) {
		t.Errorf("the repository file changed:\n%s", raw)
	}
	if hits := f.stagedPrivate("private-mcp-bin"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}

// TestPublicGuardBackupsThroughALinkedDataFolder: opskit's data folder is reached through a link to
// the public repository, so its backups folder (earlier copies of what opskit overwrites) is a folder
// of that repository found only by identity. A private skill is refused through it while git does
// not ignore it; ignoring the folder syncs clean. Relies on: a link to a folder (a junction on
// Windows, a symbolic link elsewhere). The link is above the data folder: opskit's registry refuses
// a data folder that is itself a junction.
func TestPublicGuardBackupsThroughALinkedDataFolder(t *testing.T) {
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	link := filepath.Join(t.TempDir(), "repo-link")
	makeDirLink(t, link, f.repo)
	f.withDataDir(filepath.Join(link, "data"))
	f.privateSkill()
	it, refused := refusedKey(f.applyRes(false), guardSkillKey)
	if !refused || !strings.Contains(it.Reason, "data/backups/") {
		t.Fatalf("not refused through the backups folder: %s (%s)", it.Action, it.Reason)
	}
	f.writeAt(f.repo, ".git/info/exclude", f.read(".git/info/exclude")+"/data/backups/\n")
	if res := f.applyRes(false); res.Refused != 0 {
		t.Fatalf("after the fix: %s", strings.Join(syncer.RefusalLines(res.Items), "\n"))
	}
	if hits := f.stagedPrivate("private-skill"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}
