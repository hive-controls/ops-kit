package repos_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/repos"
)

// TestGitAnswersFromTheRealIndexAndRules runs the real git (no global or system config) and checks
// both answers the public-repository guard relies on: which index entries are hidden from git's
// comparison, and which rule decides each path, a negation included. It relies on no file mode,
// link or case folding, so it holds alike on Linux, macOS and Windows.
func TestGitAnswersFromTheRealIndexAndRules(t *testing.T) {
	tmp := t.TempDir()
	gitCfg := filepath.Join(tmp, "gitconfig")
	if err := os.WriteFile(gitCfg, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	repo := filepath.Join(tmp, "repo")
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	run("init", "-q")
	write("plain.md", "a\n")
	write("skip.md", "b\n")
	write("assume.md", "c\n")
	run("add", "--", "plain.md", "skip.md", "assume.md")
	run("update-index", "--skip-worktree", "--", "skip.md")
	run("update-index", "--assume-unchanged", "--", "assume.md")
	write(".gitignore", "!kept/**\n")
	write(".git/info/exclude", "/kept/x.md\n/out.md\n")

	git := repos.NewGit(time.Minute)
	ctx := context.Background()
	entries, err := git.Index(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	hidden := map[string]bool{}
	for _, e := range entries {
		hidden[e.Path] = e.Hidden
	}
	if len(hidden) != 3 || hidden["plain.md"] || !hidden["skip.md"] || !hidden["assume.md"] {
		t.Fatalf("index entries: %+v", entries)
	}

	got, err := git.CheckIgnore(ctx, repo, []string{"kept/x.md", "out.md", "none.md"})
	if err != nil {
		t.Fatal(err)
	}
	if m := got["kept/x.md"]; !m.Negated() || m.Ignored() || m.Source != ".gitignore" || m.Line != 1 {
		t.Errorf("kept/x.md: want the .gitignore line 1 negation, got %+v", m)
	}
	if m := got["out.md"]; !m.Ignored() || m.Source != ".git/info/exclude" || m.Line != 2 {
		t.Errorf("out.md: want info/exclude line 2, got %+v", m)
	}
	if m := got["none.md"]; m.Ignored() || m.Negated() || m.Source != "" {
		t.Errorf("none.md: want no rule, got %+v", m)
	}
	// No path ignored: git exits 1, which is still an answer.
	if got, err := git.CheckIgnore(ctx, repo, []string{"none.md"}); err != nil || got["none.md"].Source != "" {
		t.Fatalf("exit status 1 must be an answer: %+v, %v", got, err)
	}
}
