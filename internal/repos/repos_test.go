package repos_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/repos"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v (%s)", args, err, string(out))
	}
}

// mustSlug resolves a slug and fails the test when git did not answer.
func mustSlug(t *testing.T, ctx context.Context, root, explicit string) string {
	t.Helper()
	got, err := repos.ResolveProjectSlug(ctx, root, explicit)
	if err != nil {
		t.Fatalf("ResolveProjectSlug(%q, %q): %v", root, explicit, err)
	}
	return got
}

func TestResolveProjectSlug(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	if got := mustSlug(t, ctx, "", ""); got != "" {
		t.Fatalf("empty inputs = %q, want empty", got)
	}
	if got := mustSlug(t, ctx, filepath.Join(tmp, "ignored"), "  custom-slug  "); got != "custom-slug" {
		t.Fatalf("explicit slug = %q, want custom-slug", got)
	}

	plainDir := filepath.Join(tmp, "plain-project")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := mustSlug(t, ctx, plainDir+string(filepath.Separator), ""); got != "plain-project" {
		t.Fatalf("plain dir slug = %q, want plain-project", got)
	}

	// Git repo with custom local folder name resolves from remote.origin.url.
	checkout := filepath.Join(tmp, "my-worktree-dir")
	if err := os.MkdirAll(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, checkout, "init")
	// Without origin remote -> falls back to directory basename.
	if got := mustSlug(t, ctx, checkout, ""); got != "my-worktree-dir" {
		t.Fatalf("git repo without remote = %q, want my-worktree-dir", got)
	}

	for _, remoteURL := range []string{
		"https://example.com/hive-controls/example-service.git",
		"git@example.com:hive-controls/example-service.git",
		"ssh://git@example.com:2222/hive-controls/example-service.git",
		"https://example.com/hive-controls/example-service/",
		"https://example.com/hive-controls/example-service.git/",
	} {
		_ = exec.Command("git", "-C", checkout, "remote", "remove", "origin").Run()
		cmd := exec.Command("git", "-C", checkout, "remote", "add", "origin", remoteURL)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git remote add %s: %v (%s)", remoteURL, err, string(out))
		}
		if got := mustSlug(t, ctx, checkout, ""); got != "example-service" {
			t.Fatalf("remote %q -> slug %q, want example-service", remoteURL, got)
		}
	}

	// Unsafe remote basename falls back cleanly to directory basename.
	_ = exec.Command("git", "-C", checkout, "remote", "remove", "origin").Run()
	if out, err := exec.Command("git", "-C", checkout, "remote", "add", "origin", "https://example.com/..").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}
	if got := mustSlug(t, ctx, checkout, ""); got != "my-worktree-dir" {
		t.Fatalf("unsafe remote basename -> slug %q, want my-worktree-dir", got)
	}

	// Unsafe explicit slugs and root paths without safe basenames return "".
	for _, badExplicit := range []string{".", "..", "a/b", `a\b`} {
		if got := mustSlug(t, ctx, plainDir, badExplicit); got != "" {
			t.Fatalf("ResolveProjectSlug(explicit=%q) = %q, want empty", badExplicit, got)
		}
	}
	for _, badRoot := range []string{"/..", "/"} {
		if got := mustSlug(t, ctx, badRoot, ""); got != "" {
			t.Fatalf("ResolveProjectSlug(root=%q) = %q, want empty", badRoot, got)
		}
	}
	nonGitDir := filepath.Join(tmp, "no-git")
	if err := os.MkdirAll(nonGitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(nonGitDir)
	if got := mustSlug(t, ctx, ".", ""); got != "" {
		t.Fatalf("ResolveProjectSlug(root=\".\") = %q, want empty", got)
	}
	if got := mustSlug(t, ctx, "..", ""); got != "" {
		t.Fatalf("ResolveProjectSlug(root=\"..\") = %q, want empty", got)
	}
}

// withoutGit makes `git` unfindable, the "git could not start" shape.
func withoutGit(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
}

func TestResolveProjectSlugRefusesFolderNameWhenGitCannotRunInsideARepo(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	checkout := filepath.Join(tmp, "my-worktree-dir")
	plain := filepath.Join(tmp, "plain-dir")
	for _, d := range []string{filepath.Join(checkout, ".git"), plain} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	withoutGit(t)

	got, err := repos.ResolveProjectSlug(ctx, checkout, "")
	if !errors.Is(err, repos.ErrGitUnanswered) || got != "" {
		t.Fatalf("repo with .git, git unavailable: slug %q, err %v; want empty slug and ErrGitUnanswered", got, err)
	}
	if got, err := repos.ResolveGitProjectSlug(ctx, checkout); !errors.Is(err, repos.ErrGitUnanswered) || got != "" {
		t.Fatalf("ResolveGitProjectSlug with .git, git unavailable: slug %q, err %v", got, err)
	}
	// No repository involved: the folder name is still the identity.
	if got, err := repos.ResolveProjectSlug(ctx, plain, ""); err != nil || got != "plain-dir" {
		t.Fatalf("plain dir, git unavailable: slug %q, err %v; want plain-dir, nil", got, err)
	}
	if got, err := repos.ResolveGitProjectSlug(ctx, plain); err != nil || got != "" {
		t.Fatalf("ResolveGitProjectSlug on plain dir: slug %q, err %v; want empty, nil", got, err)
	}
	// An explicit slug never asks git.
	if got, err := repos.ResolveProjectSlug(ctx, checkout, "chosen"); err != nil || got != "chosen" {
		t.Fatalf("explicit slug: %q, %v", got, err)
	}

	// The registry must not record a repository under a guessed identity.
	dataDir := filepath.Join(tmp, "data")
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: checkout}); !errors.Is(err, repos.ErrGitUnanswered) {
		t.Fatalf("Upsert with git unavailable: err %v, want ErrGitUnanswered", err)
	}
	reg, err := repos.Load(dataDir)
	if err != nil || len(reg.Repos) != 0 {
		t.Fatalf("registry after refused Upsert = %+v, %v; want empty", reg, err)
	}
}

func originRepo(t *testing.T, dir, origin string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init")
	runGit(t, dir, "remote", "add", "origin", origin)
}

// A repository git refuses (ownership) answers `config --get` with "unset" after falling back to
// global config; that must not read as "no origin". Both entry points must agree.
func TestResolveSlugTreatsARepositoryGitRefusesAsUnanswered(t *testing.T) {
	ctx := context.Background()
	checkout := filepath.Join(t.TempDir(), "worktree-dir")
	originRepo(t, checkout, "https://example.com/org/canon.git")
	if got := mustSlug(t, ctx, checkout, ""); got != "canon" {
		t.Fatalf("control: slug %q, want canon", got)
	}

	// Git must refuse the repository whatever this machine's git configuration trusts: hosted CI
	// images ship a system-wide safe.directory=*.
	emptyConfig := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(emptyConfig, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", emptyConfig)
	t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
	if got, err := repos.ResolveProjectSlug(ctx, checkout, ""); !errors.Is(err, repos.ErrGitUnanswered) || got != "" {
		t.Fatalf("ResolveProjectSlug in a refused repository: slug %q, err %v; want empty slug and ErrGitUnanswered", got, err)
	}
	if got, err := repos.ResolveGitProjectSlug(ctx, checkout); !errors.Is(err, repos.ErrGitUnanswered) || got != "" {
		t.Fatalf("ResolveGitProjectSlug in a refused repository: slug %q, err %v; want empty slug and ErrGitUnanswered", got, err)
	}
}

// An inherited GIT_DIR (as inside a git hook) must not make every directory take that repo's name.
func TestResolveSlugIgnoresInheritedRepositoryVariables(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	mine := filepath.Join(tmp, "mine")
	other := filepath.Join(tmp, "other")
	originRepo(t, mine, "https://example.com/org/canon.git")
	originRepo(t, other, "https://example.com/org/elsewhere.git")

	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)
	if got := mustSlug(t, ctx, mine, ""); got != "canon" {
		t.Fatalf("ResolveProjectSlug under inherited GIT_DIR = %q, want canon", got)
	}
	if got, err := repos.ResolveGitProjectSlug(ctx, mine); err != nil || got != "canon" {
		t.Fatalf("ResolveGitProjectSlug under inherited GIT_DIR = %q, %v; want canon", got, err)
	}
}

func TestRegistryLoadUpsertRemovePrune(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")

	// Missing repos.json returns empty Version 1 registry.
	reg, err := repos.Load(dataDir)
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if reg.Version != 1 || len(reg.Repos) != 0 {
		t.Fatalf("unexpected empty registry: %+v", reg)
	}

	// Empty dataDir fails closed.
	if _, err := repos.Load(" "); err == nil {
		t.Fatal("expected error for empty dataDir")
	}

	repoB := filepath.Join(tmp, "repo-beta")
	repoA := filepath.Join(tmp, "repo-alpha")
	for _, d := range []string{repoB, repoA} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, repoA, "init")
	runGit(t, repoA, "remote", "add", "origin", "https://github.com/hive-controls/alpha-canonical.git")

	// Upsert repoB first, then repoA; registry must sort deterministically by Root.
	reg, err = repos.Upsert(ctx, dataDir, repos.Entry{
		Root:       repoB,
		Projection: "local",
		PublicRepo: true,
	})
	if err != nil {
		t.Fatalf("Upsert repoB: %v", err)
	}
	if len(reg.Repos) != 1 || reg.Repos[0].Slug != "repo-beta" {
		t.Fatalf("unexpected repoB entry: %+v", reg.Repos)
	}
	if _, err := time.Parse(time.RFC3339, reg.Repos[0].UpdatedAt); err != nil {
		t.Fatalf("UpdatedAt %q is not RFC3339: %v", reg.Repos[0].UpdatedAt, err)
	}

	reg, err = repos.Upsert(ctx, dataDir, repos.Entry{
		Root:       repoA,
		Projection: "committed",
		UpdatedAt:  "2026-01-02T03:04:05Z",
	})
	if err != nil {
		t.Fatalf("Upsert repoA: %v", err)
	}
	if len(reg.Repos) != 2 {
		t.Fatalf("expected 2 repos, got %d", len(reg.Repos))
	}
	if reg.Repos[0].Root >= reg.Repos[1].Root {
		t.Fatalf("expected sorted by Root, got %+v", reg.Repos)
	}
	if reg.Repos[0].Slug != "alpha-canonical" || reg.Repos[0].UpdatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("unexpected repoA entry: %+v", reg.Repos[0])
	}

	// Verify 0600 file mode on repos.json.
	regPath := filepath.Join(dataDir, repos.RegistryFilename)
	info, err := os.Stat(regPath)
	if err != nil {
		t.Fatalf("stat repos.json: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("repos.json perm = %o, want 0600", info.Mode().Perm())
	}

	// Upsert same repo via symlink alias or trailing slash updates in place without duplicate.
	aliasA := filepath.Join(tmp, "alias-alpha")
	if err := os.Symlink(repoA, aliasA); err == nil {
		reg, err = repos.Upsert(ctx, dataDir, repos.Entry{
			Root:       aliasA + string(filepath.Separator),
			Slug:       "alpha-override",
			Projection: "local",
		})
		if err != nil {
			t.Fatalf("Upsert via symlink alias: %v", err)
		}
		if len(reg.Repos) != 2 || reg.Repos[0].Slug != "alpha-override" || reg.Repos[0].Projection != "local" {
			t.Fatalf("expected in-place update via canonical root, got %+v", reg.Repos)
		}
	}

	// Remove missing repo returns false, nil.
	removed, err := repos.Remove(dataDir, filepath.Join(tmp, "never-added"))
	if err != nil || removed {
		t.Fatalf("Remove non-existent = (%v, %v), want (false, nil)", removed, err)
	}

	// Delete repoB on disk and verify PruneMissing removes it cleanly.
	canonB, _ := filepath.EvalSymlinks(repoB)
	if canonB == "" {
		canonB = repoB
	}
	if err := os.RemoveAll(repoB); err != nil {
		t.Fatal(err)
	}
	pruned, err := repos.PruneMissing(dataDir)
	if err != nil {
		t.Fatalf("PruneMissing: %v", err)
	}
	if len(pruned) != 1 || filepath.Clean(pruned[0]) != filepath.Clean(canonB) {
		t.Fatalf("PruneMissing = %v, want [%s]", pruned, canonB)
	}
	prunedAgain, err := repos.PruneMissing(dataDir)
	if err != nil || len(prunedAgain) != 0 {
		t.Fatalf("second PruneMissing = (%v, %v), want (nil, nil)", prunedAgain, err)
	}

	// Delete repoA on disk and test Remove still matches canonical root.
	if err := os.RemoveAll(repoA); err != nil {
		t.Fatal(err)
	}
	removed, err = repos.Remove(dataDir, repoA)
	if err != nil || !removed {
		t.Fatalf("Remove deleted repoA = (%v, %v), want (true, nil)", removed, err)
	}
	finalReg, err := repos.Load(dataDir)
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	if !reflect.DeepEqual(finalReg.Repos, []repos.Entry{}) {
		t.Fatalf("expected empty Repos slice, got %+v", finalReg.Repos)
	}
}

func TestRegistryRejectsSymlinksAndInvalidInput(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Reject empty root, unsafe slugs, and invalid projection on Upsert.
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: "  "}); err == nil {
		t.Fatal("expected Upsert with empty Root to fail")
	}
	validRepo := filepath.Join(tmp, "valid-repo")
	if err := os.MkdirAll(validRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, badSlug := range []string{".", "..", "a/b", `a\b`} {
		if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: validRepo, Slug: badSlug}); err == nil {
			t.Fatalf("expected Upsert with unsafe Slug %q to fail", badSlug)
		}
	}
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: string(filepath.Separator)}); err == nil {
		t.Fatal("expected Upsert with root yielding empty Slug to fail")
	}
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: validRepo, Projection: "shared"}); err == nil {
		t.Fatal("expected Upsert with invalid Projection to fail")
	}

	// Reject malformed JSON, version 0, omitted version, and unsupported version.
	regPath := filepath.Join(dataDir, repos.RegistryFilename)
	for _, badReg := range []string{
		`{"version": 0, "repos": []}`,
		`{"repos": []}`,
		`{"version": 99, "repos": []}`,
	} {
		if err := os.WriteFile(regPath, []byte(badReg), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := repos.Load(dataDir); err == nil || !strings.Contains(err.Error(), "unsupported") {
			t.Fatalf("expected unsupported version error for %s, got %v", badReg, err)
		}
	}
	if err := os.WriteFile(regPath, []byte(`{not-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.Load(dataDir); err == nil {
		t.Fatal("expected parse error for malformed JSON")
	}

	// PruneMissing must prune an entry whose Root is a regular file on disk.
	_ = os.Remove(regPath)
	fileNotDir := filepath.Join(tmp, "regular-file")
	if err := os.WriteFile(fileNotDir, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: fileNotDir}); err != nil {
		t.Fatalf("Upsert regular file root: %v", err)
	}
	prunedFiles, err := repos.PruneMissing(dataDir)
	if err != nil || len(prunedFiles) != 1 {
		t.Fatalf("PruneMissing(regular file) = (%v, %v), want 1 pruned entry", prunedFiles, err)
	}

	// Reject symlinked repos.json (both outside root and inside dataDir).
	insideTarget := filepath.Join(dataDir, "target.json")
	if err := os.WriteFile(insideTarget, []byte(`{"version":1,"repos":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(regPath)
	if err := os.Symlink(insideTarget, regPath); err == nil {
		if _, err := repos.Load(dataDir); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection on Load (inside target), got %v", err)
		}
		if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: tmp}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection on Upsert (inside target), got %v", err)
		}
		if _, err := repos.Remove(dataDir, tmp); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection on Remove (inside target), got %v", err)
		}
		if _, err := repos.PruneMissing(dataDir); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection on PruneMissing (inside target), got %v", err)
		}
	}

	outside := filepath.Join(tmp, "outside.json")
	if err := os.WriteFile(outside, []byte(`{"version":1,"repos":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(regPath)
	if err := os.Symlink(outside, regPath); err == nil {
		if _, err := repos.Load(dataDir); err == nil || (!strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "escapes root")) {
			t.Fatalf("expected symlink/escape rejection on Load (outside target), got %v", err)
		}
	}

	// Reject symlinked dataDir.
	linkDir := filepath.Join(tmp, "data-link")
	if err := os.Symlink(dataDir, linkDir); err == nil {
		if _, err := repos.Load(linkDir); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink rejection on symlinked dataDir, got %v", err)
		}
	}
}

func TestReposDenylistClean(t *testing.T) {
	findings, err := denylist.ScanDir(".", denylist.Options{StrictCredentials: true})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected denylist findings: %+v", findings)
	}
}
