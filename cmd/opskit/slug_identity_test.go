package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// slugGitFixture is a repository (real .git, remote origin "canonical-svc") plus an overlay, with
// the folder name deliberately different from the remote name so a wrong identity is visible.
type slugGitFixture struct {
	repo    string
	overlay string
}

func newSlugGitFixture(t *testing.T) slugGitFixture {
	t.Helper()
	tmp := t.TempDir()
	_, cfgDir, _ := isolateEnv(t, tmp)
	repo := filepath.Join(tmp, "worktree-dir")
	overlayDir := filepath.Join(tmp, "fleet-primary")
	for _, d := range []string{repo, overlayDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init"},
		{"remote", "add", "origin", "https://github.com/example/canonical-svc.git"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	profile := "version: 1\nharnesses:\n  claude:\n    enabled: true\noverlays:\n  - name: primary\n    path: " + overlayDir + "\n    enabled: true\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	return slugGitFixture{repo: repo, overlay: overlayDir}
}

// gitCannotStart removes git from PATH, the "could not start while a .git exists" shape.
func gitCannotStart(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
}

// gitNeverAnswersOriginQuery puts a git first on PATH that hangs on `config --get remote.origin.url`
// (the query that names a repository) and passes everything else to the real git: a git starved on
// a busy machine, made deterministic by never answering at all instead of answering slowly.
func gitNeverAnswersOriginQuery(t *testing.T) {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git not found: %v", err)
	}
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		// Only cmd built-ins: the hermetic test PATH has no System32 tools. Args are -C <dir> config --get <key>.
		script := "@echo off\r\nif \"%~5\"==\"remote.origin.url\" goto hang\r\n\"" + realGit + "\" %*\r\nexit /b %errorlevel%\r\n:hang\r\ngoto hang\r\n"
		if err := os.WriteFile(filepath.Join(dir, "git.bat"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		// Only shell built-ins: the hermetic test PATH holds git, go, bash and sh and nothing else.
		script := "#!/bin/sh\ncase \"$*\" in *remote.origin.url*) while :; do :; done;; esac\nexec '" + realGit + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func requireNoOverlayRepoContent(t *testing.T, overlayDir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(overlayDir, "repos")); !os.IsNotExist(err) {
		entries, _ := os.ReadDir(filepath.Join(overlayDir, "repos"))
		t.Fatalf("overlay repos/ must not be created when the repository cannot be identified (err=%v, entries=%v)", err, entries)
	}
}

func TestLocalAddFleetRefusesWhenGitDoesNotAnswerForOrigin(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: local add refuses when git does not answer for origin (waits for the git timeout)")
	}
	fx := newSlugGitFixture(t)
	gitNeverAnswersOriginQuery(t)

	var out, errBuf bytes.Buffer
	code := run([]string{"local", "add", "rule", "fleet-rule", "--fleet", "--repo", fx.repo, "--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("local add --fleet with a git that never answers: code=%d, want 1; stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "git did not answer") || !strings.Contains(errBuf.String(), "nothing was written") {
		t.Fatalf("stderr should say git did not answer and nothing was written, got %q", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "no answer within") {
		t.Fatalf("the failure must be the timeout of a git that never answered, got %q", errBuf.String())
	}
	requireNoOverlayRepoContent(t, fx.overlay)
}

func TestLocalAddFleetRefusesWhenGitCannotStartInsideARepo(t *testing.T) {
	fx := newSlugGitFixture(t)
	gitCannotStart(t)

	var out, errBuf bytes.Buffer
	code := run([]string{"local", "add", "rule", "fleet-rule", "--fleet", "--repo", fx.repo, "--json"}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "git did not answer") {
		t.Fatalf("local add --fleet without git: code=%d stderr=%q, want exit 1 naming git", code, errBuf.String())
	}
	requireNoOverlayRepoContent(t, fx.overlay)
}

func TestEnrollWritesNothingWhenGitCannotIdentifyTheRepo(t *testing.T) {
	fx := newSlugGitFixture(t)
	if err := os.Remove(filepath.Join(fx.repo, ".opskit.yaml")); err != nil {
		t.Fatal(err)
	}
	gitCannotStart(t)

	var out, errBuf bytes.Buffer
	code := run([]string{"enroll", "--repo", fx.repo}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "git did not answer") {
		t.Fatalf("enroll without git: code=%d stderr=%q, want exit 1 naming git", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(fx.repo, ".opskit.yaml")); !os.IsNotExist(err) {
		t.Fatalf("enroll must not leave a half-enrolled repo behind (stat err=%v)", err)
	}
}

func TestSyncRepoFailsWhenGitCannotIdentifyTheRepo(t *testing.T) {
	fx := newSlugGitFixture(t)
	gitCannotStart(t)

	var out, errBuf bytes.Buffer
	code := run([]string{"sync", "--repo-only", "--repo", fx.repo}, &out, &errBuf)
	if code == 0 || !strings.Contains(errBuf.String(), "git did not answer") {
		t.Fatalf("sync without git: code=%d stderr=%q, want a failure naming git", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(fx.repo, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatalf("sync wrote repo content although the repository could not be identified (stat err=%v)", err)
	}
}

func TestBusDefaultProjectFailsWhenGitDoesNotAnswer(t *testing.T) {
	fx := newSlugGitFixture(t)
	gitCannotStart(t)
	env := func(string) (string, bool) { return "", false }
	getwd := func() (string, error) { return fx.repo, nil }

	if slug, err := resolveBusDefaultProject(context.Background(), "", "", env, getwd); err == nil || slug != "" {
		t.Fatalf("cwd default: slug %q, err %v; want an error and no slug", slug, err)
	}
	if slug, err := resolveBusDefaultProject(context.Background(), "", fx.repo, env, getwd); err == nil || slug != "" {
		t.Fatalf("--repo default: slug %q, err %v; want an error and no slug", slug, err)
	}
	if slug, err := resolveBusDefaultProject(context.Background(), "explicit", "", env, getwd); err != nil || slug != "explicit" {
		t.Fatalf("explicit slug must not need git: %q, %v", slug, err)
	}
}
