package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// gitInfoDir turns repoDir/.git into the minimal repository git accepts (HEAD, objects/, refs/)
// and returns its info/ directory: an empty .git is a broken repository whose identity git
// cannot tell, which is an error, not a folder name.
func gitInfoDir(t *testing.T, repoDir string) string {
	t.Helper()
	gitDir := filepath.Join(repoDir, ".git")
	for _, d := range []string{gitDir, filepath.Join(gitDir, "objects"), filepath.Join(gitDir, "refs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(gitDir, "info")
}

// scanFixtureRepo makes repoDir a real git repository (git init) holding one clean tracked file,
// for doctor tests that must not scan the live working tree of this repository.
func scanFixtureRepo(t *testing.T, repoDir string) {
	t.Helper()
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# fixture\n\nNothing private here.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "README.md"}} {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}
