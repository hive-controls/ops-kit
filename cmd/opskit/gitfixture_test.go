package main

import (
	"os"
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
