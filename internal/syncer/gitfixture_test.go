package syncer_test

import (
	"os"
	"path/filepath"
	"testing"
)

// writeGitSkeleton makes gitDir the minimal repository git accepts (HEAD, objects/, refs/), so the
// identity lookup in a fixture gets an answer: an empty .git directory is a broken repository.
func writeGitSkeleton(t *testing.T, gitDir string) {
	t.Helper()
	for _, d := range []string{gitDir, filepath.Join(gitDir, "objects"), filepath.Join(gitDir, "refs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// gitInfoDir turns repoDir/.git into a minimal repository and returns its info/ directory.
func gitInfoDir(t *testing.T, repoDir string) string {
	t.Helper()
	writeGitSkeleton(t, filepath.Join(repoDir, ".git"))
	return filepath.Join(repoDir, ".git", "info")
}
