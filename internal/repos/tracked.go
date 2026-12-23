package repos

import (
	"context"
	"strings"
)

// TrackedFiles lists the paths git tracks (its index) under dir, as slash paths relative to dir.
// It returns (nil, nil) when no .git exists at or above dir: there is no repository, so git can
// publish nothing from it. Inside a repository, a git that fails or does not answer yields an
// error (wrapping ErrGitUnanswered), never an empty list, so a caller can fail closed.
func TrackedFiles(ctx context.Context, dir string) ([]string, error) {
	return trackedFiles(ctx, newExecGit(gitTimeout), dir)
}

func trackedFiles(ctx context.Context, git gitFunc, dir string) ([]string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := git(ctx, trimmed, "ls-files", "--cached", "-z")
	if err != nil {
		return nil, unansweredGit(trimmed, "list tracked files", err)
	}
	var files []string
	for _, p := range strings.Split(out, "\x00") {
		if p != "" {
			files = append(files, p)
		}
	}
	return files, nil
}
