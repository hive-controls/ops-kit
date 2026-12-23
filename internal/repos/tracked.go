package repos

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// ErrNoRepository marks a folder with no .git at or above it: git has no index there yet, and
// nothing keeps a file out of the repository it may become.
var ErrNoRepository = errors.New("not a git repository")

// ErrGitRefused marks a git that ran and exited non-zero inside a repository (an unsafe owner, a
// broken index). Errors wrapping it wrap ErrGitUnanswered too.
var ErrGitRefused = errors.New("git refused this folder")

// TrackedFiles lists the paths git tracks (its index) under dir, as slash paths relative to dir.
// With no .git at or above dir it returns ErrNoRepository. Inside a repository, a git that fails or
// does not answer yields an error wrapping ErrGitUnanswered (and ErrGitRefused when git exited
// non-zero), never an empty list, so a caller can fail closed.
func TrackedFiles(ctx context.Context, dir string) ([]string, error) {
	return trackedFiles(ctx, newExecGit(gitTimeout), dir)
}

func trackedFiles(ctx context.Context, git gitFunc, dir string) ([]string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, ErrNoRepository
	}
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := git(ctx, trimmed, "ls-files", "--cached", "-z")
	if err != nil {
		wrapped := unansweredGit(trimmed, "list tracked files", err)
		if wrapped == nil {
			return nil, ErrNoRepository
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("%w: %w", ErrGitRefused, wrapped)
		}
		return nil, wrapped
	}
	var files []string
	for _, p := range strings.Split(out, "\x00") {
		if p != "" {
			files = append(files, p)
		}
	}
	return files, nil
}
