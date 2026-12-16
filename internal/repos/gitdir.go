package repos

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveGitDir resolves repoRoot's per-worktree .git directory in pure Go
// (supporting both normal directories and worktree .git "gitdir: ..." pointer files).
// Returns ("", false, nil) when repoRoot has no .git entry.
func ResolveGitDir(repoRoot string) (string, bool, error) {
	dotGit := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("stat %s: %w", dotGit, err)
	}
	if info.IsDir() {
		return dotGit, true, nil
	}

	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return "", false, fmt.Errorf("read %s: %w", dotGit, err)
	}
	var gitDir string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "gitdir:") {
			gitDir = strings.TrimSpace(trimmed[len("gitdir:"):])
			break
		}
	}
	if gitDir == "" {
		return "", false, fmt.Errorf("invalid .git file %s: missing gitdir directive", dotGit)
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Clean(filepath.Join(repoRoot, gitDir))
	}
	return gitDir, true, nil
}

// ResolveGitCommonDir resolves the shared common git directory for repoRoot in pure Go.
// For linked worktrees (where <gitDir>/commondir exists), it resolves the main repository's .git
// directory so shared git state (info/exclude, hooks, trust keys) spans all worktrees uniformly.
func ResolveGitCommonDir(repoRoot string) (string, bool, error) {
	gitDir, ok, err := ResolveGitDir(repoRoot)
	if !ok || err != nil {
		return "", ok, err
	}
	commonFile := filepath.Join(gitDir, "commondir")
	if commonRaw, err := os.ReadFile(commonFile); err == nil {
		commonVal := strings.TrimSpace(strings.ReplaceAll(string(commonRaw), "\r\n", "\n"))
		if idx := strings.IndexByte(commonVal, '\n'); idx >= 0 {
			commonVal = strings.TrimSpace(commonVal[:idx])
		}
		if commonVal != "" {
			if !filepath.IsAbs(commonVal) {
				commonVal = filepath.Clean(filepath.Join(gitDir, commonVal))
			}
			return commonVal, true, nil
		}
	}
	return gitDir, true, nil
}
