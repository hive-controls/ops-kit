package repos

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ErrNoRepository marks a folder with no .git at or above it: git has no index there yet, and
// nothing keeps a file out of the repository it may become.
var ErrNoRepository = errors.New("not a git repository")

// ErrGitRefused marks a git that ran and exited non-zero inside a repository (an unsafe owner, a
// broken index). Errors wrapping it wrap ErrGitUnanswered too.
var ErrGitRefused = errors.New("git refused this folder")

// IndexEntry is one path in git's index, as a slash path relative to the folder git ran in.
type IndexEntry struct {
	Path string
	// Hidden: the entry is marked skip-worktree or assume-unchanged, so git does not compare the
	// file on disk with what it would publish.
	Hidden bool
}

// IgnoreMatch is git's answer for one path: the rule that decides whether it is ignored, or no
// rule at all (Source empty). Source is the file holding the rule as git names it: relative to
// the repository for its own files, absolute for a file outside it.
type IgnoreMatch struct {
	Source  string
	Line    int
	Pattern string
}

// Ignored reports a positive rule: git keeps the path out.
func (m IgnoreMatch) Ignored() bool { return m.Source != "" && !strings.HasPrefix(m.Pattern, "!") }

// Negated reports a negation (`!pattern`): the deciding rule says the path is not ignored.
func (m IgnoreMatch) Negated() bool { return m.Source != "" && strings.HasPrefix(m.Pattern, "!") }

// Git is the one way the public-repository guard asks git about a repository: what its index
// holds, and which rule decides whether a path is ignored. Each method is one git process.
type Git interface {
	Index(ctx context.Context, dir string) ([]IndexEntry, error)
	CheckIgnore(ctx context.Context, dir string, rels []string) (map[string]IgnoreMatch, error)
}

// NewGit is the Git that runs git itself, each call bounded by timeout.
func NewGit(timeout time.Duration) Git { return execGit{timeout: timeout} }

// DefaultGit is NewGit with the bound every opskit git lookup uses.
func DefaultGit() Git { return NewGit(gitTimeout) }

type execGit struct{ timeout time.Duration }

// Index lists git's index under dir. With no .git at or above dir it returns ErrNoRepository.
// Inside a repository, a git that fails or does not answer yields an error wrapping
// ErrGitUnanswered (and ErrGitRefused when git exited non-zero), never an empty list, so a caller
// can fail closed.
func (g execGit) Index(ctx context.Context, dir string) ([]IndexEntry, error) {
	return indexEntries(ctx, newExecGit(g.timeout), dir)
}

// CheckIgnore asks git, in one `git check-ignore --stdin`, which rule decides each of rels (slash
// paths relative to dir). Every path gets an answer or the call is an error.
func (g execGit) CheckIgnore(ctx context.Context, dir string, rels []string) (map[string]IgnoreMatch, error) {
	if len(rels) == 0 {
		return map[string]IgnoreMatch{}, nil
	}
	return checkIgnore(ctx, newExecGitInput(g.timeout, strings.Join(rels, "\x00")+"\x00"), dir, rels)
}

func indexEntries(ctx context.Context, git gitFunc, dir string) ([]IndexEntry, error) {
	out, err := runIndexGit(ctx, git, dir, "list tracked files", "ls-files", "--cached", "-v", "-z")
	if err != nil {
		return nil, err
	}
	var entries []IndexEntry
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		tag, p, ok := strings.Cut(rec, " ")
		if !ok || len(tag) != 1 || p == "" {
			return nil, fmt.Errorf("list tracked files in %s: %w: unexpected record %q", dir, ErrGitUnanswered, rec)
		}
		r := rune(tag[0])
		entries = append(entries, IndexEntry{Path: p, Hidden: r == 'S' || unicode.IsLower(r)})
	}
	return entries, nil
}

func checkIgnore(ctx context.Context, git gitFunc, dir string, rels []string) (map[string]IgnoreMatch, error) {
	out, err := runIndexGit(ctx, git, dir, "check ignore rules", "check-ignore", "-v", "-n", "-z", "--stdin")
	if err != nil {
		return nil, err
	}
	fields := strings.Split(out, "\x00")
	if len(fields) > 0 && fields[len(fields)-1] == "" {
		fields = fields[:len(fields)-1]
	}
	if len(fields)%4 != 0 {
		return nil, fmt.Errorf("check ignore rules in %s: %w: %d fields", dir, ErrGitUnanswered, len(fields))
	}
	got := make(map[string]IgnoreMatch, len(rels))
	for i := 0; i < len(fields); i += 4 {
		m := IgnoreMatch{Source: fields[i], Pattern: fields[i+2]}
		if m.Source != "" {
			n, err := strconv.Atoi(fields[i+1])
			if err != nil {
				return nil, fmt.Errorf("check ignore rules in %s: %w: line %q", dir, ErrGitUnanswered, fields[i+1])
			}
			m.Line = n
		}
		got[fields[i+3]] = m
	}
	for _, r := range rels {
		if _, ok := got[r]; !ok {
			return nil, fmt.Errorf("check ignore rules in %s: %w: no answer for a path", dir, ErrGitUnanswered)
		}
	}
	return got, nil
}

// runIndexGit runs one git question about dir's repository. `git check-ignore` exits 1 when no
// path is ignored: that is an answer, so its output is kept.
func runIndexGit(ctx context.Context, git gitFunc, dir, what string, args ...string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", ErrNoRepository
	}
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := git(ctx, trimmed, args...)
	if err == nil {
		return out, nil
	}
	var exitErr *exec.ExitError
	if args[0] == "check-ignore" && errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return out, nil
	}
	wrapped := unansweredGit(trimmed, what, err)
	if wrapped == nil {
		return "", ErrNoRepository
	}
	if errors.As(err, &exitErr) {
		return "", fmt.Errorf("%w: %w", ErrGitRefused, wrapped)
	}
	return "", wrapped
}
