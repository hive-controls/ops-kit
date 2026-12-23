// Package repos provides canonical repository slug resolution and the machine-local
// enrolled repository registry (<data-dir>/repos.json).
package repos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// RegistryFilename is the machine-local repository registry filename stored under dataDir.
const RegistryFilename = "repos.json"

// Registry records enrolled repositories known on the local machine.
type Registry struct {
	Version int     `json:"version"`
	Repos   []Entry `json:"repos"`
}

// Entry describes one enrolled repository tracked in repos.json.
type Entry struct {
	Root       string `json:"root"`
	Slug       string `json:"slug"`
	Projection string `json:"projection,omitempty"`
	PublicRepo bool   `json:"public_repo,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

// IsSafeSlug reports whether s is a safe single-segment repository slug without traversal or path separators.
func IsSafeSlug(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// ErrGitUnanswered marks a failure to learn a repository's identity because git did not answer:
// it timed out, was killed, could not start, or refused (ownership, a broken .git) inside a
// repository. It is distinct from git answering "this has no origin" (folder-name fallback): an
// unanswered question never becomes a different identity.
var ErrGitUnanswered = errors.New("git did not answer")

// gitTimeout bounds one identity lookup. Running out of it is an error, not a fallback, so it leaves
// room for a loaded machine (process start alone can pass 2 s there); callers with less time pass a
// context with their own deadline.
const gitTimeout = 5 * time.Second

// gitRepoEnvKeys are the variables that point git at one specific repository. They are stripped
// for identity lookups: with GIT_DIR set elsewhere, every directory would take that repo's name.
var gitRepoEnvKeys = []string{
	"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
	"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "GIT_CEILING_DIRECTORIES",
}

// gitFunc runs git for dir and returns its stdout. A git that ran and exited non-zero yields an
// *exec.ExitError; a git that timed out or was cancelled yields an error wrapping ErrGitUnanswered.
type gitFunc func(ctx context.Context, dir string, args ...string) (string, error)

// ResolveProjectSlug derives a canonical slug without sourcing or executing any repo script.
// Precedence: explicit trimmed -> git remote.origin.url normalized basename stripping .git -> filepath.Base(repoRoot).
// Rejects unsafe slugs (".", "..", or containing "/" or "\"), returning "" and a nil error when no safe slug exists.
// The folder-name fallback applies only when git answered that there is no origin (or no repository at all).
// When git did not answer, the error wraps ErrGitUnanswered and the slug is "": callers must not
// substitute another identity, since the slug decides where bus messages, memory and overlay content belong.
func ResolveProjectSlug(ctx context.Context, repoRoot, explicit string) (string, error) {
	return resolveProjectSlug(ctx, newExecGit(gitTimeout), repoRoot, explicit)
}

func resolveProjectSlug(ctx context.Context, git gitFunc, repoRoot, explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		if IsSafeSlug(s) {
			return s, nil
		}
		return "", nil
	}
	trimmedRoot := strings.TrimSpace(repoRoot)
	if trimmedRoot == "" {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	out, err := git(ctx, trimmedRoot, "config", "--get", "remote.origin.url")
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		if base, ok := originBase(out); ok {
			return base, nil
		}
	case errors.As(err, &exitErr) && exitErr.ExitCode() == 1:
		// "Unset" is only an answer if git accepted the repository: one it refuses (ownership) is
		// skipped and the lookup falls through to global config, which also exits 1.
		if hasGitDirAbove(trimmedRoot) {
			if _, verr := git(ctx, trimmedRoot, "rev-parse", "--git-dir"); verr != nil {
				return "", unansweredGit(trimmedRoot, "verify the repository", verr)
			}
		}
	default:
		if uerr := unansweredGit(trimmedRoot, "read remote.origin.url", err); uerr != nil {
			return "", uerr
		}
	}
	if base := filepath.Base(filepath.Clean(trimmedRoot)); IsSafeSlug(base) {
		return base, nil
	}
	return "", nil
}

// originBase returns the safe repository name an origin URL ends in.
func originBase(url string) (string, bool) {
	trimmed := strings.TrimSpace(url)
	if trimmed == "" {
		return "", false
	}
	trimmed = strings.ReplaceAll(trimmed, `\`, "/")
	trimmed = strings.ReplaceAll(trimmed, ":", "/")
	trimmed = strings.TrimRight(trimmed, "/")
	trimmed = strings.TrimSuffix(trimmed, ".git")
	trimmed = strings.TrimRight(trimmed, "/")
	base := path.Base(trimmed)
	return base, IsSafeSlug(base)
}

// ResolveGitProjectSlug derives a canonical slug only when dir resides inside a Git worktree,
// avoiding leaking unrelated non-repo directory basenames (such as $HOME or /). It returns "" and a
// nil error outside a worktree, and an ErrGitUnanswered error when git did not answer.
func ResolveGitProjectSlug(ctx context.Context, dir string) (string, error) {
	return resolveGitProjectSlug(ctx, newExecGit(gitTimeout), dir)
}

func resolveGitProjectSlug(ctx context.Context, git gitFunc, dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	topLevel, err := git(ctx, trimmed, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", unansweredGit(trimmed, "find the repository root", err)
	}
	root := strings.TrimSpace(topLevel)
	if root == "" {
		return "", nil
	}
	return resolveProjectSlug(ctx, git, root, "")
}

// unansweredGit turns a failed git call into an ErrGitUnanswered error, or nil when git simply
// has nothing to say: it failed where no .git exists above dir, so there is no repository.
func unansweredGit(dir, what string, err error) error {
	if !errors.Is(err, ErrGitUnanswered) && !hasGitDirAbove(dir) {
		return nil
	}
	reason := err.Error()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		reason = fmt.Sprintf("git exited %d: %s", exitErr.ExitCode(), strings.TrimSpace(string(exitErr.Stderr)))
	}
	if len(reason) > 800 {
		reason = reason[:800] + "..."
	}
	if errors.Is(err, ErrGitUnanswered) {
		return fmt.Errorf("%s in %s: %w", what, dir, err)
	}
	return fmt.Errorf("%s in %s: %w: %s", what, dir, ErrGitUnanswered, reason)
}

// hasGitDirAbove reports whether dir or an ancestor holds a .git entry (directory or worktree file).
func hasGitDirAbove(dir string) bool {
	cur, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func newExecGit(timeout time.Duration) gitFunc {
	return newExecGitInput(timeout, "")
}

// newExecGitInput is newExecGit with stdin fed to git.
func newExecGitInput(timeout time.Duration, stdin string) gitFunc {
	return func(ctx context.Context, dir string, args ...string) (string, error) {
		subCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(subCtx, "git", append([]string{"-C", dir}, args...)...)
		cmd.WaitDelay = 500 * time.Millisecond
		cmd.Env = envclean.Sanitize(os.Environ(), gitRepoEnvKeys)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.Output()
		if subCtx.Err() != nil {
			// A killed git can report an ordinary exit status (1 on Windows), so the deadline is
			// checked before the exit code is trusted.
			return "", fmt.Errorf("%w: %s", ErrGitUnanswered, describeGitStop(subCtx.Err(), timeout))
		}
		if err != nil {
			// The output stays with the error: `git check-ignore` answers with exit status 1.
			return string(out), err
		}
		return string(out), nil
	}
}

func describeGitStop(err error, timeout time.Duration) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("no answer within %s", timeout)
	}
	return "cancelled before git answered"
}

// Load reads <dataDir>/repos.json, returning an empty Version 1 Registry if absent.
func Load(dataDir string) (Registry, error) {
	_, _, reg, err := loadRegistrySnapshot(dataDir, false)
	return reg, err
}

// Upsert canonicalizes entry.Root, fills Slug via ResolveProjectSlug if empty,
// sets UTC RFC3339 UpdatedAt if empty, sorts deterministically by Root, and
// writes <dataDir>/repos.json atomically with mode 0600 and CAS validation.
func Upsert(ctx context.Context, dataDir string, entry Entry) (Registry, error) {
	regPath, snap, reg, err := loadRegistrySnapshot(dataDir, true)
	if err != nil {
		return Registry{}, err
	}
	canonRoot, err := canonicalRepoRoot(entry.Root)
	if err != nil {
		return Registry{}, fmt.Errorf("upsert repo: %w", err)
	}
	entry.Root = canonRoot
	entry.Slug = strings.TrimSpace(entry.Slug)
	if entry.Slug == "" {
		slug, serr := ResolveProjectSlug(ctx, canonRoot, "")
		if serr != nil {
			return Registry{}, fmt.Errorf("upsert repo: %w", serr)
		}
		entry.Slug = slug
	}
	if !IsSafeSlug(entry.Slug) {
		return Registry{}, fmt.Errorf("upsert repo: invalid slug %q", entry.Slug)
	}
	entry.Projection = strings.TrimSpace(entry.Projection)
	switch entry.Projection {
	case "", "local", "committed":
	default:
		return Registry{}, fmt.Errorf("upsert repo: invalid projection %q", entry.Projection)
	}
	entry.UpdatedAt = strings.TrimSpace(entry.UpdatedAt)
	if entry.UpdatedAt == "" {
		entry.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	replaced := false
	for i := range reg.Repos {
		existingRoot, rerr := canonicalRepoRoot(reg.Repos[i].Root)
		if rerr != nil {
			existingRoot = reg.Repos[i].Root
		}
		if existingRoot == canonRoot {
			reg.Repos[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		reg.Repos = append(reg.Repos, entry)
	}

	if err := saveRegistry(regPath, snap, &reg); err != nil {
		return Registry{}, err
	}
	return reg, nil
}

// Remove deletes the entry matching repoRoot from <dataDir>/repos.json,
// returning true if an entry was removed.
func Remove(dataDir, repoRoot string) (bool, error) {
	regPath, snap, reg, err := loadRegistrySnapshot(dataDir, false)
	if err != nil {
		return false, err
	}
	if !snap.Exists || len(reg.Repos) == 0 {
		return false, nil
	}
	targetRoot, err := canonicalRepoRoot(repoRoot)
	if err != nil {
		return false, fmt.Errorf("remove repo: %w", err)
	}

	kept := make([]Entry, 0, len(reg.Repos))
	removed := false
	for _, e := range reg.Repos {
		existingRoot, rerr := canonicalRepoRoot(e.Root)
		if rerr != nil {
			existingRoot = e.Root
		}
		if existingRoot == targetRoot {
			removed = true
			continue
		}
		kept = append(kept, e)
	}
	if !removed {
		return false, nil
	}
	reg.Repos = kept
	if err := saveRegistry(regPath, snap, &reg); err != nil {
		return false, err
	}
	return true, nil
}

// PruneMissing removes entries whose Root directory no longer exists on disk,
// returning the pruned Root paths in deterministic sorted order.
func PruneMissing(dataDir string) ([]string, error) {
	regPath, snap, reg, err := loadRegistrySnapshot(dataDir, false)
	if err != nil {
		return nil, err
	}
	if !snap.Exists || len(reg.Repos) == 0 {
		return nil, nil
	}

	kept := make([]Entry, 0, len(reg.Repos))
	var pruned []string
	for _, e := range reg.Repos {
		info, statErr := os.Stat(e.Root)
		if statErr == nil && info.IsDir() {
			kept = append(kept, e)
			continue
		}
		if errors.Is(statErr, os.ErrNotExist) || (statErr == nil && !info.IsDir()) {
			pruned = append(pruned, e.Root)
			continue
		}
		return nil, fmt.Errorf("stat repo %s: %w", e.Root, statErr)
	}
	if len(pruned) == 0 {
		return nil, nil
	}
	sort.Strings(pruned)
	reg.Repos = kept
	if err := saveRegistry(regPath, snap, &reg); err != nil {
		return nil, err
	}
	return pruned, nil
}

func canonicalRepoRoot(repoRoot string) (string, error) {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return "", fmt.Errorf("repo root must not be empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve repo root %q: %w", repoRoot, err)
	}
	if resolved, err := paths.EvalExistingPrefix(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

func registryPathAndCheck(dataDir string, createDir bool) (string, bool, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return "", false, fmt.Errorf("repos registry: dataDir must not be empty")
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return "", false, fmt.Errorf("repos registry: resolve dataDir %q: %w", dataDir, err)
	}
	if info, statErr := os.Lstat(absDir); statErr != nil {
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", false, fmt.Errorf("repos registry: stat %s: %w", absDir, statErr)
		}
		if !createDir {
			return filepath.Join(absDir, RegistryFilename), false, nil
		}
		if mkErr := os.MkdirAll(absDir, 0o755); mkErr != nil {
			return "", false, fmt.Errorf("repos registry: mkdir %s: %w", absDir, mkErr)
		}
	} else if info.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("repos registry: refusing symlink dataDir %s", absDir)
	} else if !info.IsDir() {
		return "", false, fmt.Errorf("repos registry: dataDir %s is not a directory", absDir)
	}
	regPath := filepath.Join(absDir, RegistryFilename)
	if err := paths.RejectSymlinks(absDir, regPath); err != nil {
		return "", false, fmt.Errorf("repos registry %s: %w", regPath, err)
	}
	return regPath, true, nil
}

func loadRegistrySnapshot(dataDir string, createDir bool) (string, atomicfile.Snapshot, Registry, error) {
	regPath, dirExists, err := registryPathAndCheck(dataDir, createDir)
	if err != nil {
		return "", atomicfile.Snapshot{}, Registry{}, err
	}
	reg := Registry{
		Version: 1,
		Repos:   []Entry{},
	}
	if !dirExists {
		return regPath, atomicfile.Snapshot{Path: regPath}, reg, nil
	}
	snap, err := atomicfile.ReadSnapshot(regPath)
	if err != nil {
		return "", atomicfile.Snapshot{}, Registry{}, fmt.Errorf("read %s: %w", regPath, err)
	}
	if !snap.Exists || len(strings.TrimSpace(string(snap.Bytes))) == 0 {
		return regPath, snap, reg, nil
	}
	var parsed Registry
	if err := json.Unmarshal(snap.Bytes, &parsed); err != nil {
		return "", atomicfile.Snapshot{}, Registry{}, fmt.Errorf("parse %s: %w", regPath, err)
	}
	if parsed.Version != 1 {
		return "", atomicfile.Snapshot{}, Registry{}, fmt.Errorf("unsupported repos registry version %d in %s", parsed.Version, regPath)
	}
	if parsed.Repos == nil {
		parsed.Repos = []Entry{}
	}
	return regPath, snap, parsed, nil
}

func saveRegistry(regPath string, snap atomicfile.Snapshot, reg *Registry) error {
	reg.Version = 1
	if reg.Repos == nil {
		reg.Repos = []Entry{}
	}
	sort.Slice(reg.Repos, func(i, j int) bool {
		return reg.Repos[i].Root < reg.Repos[j].Root
	})
	out, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", regPath, err)
	}
	out = append(out, '\n')
	if err := atomicfile.WriteAtomic(regPath, out, 0o600, atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
	}); err != nil {
		return fmt.Errorf("write %s: %w", regPath, err)
	}
	return nil
}
