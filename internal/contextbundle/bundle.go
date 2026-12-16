// Package contextbundle assembles deterministic session orientation bundles
// for opskit context CLI and ops_context MCP parity without repo-script sourcing.
package contextbundle

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/fleetindex"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/store"
)

// CommitSummary records one recent git commit header.
type CommitSummary struct {
	Hash        string `json:"hash"`
	Subject     string `json:"subject"`
	CommittedAt string `json:"committed_at,omitempty"`
}

// DefaultFleetReadTimeout bounds Cockpit fleet reads during orientation and inbox sync
// so unreachable Cockpit endpoints fall back cleanly to local SQLite.
const DefaultFleetReadTimeout = 2 * time.Second

// Options configures ContextBundle generation.
type Options struct {
	Version           string
	Commit            string
	CLISHA256         string
	CLISHA256Func     func() string
	CLIExecutablePath string
	LookPath          func(string) (string, error)
	RepoRoot          string
	Mode              string // "delta" (default) or "full"
	CommitLimit       int
	ProjectSlug       string
	FleetTimeout      time.Duration // defaults to DefaultFleetReadTimeout (2s)
	Resolver          paths.Resolver
	Memory            *store.MemoryStore
	Messages          *store.MessageStore
	Cockpit           *cockpit.Client
}

// Bundle holds structured orientation state returned by opskit context and ops_context.
type Bundle struct {
	Version          string                  `json:"version"`
	GeneratedAt      string                  `json:"generated_at"`
	Mode             string                  `json:"mode"`
	RepoRoot         string                  `json:"repo_root,omitempty"`
	ProjectSlug      string                  `json:"project_slug,omitempty"`
	Profile          string                  `json:"profile,omitempty"`
	PublicRepo       bool                    `json:"public_repo,omitempty"`
	Packs            []string                `json:"packs,omitempty"`
	GitBranch        string                  `json:"git_branch,omitempty"`
	GitDirty         bool                    `json:"git_dirty"`
	RecentCommits    []CommitSummary         `json:"recent_commits,omitempty"`
	LatestCheckpoint *store.Checkpoint       `json:"latest_checkpoint,omitempty"`
	ActiveThreads    []store.Thread          `json:"active_threads,omitempty"`
	TopMemories      []store.EntryIndex      `json:"top_memories,omitempty"`
	UnreadMessages   []store.MessageHeader   `json:"unread_messages,omitempty"`
	FleetIndex       *cockpitapi.FleetIndex  `json:"fleet_index,omitempty"`
	Warnings         []string                `json:"warnings,omitempty"`
	Staleness        *daemon.StalenessReport `json:"-"`
}

// Build collects deterministic repository, memory, thread, and inbox context in Go.
func Build(ctx context.Context, opts Options) (Bundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "delta"
	}
	if mode != "delta" && mode != "full" {
		return Bundle{}, fmt.Errorf("context mode must be 'delta' or 'full', got %q", opts.Mode)
	}
	commitLim := opts.CommitLimit
	if commitLim <= 0 {
		if mode == "full" {
			commitLim = 10
		} else {
			commitLim = 5
		}
	}

	if opts.FleetTimeout <= 0 {
		opts.FleetTimeout = DefaultFleetReadTimeout
	}

	b := Bundle{
		Version:     nonEmptyOr(opts.Version, "dev"),
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Mode:        mode,
		RepoRoot:    strings.TrimSpace(opts.RepoRoot),
	}

	var opWarnings, gitWarnings, memWarnings, msgWarnings, staleWarnings []string
	var fullHeadSHA string
	var slugErr error

	if b.RepoRoot != "" {
		if abs, err := filepath.Abs(b.RepoRoot); err == nil {
			b.RepoRoot = abs
		}
		var wgA sync.WaitGroup
		wgA.Add(2)
		go func() {
			defer wgA.Done()
			opskitPath := filepath.Join(b.RepoRoot, ".opskit.yaml")
			if raw, err := os.ReadFile(opskitPath); err == nil {
				cfg, perr := formats.LoadOpskitYAML(raw)
				if perr != nil {
					opWarnings = append(opWarnings, fmt.Sprintf(".opskit.yaml parse warning: %v", perr))
				} else {
					b.Profile = cfg.Profile
					b.PublicRepo = cfg.PublicRepo
					b.Packs = append([]string(nil), cfg.Packs...)
				}
			} else if !os.IsNotExist(err) {
				opWarnings = append(opWarnings, fmt.Sprintf("read .opskit.yaml: %v", err))
			}
		}()
		go func() {
			defer wgA.Done()
			b.GitBranch, b.GitDirty, fullHeadSHA, b.RecentCommits = readGitSummary(ctx, b.RepoRoot, commitLim)
			b.ProjectSlug, slugErr = repos.ResolveProjectSlug(ctx, b.RepoRoot, opts.ProjectSlug)
		}()
		wgA.Wait()
	} else {
		b.ProjectSlug, slugErr = repos.ResolveProjectSlug(ctx, "", opts.ProjectSlug)
	}
	if slugErr != nil {
		gitWarnings = append(gitWarnings, fmt.Sprintf("project identity unknown: the memory, threads and messages shown are from ALL projects, not this one: %v", slugErr))
	}

	var wgB sync.WaitGroup
	if opts.Memory != nil {
		wgB.Add(1)
		go func() {
			defer wgB.Done()
			if b.ProjectSlug != "" {
				cp, err := opts.Memory.LatestCheckpoint(ctx, b.ProjectSlug, b.GitBranch)
				if err != nil {
					memWarnings = append(memWarnings, fmt.Sprintf("checkpoint lookup: %v", err))
				} else {
					b.LatestCheckpoint = cp
				}
			}
			threads, err := opts.Memory.ListThreads(ctx, "active", b.ProjectSlug, 20)
			if err != nil {
				memWarnings = append(memWarnings, fmt.Sprintf("threads lookup: %v", err))
			} else {
				b.ActiveThreads = threads
			}
			if mode == "full" {
				top, err := opts.Memory.Summary(ctx, b.ProjectSlug, 8)
				if err != nil {
					memWarnings = append(memWarnings, fmt.Sprintf("memory summary lookup: %v", err))
				} else {
					b.TopMemories = top
				}
			}
		}()
	}

	wgB.Add(1)
	go func() {
		defer wgB.Done()
		b.UnreadMessages = collectUnreadMessages(ctx, opts.Messages, opts.Cockpit, b.ProjectSlug, opts.FleetTimeout, &msgWarnings)
	}()
	var fleetWarnings []string
	wgB.Add(1)
	go func() {
		defer wgB.Done()
		idx, _, ferr := fleetindex.Load(opts.Resolver)
		if ferr != nil {
			fleetWarnings = append(fleetWarnings, fmt.Sprintf("fleet index load warning: %v", ferr))
		} else {
			b.FleetIndex = idx
		}
	}()
	wgB.Wait()

	if !isZeroResolver(opts.Resolver) {
		var staleRep daemon.StalenessReport
		staleWarnings, staleRep = checkContextStaleness(ctx, opts, b.RepoRoot, fullHeadSHA)
		if staleRep.Stale {
			b.Staleness = &staleRep
		}
		if updateWarn := checkContextUpdateNotice(opts); updateWarn != "" {
			staleWarnings = append(staleWarnings, updateWarn)
		}
	}

	b.Warnings = append(b.Warnings, opWarnings...)
	b.Warnings = append(b.Warnings, gitWarnings...)
	b.Warnings = append(b.Warnings, memWarnings...)
	b.Warnings = append(b.Warnings, msgWarnings...)
	b.Warnings = append(b.Warnings, fleetWarnings...)
	b.Warnings = append(b.Warnings, staleWarnings...)
	return b, nil
}

func isZeroResolver(r paths.Resolver) bool {
	return r.GOOS == "" && r.HomeDir == nil && r.LookupEnv == nil
}

func checkContextStaleness(ctx context.Context, opts Options, repoRoot, fullHeadSHA string) ([]string, daemon.StalenessReport) {
	homeDir, _ := opts.Resolver.Home()
	dataDir, _ := opts.Resolver.DataDir()
	cfgDir, _ := opts.Resolver.ConfigDir()

	rep := daemon.InspectStaleness(ctx, daemon.InspectStalenessOptions{
		DataDir:           dataDir,
		ConfigDir:         cfgDir,
		HomeDir:           homeDir,
		TargetOS:          opts.Resolver.GOOS,
		CLIVersion:        opts.Version,
		CLICommit:         opts.Commit,
		CLISHA256:         opts.CLISHA256,
		CLISHA256Func:     opts.CLISHA256Func,
		CLIExecutablePath: opts.CLIExecutablePath,
		RepoRoot:          repoRoot,
		FullHeadSHA:       fullHeadSHA,
		LookPath:          opts.LookPath,
	})
	if !rep.Stale {
		return nil, rep
	}
	out := make([]string, 0, len(rep.Reasons))
	for _, r := range rep.Reasons {
		if rep.Hint != "" {
			out = append(out, fmt.Sprintf("%s (%s)", r, rep.Hint))
		} else {
			out = append(out, r)
		}
	}
	return out, rep
}

func checkContextUpdateNotice(opts Options) string {
	dataDir, err := opts.Resolver.DataDir()
	if err != nil || strings.TrimSpace(dataDir) == "" {
		return ""
	}
	st, ok, err := daemon.LoadUpdateCheckFor(dataDir, opts.Version)
	if err != nil || !ok {
		return ""
	}
	latest := strings.TrimSpace(st.LatestVersion)
	if !st.UpdateAvailable || latest == "" {
		return ""
	}
	if !daemon.IsNewerSemver(opts.Version, latest) {
		return ""
	}
	return fmt.Sprintf("opskit update available: %s -> %s (run 'opskit upgrade --dry-run')", strings.TrimSpace(opts.Version), latest)
}

func collectUnreadMessages(ctx context.Context, msgStore *store.MessageStore, cp *cockpit.Client, project string, fleetTimeout time.Duration, warnings *[]string) []store.MessageHeader {
	merged := make(map[string]store.MessageHeader)
	if cp != nil && cp.Configured() && project != "" {
		if fleetTimeout <= 0 {
			fleetTimeout = DefaultFleetReadTimeout
		}
		fctx, cancel := context.WithTimeout(ctx, fleetTimeout)
		envs, err := cp.ListBusMessages(fctx, cockpitapi.BusListParams{Project: project, Limit: 20})
		cancel()
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("fleet inbox unreachable (local fallback only): %v", err))
		} else {
			for _, e := range envs {
				merged[e.ID] = store.MessageHeader{
					ID:          e.ID,
					FromProject: e.FromProject,
					ToProject:   e.ToProject,
					MachineID:   e.MachineID,
					Kind:        nonEmptyOr(e.Kind, "note"),
					Subject:     e.Subject,
					CreatedAt:   e.CreatedAt,
					ReadAt:      e.ReadAt,
					SyncedAt:    "fleet",
					Status:      nonEmptyOr(e.Status, "unread"),
					ToAgent:     e.ToAgent,
					FromAgent:   e.FromAgent,
					ClaimedBy:   e.ClaimedBy,
					LeaseUntil:  e.LeaseUntil,
					Attempts:    e.Attempts,
				}
			}
		}
	}
	if msgStore != nil {
		local, err := msgStore.Inbox(ctx, store.InboxFilter{Project: project, Limit: 20})
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("local inbox lookup: %v", err))
		} else {
			for _, h := range local {
				if _, exists := merged[h.ID]; !exists {
					merged[h.ID] = h
				}
			}
		}
	}
	if len(merged) == 0 {
		return nil
	}
	out := make([]store.MessageHeader, 0, len(merged))
	for _, h := range merged {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// FormatText renders the bundle as compact deterministic prose for CLI and MCP consumers.
func (b Bundle) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "opskit %s | mode=%s", b.Version, b.Mode)
	if b.ProjectSlug != "" {
		fmt.Fprintf(&sb, " | project=%s", b.ProjectSlug)
	}
	if b.Profile != "" {
		fmt.Fprintf(&sb, " | profile=%s", b.Profile)
	}
	if b.GitBranch != "" {
		dirtyTag := "clean"
		if b.GitDirty {
			dirtyTag = "dirty"
		}
		fmt.Fprintf(&sb, " | branch=%s (%s)", b.GitBranch, dirtyTag)
	}
	sb.WriteByte('\n')

	if b.LatestCheckpoint != nil {
		fmt.Fprintf(&sb, "\nCheckpoint (%s): %s\n", shortDate(b.LatestCheckpoint.CreatedAt), b.LatestCheckpoint.Summary)
		for _, act := range b.LatestCheckpoint.NextActions {
			fmt.Fprintf(&sb, "  - next: %s\n", act)
		}
	}
	if len(b.ActiveThreads) > 0 {
		sb.WriteString("\nActive Threads:\n")
		for _, th := range b.ActiveThreads {
			fmt.Fprintf(&sb, "  - %s (%s): %s\n", shortID(th.ID), th.Scope, th.Name)
		}
	}
	if len(b.UnreadMessages) > 0 {
		sb.WriteString("\nUnread Messages:\n")
		for _, m := range b.UnreadMessages {
			fmt.Fprintf(&sb, "  - %s [%s/%s] from:%s — %s\n", shortID(m.ID), m.Kind, m.Status, nonEmptyOr(m.FromProject, "?"), m.Subject)
		}
	}
	if len(b.RecentCommits) > 0 {
		sb.WriteString("\nRecent Commits:\n")
		for _, c := range b.RecentCommits {
			fmt.Fprintf(&sb, "  - %s %s\n", c.Hash, c.Subject)
		}
	}
	if len(b.TopMemories) > 0 {
		sb.WriteString("\nTop Memories:\n")
		for _, m := range b.TopMemories {
			fmt.Fprintf(&sb, "  - %s [%s] %s\n", shortID(m.ID), m.Kind, m.Title)
		}
	}
	if b.FleetIndex != nil {
		var rendered string
		if b.Mode == "full" {
			rendered = fleetindex.FormatFull(b.FleetIndex)
		} else {
			rendered = fleetindex.FormatCompact(b.FleetIndex)
		}
		if rendered != "" {
			sb.WriteByte('\n')
			sb.WriteString(rendered)
			sb.WriteByte('\n')
		}
	}
	if len(b.Warnings) > 0 {
		sb.WriteString("\nWarnings:\n")
		for _, w := range b.Warnings {
			fmt.Fprintf(&sb, "  - %s\n", w)
		}
	}
	return strings.TrimRight(sb.String(), "\n") + "\n"
}

func readGitSummary(ctx context.Context, repoRoot string, commitLimit int) (branch string, dirty bool, fullHeadSHA string, commits []CommitSummary) {
	statusOut, err := runGit(ctx, repoRoot, "status", "--porcelain=v2", "--branch")
	if err != nil {
		return "", false, "", nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(statusOut, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		if head, ok := strings.CutPrefix(line, "# branch.head "); ok {
			head = strings.TrimSpace(head)
			if head == "(detached)" {
				branch = "HEAD"
			} else {
				branch = head
			}
			continue
		}
		if !strings.HasPrefix(line, "#") {
			dirty = true
		}
	}
	if branch == "" {
		branch = "HEAD"
	}
	if logOut, err := runGit(ctx, repoRoot, "log", fmt.Sprintf("-n%d", commitLimit), "--pretty=format:%h\x1f%H\x1f%s\x1f%cI"); err == nil {
		for _, line := range strings.Split(strings.ReplaceAll(logOut, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.SplitN(line, "\x1f", 4)
			if len(parts) < 3 {
				continue
			}
			if fullHeadSHA == "" {
				fullHeadSHA = strings.TrimSpace(parts[1])
			}
			c := CommitSummary{Hash: parts[0], Subject: parts[2]}
			if len(parts) == 4 {
				c.CommittedAt = parts[3]
			}
			commits = append(commits, c)
		}
	}
	return branch, dirty, fullHeadSHA, commits
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(subCtx, "git", append([]string{"-C", dir}, args...)...)
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func shortDate(ts string) string {
	if len(ts) >= 16 {
		return ts[:16]
	}
	return ts
}

func nonEmptyOr(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}
