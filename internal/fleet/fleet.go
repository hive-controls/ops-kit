// Package fleet implements the declarative fleet overlay lifecycle (join and update)
// with strict seed-vs-live separation, git hardening, and executable MCP approval gating.
package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/enroll"
	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

const defaultGitTimeout = 5 * time.Minute

var (
	reValidOverlayName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	reSchemePrefix     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
)

// ErrMCPApprovalRequired indicates that one or more added or modified executable MCP
// server commands require explicit operator approval before applying.
var ErrMCPApprovalRequired = errors.New("executable MCP command approval required")

// MCPDiff describes an added or modified live MCP server entry from fleet.yaml.
type MCPDiff struct {
	Overlay          string                 `json:"overlay,omitempty"`
	Name             string                 `json:"name"`
	Action           string                 `json:"action"` // "added" | "modified"
	RequiresApproval bool                   `json:"requires_approval"`
	Existing         *formats.MCPServerSpec `json:"existing,omitempty"`
	Incoming         formats.MCPServerSpec  `json:"incoming"`
}

// SecretCheckStatus reports non-secret readiness metadata for a required secret,
// equip.yaml entry, cockpit token ref, or applied MCP env_ref. Never contains secret values.
type SecretCheckStatus struct {
	Key        string `json:"key"`
	Source     string `json:"source,omitempty"` // "required_secret" | "equip" | "cockpit" | "mcp"
	Configured bool   `json:"configured"`
	Ref        string `json:"ref,omitempty"`
	OK         bool   `json:"ok"`
	Hint       string `json:"hint,omitempty"`
	Error      string `json:"error,omitempty"`
}

// JoinOptions configures joining a remote or local git-backed fleet overlay repository.
type JoinOptions struct {
	RepoURL         string
	Dir             string
	Name            string
	CurrentVersion  string
	DryRun          bool
	ApproveLiveMCPs bool
	Resolver        paths.Resolver
	SecretRegistry  *secrets.Registry
}

// JoinReport summarizes the outcome (or dry-run plan) of Join.
type JoinReport struct {
	Name                string                        `json:"name"`
	RepoURL             string                        `json:"repo_url"`
	Dir                 string                        `json:"dir"`
	ProfilePath         string                        `json:"profile_path,omitempty"`
	DryRun              bool                          `json:"dry_run,omitempty"`
	Cloned              bool                          `json:"cloned"`
	Registered          bool                          `json:"registered"`
	HasFleetManifest    bool                          `json:"has_fleet_manifest"`
	SeedApplied         []string                      `json:"seed_applied,omitempty"`
	SeedSkipped         []string                      `json:"seed_skipped,omitempty"`
	DaemonEnabledHint   *bool                         `json:"daemon_enabled_hint,omitempty"`
	RequiredSecrets     []formats.FleetRequiredSecret `json:"required_secrets,omitempty"`
	SecretChecks        []SecretCheckStatus           `json:"secret_checks,omitempty"`
	LivePacksAdded      []string                      `json:"live_packs_added,omitempty"`
	LiveMCPDiff         []MCPDiff                     `json:"live_mcp_diff,omitempty"`
	PendingMCPApprovals []MCPDiff                     `json:"pending_mcp_approvals,omitempty"`
	ApprovalRequired    bool                          `json:"approval_required,omitempty"`
}

// UpdateOptions configures updating registered fleet overlays in profile.yaml.
type UpdateOptions struct {
	Name            string
	DryRun          bool
	ApproveLiveMCPs bool
	Resolver        paths.Resolver
}

// OverlayUpdateStatus records the inspection or pull result for a single overlay.
type OverlayUpdateStatus struct {
	Name                string    `json:"name"`
	Path                string    `json:"path"`
	Status              string    `json:"status"`
	Error               string    `json:"error,omitempty"`
	Branch              string    `json:"branch,omitempty"`
	IncomingCommits     []string  `json:"incoming_commits,omitempty"`
	ChangedFiles        []string  `json:"changed_files,omitempty"`
	LivePacksAdded      []string  `json:"live_packs_added,omitempty"`
	LiveMCPDiff         []MCPDiff `json:"live_mcp_diff,omitempty"`
	PendingMCPApprovals []MCPDiff `json:"pending_mcp_approvals,omitempty"`
}

// UpdateReport summarizes the outcome (or dry-run preview) of Update.
type UpdateReport struct {
	ProfilePath         string                `json:"profile_path"`
	DryRun              bool                  `json:"dry_run,omitempty"`
	Updated             bool                  `json:"updated"`
	Overlays            []OverlayUpdateStatus `json:"overlays,omitempty"`
	PendingMCPApprovals []MCPDiff             `json:"pending_mcp_approvals,omitempty"`
	ApprovalRequired    bool                  `json:"approval_required,omitempty"`
}

// Join clones a git-backed fleet overlay repository, validates optional fleet.yaml,
// enforces seed.min_opskit_version, applies seed defaults non-destructively, gates new or
// modified executable live.mcps behind explicit approval, and registers the overlay.
func Join(ctx context.Context, opts JoinOptions) (JoinReport, error) {
	ctx, cancel := withDefaultGitTimeout(ctx)
	defer cancel()
	res := resolveOrDefault(opts.Resolver)

	repoURL, err := validateRepoURL(opts.RepoURL)
	if err != nil {
		return JoinReport{}, err
	}
	name, err := deriveOverlayName(repoURL, opts.Name)
	if err != nil {
		return JoinReport{}, err
	}
	destDir, destEmptyExisting, err := resolveCloneDestination(res, name, opts.Dir)
	if err != nil {
		return JoinReport{}, err
	}

	profilePath, err := res.ProfilePath()
	if err != nil {
		return JoinReport{}, fmt.Errorf("fleet join: resolve profile.yaml: %w", err)
	}

	rep := JoinReport{
		Name:        name,
		RepoURL:     repoURL,
		Dir:         destDir,
		ProfilePath: profilePath,
		DryRun:      opts.DryRun,
	}
	if opts.DryRun {
		var localManifest *formats.FleetConfig
		var dryProf formats.ProfileConfig
		if _, p, perr := readProfileSnapshot(profilePath); perr == nil {
			dryProf = p
		}
		if info, lerr := os.Lstat(repoURL); lerr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			if cfg, ok, merr := loadOptionalFleetManifest(repoURL); merr == nil && ok {
				rep.HasFleetManifest = true
				localManifest = &cfg
				if cfg.Seed != nil {
					rep.RequiredSecrets = slices.Clone(cfg.Seed.RequiredSecrets)
					if cfg.Seed.Daemon != nil && cfg.Seed.Daemon.Enabled != nil {
						v := *cfg.Seed.Daemon.Enabled
						rep.DaemonEnabledHint = &v
					}
				}
			}
		}
		rep.SecretChecks = checkJoinSecrets(ctx, res, opts.SecretRegistry, localManifest, dryProf, livePatchPlan{})
		return rep, nil
	}

	snap, existingProf, err := readProfileSnapshot(profilePath)
	if err != nil {
		return rep, fmt.Errorf("fleet join: %w", err)
	}

	parentDir := filepath.Dir(destDir)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return rep, fmt.Errorf("fleet join: create parent dir %s: %w", parentDir, err)
	}
	stageDir, err := os.MkdirTemp(parentDir, ".opskit-join-*")
	if err != nil {
		return rep, fmt.Errorf("fleet join: create staging dir: %w", err)
	}
	defer func() {
		if stageDir != "" {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if _, err := runGit(ctx, "", "clone", "-c", "core.symlinks=false", "-c", "submodule.recurse=false", "--", repoURL, stageDir); err != nil {
		return rep, fmt.Errorf("fleet join: %w", err)
	}

	if _, headErr := runGit(ctx, stageDir, "rev-parse", "--verify", "HEAD"); headErr == nil {
		if _, _, gerr := loadFleetYAMLFromGitRev(ctx, stageDir, "HEAD"); gerr != nil {
			return rep, fmt.Errorf("fleet join: %w", gerr)
		}
	}
	fleetCfg, hasManifest, err := loadOptionalFleetManifest(stageDir)
	if err != nil {
		return rep, fmt.Errorf("fleet join: %w", err)
	}
	rep.HasFleetManifest = hasManifest

	var seedPlan seedPatchPlan
	var livePlan livePatchPlan
	if hasManifest {
		if fleetCfg.Seed != nil && strings.TrimSpace(fleetCfg.Seed.MinOpskitVersion) != "" {
			if err := checkMinOpskitVersion(opts.CurrentVersion, fleetCfg.Seed.MinOpskitVersion); err != nil {
				return rep, fmt.Errorf("fleet join: %w", err)
			}
		}
		seedPlan, err = planSeedDefaults(snap.Bytes, snap.Exists, existingProf, fleetCfg.Seed)
		if err != nil {
			return rep, fmt.Errorf("fleet join: %w", err)
		}
		rep.SeedApplied = seedPlan.applied
		rep.SeedSkipped = seedPlan.skipped
		rep.DaemonEnabledHint = seedPlan.daemonEnabledHint
		rep.RequiredSecrets = seedPlan.requiredSecrets

		livePlan = computeLiveDiff(name, existingProf, nil, fleetCfg.Live)
		rep.LivePacksAdded = livePlan.packsAdded
		rep.LiveMCPDiff = livePlan.mcpDiffs

		if len(livePlan.pendingApprovals) > 0 && !opts.ApproveLiveMCPs {
			rep.PendingMCPApprovals = livePlan.pendingApprovals
			rep.ApprovalRequired = true
			return rep, fmt.Errorf("%w: %s", ErrMCPApprovalRequired, formatPendingMCPNames(livePlan.pendingApprovals))
		}
	}

	if err := moveStageToDest(stageDir, destDir, destEmptyExisting); err != nil {
		return rep, fmt.Errorf("fleet join: %w", err)
	}
	stageDir = "" // moved cleanly
	rep.Cloned = true

	svc := enroll.NewProfileService(res)
	if !snap.Exists {
		initialProfile := seedPlan.initialProfile
		if initialProfile == "" {
			initialProfile = "standard"
		}
		if _, err := svc.InitProfile(initialProfile, false); err != nil {
			return rep, fmt.Errorf("fleet join: %w", err)
		}
		snap, existingProf, err = readProfileSnapshot(profilePath)
		if err != nil {
			return rep, fmt.Errorf("fleet join: %w", err)
		}
		// Recompute seed plan against the newly initialized profile so default_profile isn't patched twice.
		if hasManifest {
			seedPlan, err = planSeedDefaults(snap.Bytes, snap.Exists, existingProf, fleetCfg.Seed)
			if err != nil {
				return rep, fmt.Errorf("fleet join: %w", err)
			}
		}
	}

	if hasManifest {
		if err := applyProfilePatches(res, profilePath, snap, existingProf, &seedPlan, livePlan); err != nil {
			return rep, fmt.Errorf("fleet join: %w", err)
		}
	}

	enabled := true
	regPath, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name:    name,
		Path:    destDir,
		Enabled: &enabled,
	})
	if err != nil {
		return rep, fmt.Errorf("fleet join: %w", err)
	}
	rep.ProfilePath = regPath
	rep.Registered = true

	effectiveProf := existingProf
	if _, loadedProf, rerr := readProfileSnapshot(regPath); rerr == nil {
		effectiveProf = loadedProf
	}
	var manifestPtr *formats.FleetConfig
	if hasManifest {
		manifestPtr = &fleetCfg
	}
	rep.SecretChecks = checkJoinSecrets(ctx, res, opts.SecretRegistry, manifestPtr, effectiveProf, livePlan)
	return rep, nil
}

// Update inspects enabled overlays in profile.yaml, previews incoming commits and live: MCP diffs,
// refuses dirty or detached git working trees, gates newly added or changed executable MCP commands
// behind explicit approval, pulls clean git overlays with --ff-only, and reconciles live: packs/MCPs.
func Update(ctx context.Context, opts UpdateOptions) (UpdateReport, error) {
	ctx, cancel := withDefaultGitTimeout(ctx)
	defer cancel()
	res := resolveOrDefault(opts.Resolver)

	svc := enroll.NewProfileService(res)
	prof, profilePath, err := svc.LoadProfile()
	if err != nil {
		return UpdateReport{ProfilePath: profilePath, DryRun: opts.DryRun}, fmt.Errorf("fleet update: %w", err)
	}
	snap, _, err := readProfileSnapshot(profilePath)
	if err != nil {
		return UpdateReport{ProfilePath: profilePath, DryRun: opts.DryRun}, fmt.Errorf("fleet update: %w", err)
	}

	targetName := strings.TrimSpace(opts.Name)
	var selected []formats.OverlaySpec
	for _, ov := range prof.Overlays {
		if ov.Enabled != nil && !*ov.Enabled {
			continue
		}
		if targetName != "" && ov.Name != targetName {
			continue
		}
		selected = append(selected, ov)
	}
	if targetName != "" && len(selected) == 0 {
		return UpdateReport{ProfilePath: profilePath, DryRun: opts.DryRun}, fmt.Errorf("fleet update: enabled overlay %q not found in %s", targetName, profilePath)
	}

	rep := UpdateReport{
		ProfilePath: profilePath,
		DryRun:      opts.DryRun,
		Overlays:    make([]OverlayUpdateStatus, 0, len(selected)),
	}

	// Track accumulated live additions across overlays in declaration order so later overlays
	// see packs/MCPs introduced by earlier overlays without duplicating packs.
	workingProf := cloneProfileForDiff(prof)
	type inspectedOverlay struct {
		status          OverlayUpdateStatus
		root            string
		hasGitUpdate    bool
		hasLiveChanges  bool
		livePlan        livePatchPlan
		incomingCommits int
	}
	inspected := make([]inspectedOverlay, 0, len(selected))
	var firstBlockingErr error

	for _, ov := range selected {
		ovRoot, rerr := overlay.ResolveOverlayRoot(res, ov.Path)
		if rerr != nil {
			st := OverlayUpdateStatus{
				Name:   ov.Name,
				Path:   ov.Path,
				Status: "error",
				Error:  fmt.Sprintf("resolve path: %v", rerr),
			}
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %s", ov.Name, st.Error)
			}
			continue
		}
		st := OverlayUpdateStatus{
			Name: ov.Name,
			Path: ovRoot,
		}

		info, lerr := os.Lstat(ovRoot)
		if lerr != nil {
			st.Status = "error"
			st.Error = lerr.Error()
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q (%s): %w", ov.Name, ovRoot, lerr)
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			st.Status = "error"
			st.Error = "overlay root is a symlink (symlinks disallowed)"
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q (%s): %s", ov.Name, ovRoot, st.Error)
			}
			continue
		}
		if !info.IsDir() {
			st.Status = "error"
			st.Error = "overlay root is not a directory"
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q (%s): %s", ov.Name, ovRoot, st.Error)
			}
			continue
		}

		gitMetaPath := filepath.Join(ovRoot, ".git")
		gitMetaInfo, gitErr := os.Lstat(gitMetaPath)
		if errors.Is(gitErr, os.ErrNotExist) {
			st.Status = "local_dir"
			inspected = append(inspected, inspectedOverlay{status: st})
			continue
		}
		if gitErr != nil {
			st.Status = "error"
			st.Error = gitErr.Error()
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %w", ov.Name, gitErr)
			}
			continue
		}
		if gitMetaInfo.Mode()&os.ModeSymlink != 0 {
			st.Status = "error"
			st.Error = "refusing symlinked .git"
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %s", ov.Name, st.Error)
			}
			continue
		}

		dirtyOut, derr := runGit(ctx, ovRoot, "status", "--porcelain")
		if derr != nil {
			st.Status = "error"
			st.Error = derr.Error()
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %w", ov.Name, derr)
			}
			continue
		}
		if strings.TrimSpace(dirtyOut) != "" {
			st.Status = "dirty"
			st.Error = "working tree has uncommitted changes (refusing to clobber)"
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %s", ov.Name, st.Error)
			}
			continue
		}

		symRef, serr := runGit(ctx, ovRoot, "symbolic-ref", "--quiet", "HEAD")
		if serr != nil {
			st.Status = "detached"
			st.Error = "repository is in detached HEAD state (refusing to pull)"
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %s", ov.Name, st.Error)
			}
			continue
		}
		st.Branch = strings.TrimPrefix(strings.TrimSpace(symRef), "refs/heads/")

		if _, ferr := runGit(ctx, ovRoot, "-c", "core.symlinks=false", "-c", "submodule.recurse=false", "-c", "fetch.recurseSubmodules=false", "fetch", "--quiet"); ferr != nil {
			st.Status = "error"
			st.Error = ferr.Error()
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %w", ov.Name, ferr)
			}
			continue
		}

		if _, upErr := runGit(ctx, ovRoot, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"); upErr != nil {
			st.Status = "no_upstream"
			inspected = append(inspected, inspectedOverlay{status: st})
			continue
		}

		logOut, lerr := runGit(ctx, ovRoot, "log", "--oneline", "HEAD..@{u}")
		if lerr != nil {
			st.Status = "error"
			st.Error = lerr.Error()
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %w", ov.Name, lerr)
			}
			continue
		}
		st.IncomingCommits = splitNonEmptyLines(logOut)

		diffOut, diffErr := runGit(ctx, ovRoot, "diff", "--name-only", "HEAD..@{u}")
		if diffErr != nil {
			st.Status = "error"
			st.Error = diffErr.Error()
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %w", ov.Name, diffErr)
			}
			continue
		}
		st.ChangedFiles = splitNonEmptyLines(diffOut)

		prevCfg, _, perr := loadFleetYAMLFromGitRev(ctx, ovRoot, "HEAD")
		if perr != nil {
			st.Status = "error"
			st.Error = fmt.Sprintf("HEAD fleet.yaml: %v", perr)
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %s", ov.Name, st.Error)
			}
			continue
		}

		incomingCfg, hasIncomingFleet, ierr := loadFleetYAMLFromGitRev(ctx, ovRoot, "@{u}")
		if ierr != nil {
			st.Status = "error"
			st.Error = fmt.Sprintf("upstream fleet.yaml: %v", ierr)
			inspected = append(inspected, inspectedOverlay{status: st})
			if firstBlockingErr == nil {
				firstBlockingErr = fmt.Errorf("overlay %q: %s", ov.Name, ierr)
			}
			continue
		}

		var livePlan livePatchPlan
		if hasIncomingFleet {
			var prevMCPs map[string]formats.MCPServerSpec
			if prevCfg.Live != nil {
				prevMCPs = prevCfg.Live.MCPs
			}
			livePlan = computeLiveDiff(ov.Name, workingProf, prevMCPs, incomingCfg.Live)
			st.LivePacksAdded = livePlan.packsAdded
			st.LiveMCPDiff = livePlan.mcpDiffs
			st.PendingMCPApprovals = livePlan.pendingApprovals
			applyLivePlanToProfile(&workingProf, livePlan)
		}

		hasGitUpdate := len(st.IncomingCommits) > 0
		hasLiveChanges := len(livePlan.packsAdded) > 0 || len(livePlan.mcpDiffs) > 0
		if hasGitUpdate || hasLiveChanges {
			st.Status = "pending_update"
		} else {
			st.Status = "up_to_date"
		}
		rep.PendingMCPApprovals = append(rep.PendingMCPApprovals, st.PendingMCPApprovals...)
		inspected = append(inspected, inspectedOverlay{
			status:          st,
			root:            ovRoot,
			hasGitUpdate:    hasGitUpdate,
			hasLiveChanges:  hasLiveChanges,
			livePlan:        livePlan,
			incomingCommits: len(st.IncomingCommits),
		})
	}

	if len(rep.PendingMCPApprovals) > 0 && !opts.DryRun && opts.ApproveLiveMCPs {
		rep.PendingMCPApprovals = nil
		for i := range inspected {
			inspected[i].status.PendingMCPApprovals = nil
		}
	} else if len(rep.PendingMCPApprovals) > 0 {
		rep.ApprovalRequired = true
	}

	finalizeStatuses := func() {
		rep.Overlays = rep.Overlays[:0]
		for _, item := range inspected {
			rep.Overlays = append(rep.Overlays, item.status)
		}
	}

	if opts.DryRun {
		finalizeStatuses()
		if firstBlockingErr != nil {
			return rep, fmt.Errorf("fleet update: %w", firstBlockingErr)
		}
		return rep, nil
	}

	if firstBlockingErr != nil {
		finalizeStatuses()
		return rep, fmt.Errorf("fleet update: %w", firstBlockingErr)
	}

	if len(rep.PendingMCPApprovals) > 0 && !opts.ApproveLiveMCPs {
		for i := range inspected {
			if len(inspected[i].status.PendingMCPApprovals) > 0 {
				inspected[i].status.Status = "approval_required"
			}
		}
		finalizeStatuses()
		return rep, fmt.Errorf("fleet update: %w: %s", ErrMCPApprovalRequired, formatPendingMCPNames(rep.PendingMCPApprovals))
	}

	for i := range inspected {
		item := &inspected[i]
		if !item.hasGitUpdate && !item.hasLiveChanges {
			continue
		}
		if item.hasGitUpdate {
			if _, perr := runGit(ctx, item.root, "-c", "core.symlinks=false", "-c", "submodule.recurse=false", "pull", "--ff-only"); perr != nil {
				item.status.Status = "error"
				item.status.Error = perr.Error()
				finalizeStatuses()
				return rep, fmt.Errorf("fleet update: overlay %q: %w", item.status.Name, perr)
			}
		}
		if _, _, merr := loadOptionalFleetManifest(item.root); merr != nil {
			item.status.Status = "error"
			item.status.Error = merr.Error()
			finalizeStatuses()
			return rep, fmt.Errorf("fleet update: overlay %q: %w", item.status.Name, merr)
		}
		if len(item.livePlan.packsAdded) > 0 || len(item.livePlan.mcpUpdates) > 0 {
			if err := applyProfilePatches(res, profilePath, snap, prof, nil, item.livePlan); err != nil {
				item.status.Status = "error"
				item.status.Error = err.Error()
				finalizeStatuses()
				return rep, fmt.Errorf("fleet update: overlay %q: %w", item.status.Name, err)
			}
			var rerr error
			snap, prof, rerr = readProfileSnapshot(profilePath)
			if rerr != nil {
				item.status.Status = "error"
				item.status.Error = rerr.Error()
				finalizeStatuses()
				return rep, fmt.Errorf("fleet update: overlay %q: %w", item.status.Name, rerr)
			}
		}
		item.status.Status = "updated"
		rep.Updated = true
	}

	finalizeStatuses()
	return rep, nil
}

func resolveOrDefault(res paths.Resolver) paths.Resolver {
	if res.GOOS == "" && res.HomeDir == nil && res.LookupEnv == nil {
		return paths.Default()
	}
	return res
}

func withDefaultGitTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultGitTimeout)
}

func validateRepoURL(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("fleet join: repository URL must not be empty")
	}
	for _, r := range raw {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("fleet join: repository URL contains disallowed control characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "-") || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("fleet join: repository URL %q must not start with '-'", trimmed)
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "ext::") {
		return "", fmt.Errorf("fleet join: repository URL %q uses disallowed git ext:: transport", trimmed)
	}
	return trimmed, nil
}

func deriveOverlayName(repoURL, explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		name := strings.TrimSpace(explicit)
		if !reValidOverlayName.MatchString(name) {
			return "", fmt.Errorf("fleet join: invalid --name %q (must match ^[a-z][a-z0-9-]*$)", name)
		}
		return name, nil
	}

	s := strings.ReplaceAll(strings.TrimSpace(repoURL), `\`, "/")
	if !reSchemePrefix.MatchString(s) {
		// Normalize SCP-style remotes (git@host:org/repo.git) and Windows drive colons after host/user.
		s = strings.ReplaceAll(s, ":", "/")
	}
	s = strings.TrimRight(s, "/")
	if len(s) >= 4 && strings.EqualFold(s[len(s)-4:], ".git") {
		s = s[:len(s)-4]
	}
	s = strings.TrimRight(s, "/")
	base := path.Base(s)
	slug := normalizeOverlaySlug(base)
	if !reValidOverlayName.MatchString(slug) {
		return "", fmt.Errorf("fleet join: could not derive valid overlay name from %q (got %q); pass --name <slug>", repoURL, slug)
	}
	return slug, nil
}

func normalizeOverlaySlug(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	lastDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func resolveCloneDestination(res paths.Resolver, name, rawDir string) (dest string, existingEmpty bool, err error) {
	trimmedDir := strings.TrimSpace(rawDir)
	if trimmedDir == "" {
		dataDir, derr := res.DataDir()
		if derr != nil {
			return "", false, fmt.Errorf("fleet join: resolve data dir: %w", derr)
		}
		dest = filepath.Join(dataDir, "overlays", name)
	} else {
		expanded, eerr := res.ExpandHome(trimmedDir)
		if eerr != nil {
			return "", false, fmt.Errorf("fleet join: resolve --dir %q: %w", rawDir, eerr)
		}
		dest = expanded
	}

	absDest, aerr := filepath.Abs(dest)
	if aerr != nil {
		return "", false, fmt.Errorf("fleet join: resolve destination %q: %w", dest, aerr)
	}

	info, lerr := os.Lstat(absDest)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return absDest, false, nil
		}
		return "", false, fmt.Errorf("fleet join: stat destination %s: %w", absDest, lerr)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("fleet join: destination %s is a symlink (symlinks disallowed)", absDest)
	}
	if !info.IsDir() {
		return "", false, fmt.Errorf("fleet join: destination %s already exists and is not a directory", absDest)
	}
	entries, rerr := os.ReadDir(absDest)
	if rerr != nil {
		return "", false, fmt.Errorf("fleet join: read destination %s: %w", absDest, rerr)
	}
	if len(entries) > 0 {
		return "", false, fmt.Errorf("fleet join: destination directory %s already exists and is not empty", absDest)
	}
	return absDest, true, nil
}

func moveStageToDest(stageDir, destDir string, destEmptyExisting bool) error {
	if destEmptyExisting {
		if err := os.Remove(destDir); err != nil {
			return fmt.Errorf("prepare empty destination %s: %w", destDir, err)
		}
	}
	if err := os.Rename(stageDir, destDir); err != nil {
		if destEmptyExisting {
			_ = os.MkdirAll(destDir, 0o755)
		}
		return fmt.Errorf("move cloned overlay into %s: %w", destDir, err)
	}
	return nil
}

func loadOptionalFleetManifest(overlayRoot string) (formats.FleetConfig, bool, error) {
	manifestPath := filepath.Join(overlayRoot, "fleet.yaml")
	if err := paths.RejectSymlinks(overlayRoot, manifestPath); err != nil {
		return formats.FleetConfig{}, false, fmt.Errorf("fleet.yaml: %w", err)
	}
	info, err := os.Lstat(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return formats.FleetConfig{}, false, nil
		}
		return formats.FleetConfig{}, false, fmt.Errorf("stat %s: %w", manifestPath, err)
	}
	if info.IsDir() {
		return formats.FleetConfig{}, false, fmt.Errorf("%s is a directory", manifestPath)
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return formats.FleetConfig{}, false, fmt.Errorf("read %s: %w", manifestPath, err)
	}
	cfg, err := formats.LoadFleetYAML(raw)
	if err != nil {
		return formats.FleetConfig{}, false, fmt.Errorf("parse %s: %w", manifestPath, err)
	}
	return cfg, true, nil
}

func loadFleetYAMLFromGitRev(ctx context.Context, repoDir, rev string) (formats.FleetConfig, bool, error) {
	treeOut, err := runGit(ctx, repoDir, "ls-tree", rev, "--", "fleet.yaml")
	if err != nil {
		return formats.FleetConfig{}, false, err
	}
	trimmed := strings.TrimSpace(treeOut)
	if trimmed == "" {
		return formats.FleetConfig{}, false, nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return formats.FleetConfig{}, false, fmt.Errorf("unexpected git ls-tree output %q", trimmed)
	}
	mode := fields[0]
	if mode == "120000" {
		return formats.FleetConfig{}, false, fmt.Errorf("refusing symlinked fleet.yaml in %s", rev)
	}
	if mode != "100644" && mode != "100755" {
		return formats.FleetConfig{}, false, fmt.Errorf("fleet.yaml in %s has unsupported git mode %s", rev, mode)
	}
	raw, err := runGit(ctx, repoDir, "show", rev+":fleet.yaml")
	if err != nil {
		return formats.FleetConfig{}, false, err
	}
	cfg, err := formats.LoadFleetYAML([]byte(raw))
	if err != nil {
		return formats.FleetConfig{}, false, err
	}
	return cfg, true, nil
}

func checkMinOpskitVersion(currentRaw, minRaw string) error {
	minV, okMin := upgrade.ParseSemver(minRaw)
	if !okMin {
		return fmt.Errorf("invalid seed.min_opskit_version %q", minRaw)
	}
	curV, okCur := upgrade.ParseSemver(currentRaw)
	if !okCur {
		// Non-semver build identifiers (e.g. "dev", "-dirty", git-describe) skip strict version gating.
		return nil
	}
	if upgrade.CompareSemver(curV, minV) < 0 {
		return fmt.Errorf("opskit version %s is older than fleet seed.min_opskit_version %s; run `opskit upgrade` first", currentRaw, minRaw)
	}
	return nil
}

// checkJoinSecrets verifies declared seed.required_secrets, equip.yaml entries,
// seed.cockpit.*_token_ref, and applied live.mcps.*.env_refs without ever resolving
// or recording secret values. Missing/unmet secrets are non-fatal and surface hints.
func checkJoinSecrets(ctx context.Context, res paths.Resolver, explicitReg *secrets.Registry, fleetCfg *formats.FleetConfig, effectiveProf formats.ProfileConfig, livePlan livePatchPlan) []SecretCheckStatus {
	var checks []SecretCheckStatus
	equipSecrets := make(map[string]string)
	var equipKeys []string

	equipPath, equipPathErr := res.EquipPath()
	if equipPathErr == nil && strings.TrimSpace(equipPath) != "" {
		keys, keysErr := envclean.EquipSecretKeys(equipPath)
		if keysErr != nil {
			checks = append(checks, SecretCheckStatus{
				Key:        "equip.yaml",
				Source:     "equip",
				Configured: false,
				OK:         false,
				Hint:       "fix or recreate equip.yaml via `opskit equip secret <KEY> <REF>`",
				Error:      keysErr.Error(),
			})
		} else if len(keys) > 0 {
			equipKeys = keys
			if raw, rerr := os.ReadFile(equipPath); rerr == nil {
				if eqCfg, perr := formats.LoadEquipYAML(raw); perr == nil && len(eqCfg.Secrets) > 0 {
					equipSecrets = eqCfg.Secrets
				}
			}
		}
	}

	reg := explicitReg
	if reg == nil {
		if len(equipSecrets) > 0 {
			reg = secrets.NewRegistryWithEquipSecrets(equipSecrets)
		} else {
			reg = secrets.NewDefaultRegistry()
		}
	}

	checkedEquipKeys := make(map[string]bool)
	if fleetCfg != nil && fleetCfg.Seed != nil {
		for _, req := range fleetCfg.Seed.RequiredSecrets {
			key := strings.TrimSpace(req.Key)
			if key == "" {
				continue
			}
			checkedEquipKeys[key] = true
			if ref, ok := equipSecrets[key]; ok {
				cr := reg.Check(ctx, key, ref)
				hint := cr.Hint
				if hint == "" {
					hint = req.Hint
				}
				checks = append(checks, SecretCheckStatus{
					Key:        key,
					Source:     "required_secret",
					Configured: true,
					Ref:        ref,
					OK:         cr.State == secrets.StateMet,
					Hint:       hint,
					Error:      cr.Reason,
				})
				continue
			}
			refExample := strings.TrimSpace(req.RefExample)
			if refExample == "" {
				refExample = "env." + key
			}
			cmdHint := fmt.Sprintf("opskit equip secret %s %s", key, refExample)
			hint := cmdHint
			if reqHint := strings.TrimSpace(req.Hint); reqHint != "" {
				hint = fmt.Sprintf("%s (run: %s)", reqHint, cmdHint)
			}
			checks = append(checks, SecretCheckStatus{
				Key:        key,
				Source:     "required_secret",
				Configured: false,
				OK:         false,
				Hint:       hint,
				Error:      "not configured in equip.yaml",
			})
		}
	}

	if len(equipKeys) > 0 {
		remaining := make(map[string]string)
		for _, k := range equipKeys {
			if checkedEquipKeys[k] {
				continue
			}
			if ref, ok := equipSecrets[k]; ok {
				remaining[k] = ref
			}
		}
		if len(remaining) > 0 {
			for _, cr := range reg.CheckAll(ctx, remaining) {
				checks = append(checks, SecretCheckStatus{
					Key:        cr.Name,
					Source:     "equip",
					Configured: true,
					Ref:        cr.Ref,
					OK:         cr.State == secrets.StateMet,
					Hint:       cr.Hint,
					Error:      cr.Reason,
				})
			}
		}
	}

	if fleetCfg != nil && fleetCfg.Seed != nil && fleetCfg.Seed.Cockpit != nil {
		type cockpitField struct {
			key       string
			seedVal   string
			profValue string
		}
		var exCockpit formats.CockpitConfig
		if effectiveProf.Cockpit != nil {
			exCockpit = *effectiveProf.Cockpit
		}
		fields := []cockpitField{
			{"cockpit.read_token_ref", fleetCfg.Seed.Cockpit.ReadTokenRef, exCockpit.ReadTokenRef},
			{"cockpit.ingest_token_ref", fleetCfg.Seed.Cockpit.IngestTokenRef, exCockpit.IngestTokenRef},
			{"cockpit.admin_token_ref", fleetCfg.Seed.Cockpit.AdminTokenRef, exCockpit.AdminTokenRef},
		}
		for _, f := range fields {
			if strings.TrimSpace(f.seedVal) == "" {
				continue
			}
			ref := strings.TrimSpace(f.profValue)
			if ref == "" {
				ref = strings.TrimSpace(f.seedVal)
			}
			cr := reg.Check(ctx, f.key, ref)
			checks = append(checks, SecretCheckStatus{
				Key:        f.key,
				Source:     "cockpit",
				Configured: true,
				Ref:        ref,
				OK:         cr.State == secrets.StateMet,
				Hint:       cr.Hint,
				Error:      cr.Reason,
			})
		}
	}

	if len(livePlan.mcpUpdates) > 0 {
		mcpNames := make([]string, 0, len(livePlan.mcpUpdates))
		for name := range livePlan.mcpUpdates {
			mcpNames = append(mcpNames, name)
		}
		sort.Strings(mcpNames)
		for _, mcpName := range mcpNames {
			spec := livePlan.mcpUpdates[mcpName]
			if len(spec.EnvRefs) == 0 {
				continue
			}
			envKeys := make([]string, 0, len(spec.EnvRefs))
			for k := range spec.EnvRefs {
				envKeys = append(envKeys, k)
			}
			sort.Strings(envKeys)
			for _, envKey := range envKeys {
				ref := strings.TrimSpace(spec.EnvRefs[envKey])
				if ref == "" {
					continue
				}
				checkKey := fmt.Sprintf("mcps.%s.env_refs.%s", mcpName, envKey)
				cr := reg.Check(ctx, checkKey, ref)
				hint := cr.Hint
				if cr.State != secrets.StateMet && hint == "" {
					hint = fmt.Sprintf("opskit equip secret %s %s", envKey, ref)
				}
				checks = append(checks, SecretCheckStatus{
					Key:        checkKey,
					Source:     "mcp",
					Configured: true,
					Ref:        ref,
					OK:         cr.State == secrets.StateMet,
					Hint:       hint,
					Error:      cr.Reason,
				})
			}
		}
	}

	return checks
}

type seedPatchPlan struct {
	initialProfile    string
	topOwned          map[string]any
	cockpitOwned      map[string]any
	daemonOwned       map[string]any
	applied           []string
	skipped           []string
	daemonEnabledHint *bool
	requiredSecrets   []formats.FleetRequiredSecret
}

func planSeedDefaults(rawYAML []byte, profileExists bool, prof formats.ProfileConfig, seed *formats.FleetSeedConfig) (seedPatchPlan, error) {
	plan := seedPatchPlan{
		topOwned:     make(map[string]any),
		cockpitOwned: make(map[string]any),
		daemonOwned:  make(map[string]any),
	}
	if seed == nil {
		return plan, nil
	}

	var doc yaml.Node
	if profileExists && len(bytes.TrimSpace(rawYAML)) > 0 {
		if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
			return seedPatchPlan{}, fmt.Errorf("parse profile.yaml YAML: %w", err)
		}
	}

	if seed.Profile != "" {
		plan.initialProfile = seed.Profile
		if !profileExists || strings.TrimSpace(prof.DefaultProfile) == "" {
			if profileExists {
				plan.topOwned["default_profile"] = seed.Profile
			}
			plan.applied = append(plan.applied, "default_profile")
		} else {
			plan.skipped = append(plan.skipped, "default_profile")
		}
	}

	if seed.Cockpit != nil {
		setStr := func(key, val, existing string) {
			if val == "" {
				return
			}
			fullKey := "cockpit." + key
			if !profileExists || strings.TrimSpace(existing) == "" {
				plan.cockpitOwned[key] = val
				plan.applied = append(plan.applied, fullKey)
			} else {
				plan.skipped = append(plan.skipped, fullKey)
			}
		}
		var exCockpit formats.CockpitConfig
		if prof.Cockpit != nil {
			exCockpit = *prof.Cockpit
		}
		setStr("api_url", seed.Cockpit.APIURL, exCockpit.APIURL)
		setStr("ingest_url", seed.Cockpit.IngestURL, exCockpit.IngestURL)
		setStr("stream_url", seed.Cockpit.StreamURL, exCockpit.StreamURL)
		if seed.Cockpit.FleetSearchDefault != nil {
			fullKey := "cockpit.fleet_search_default"
			if !profileExists || !yamlHasNonNullKey(&doc, "cockpit", "fleet_search_default") {
				plan.cockpitOwned["fleet_search_default"] = *seed.Cockpit.FleetSearchDefault
				plan.applied = append(plan.applied, fullKey)
			} else {
				plan.skipped = append(plan.skipped, fullKey)
			}
		}
		setStr("read_token_ref", seed.Cockpit.ReadTokenRef, exCockpit.ReadTokenRef)
		setStr("ingest_token_ref", seed.Cockpit.IngestTokenRef, exCockpit.IngestTokenRef)
		setStr("admin_token_ref", seed.Cockpit.AdminTokenRef, exCockpit.AdminTokenRef)
	}

	if seed.Daemon != nil {
		if seed.Daemon.Enabled != nil {
			v := *seed.Daemon.Enabled
			plan.daemonEnabledHint = &v
		}
		if seed.Daemon.UpdateCheck != nil {
			fullKey := "daemon.update_check"
			if !profileExists || !yamlHasNonNullKey(&doc, "daemon", "update_check") {
				plan.daemonOwned["update_check"] = *seed.Daemon.UpdateCheck
				plan.applied = append(plan.applied, fullKey)
			} else {
				plan.skipped = append(plan.skipped, fullKey)
			}
		}
	}

	if len(seed.RequiredSecrets) > 0 {
		plan.requiredSecrets = slices.Clone(seed.RequiredSecrets)
	}
	return plan, nil
}

func yamlHasNonNullKey(doc *yaml.Node, section, key string) bool {
	if doc == nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return false
	}
	var secNode *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == section {
			secNode = root.Content[i+1]
			break
		}
	}
	if secNode == nil || secNode.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(secNode.Content); i += 2 {
		if secNode.Content[i].Value == key {
			val := secNode.Content[i+1]
			return val.Tag != "!!null"
		}
	}
	return false
}

type livePatchPlan struct {
	packsAdded       []string
	mcpDiffs         []MCPDiff
	pendingApprovals []MCPDiff
	mcpUpdates       map[string]formats.MCPServerSpec
}

func computeLiveDiff(overlayName string, prof formats.ProfileConfig, prevOverlayMCPs map[string]formats.MCPServerSpec, live *formats.FleetLiveConfig) livePatchPlan {
	plan := livePatchPlan{
		mcpUpdates: make(map[string]formats.MCPServerSpec),
	}
	if live == nil {
		return plan
	}

	existingPacks := make(map[string]bool, len(prof.Packs))
	for _, p := range prof.Packs {
		existingPacks[p] = true
	}
	for _, p := range live.Packs {
		if !existingPacks[p] {
			existingPacks[p] = true
			plan.packsAdded = append(plan.packsAdded, p)
		}
	}

	if len(live.MCPs) == 0 {
		return plan
	}
	mcpNames := make([]string, 0, len(live.MCPs))
	for name := range live.MCPs {
		mcpNames = append(mcpNames, name)
	}
	sort.Strings(mcpNames)

	for _, name := range mcpNames {
		incoming := cloneMCPSpec(live.MCPs[name])
		existing, existsInProfile := prof.MCPs[name]

		if !existsInProfile {
			reqApproval := strings.TrimSpace(incoming.Command) != ""
			d := MCPDiff{
				Overlay:          overlayName,
				Name:             name,
				Action:           "added",
				RequiresApproval: reqApproval,
				Incoming:         incoming,
			}
			plan.mcpDiffs = append(plan.mcpDiffs, d)
			if reqApproval {
				plan.pendingApprovals = append(plan.pendingApprovals, d)
			}
			plan.mcpUpdates[name] = incoming
			continue
		}

		// When updating an already-joined overlay, if the overlay's live.mcps[name] did not
		// change relative to HEAD:fleet.yaml, keep the user's local profile.yaml override intact.
		if prevSpec, hadPrev := prevOverlayMCPs[name]; hadPrev && mcpSpecsEqual(prevSpec, incoming) {
			continue
		}

		if mcpSpecsEqual(existing, incoming) {
			continue
		}

		exCopy := cloneMCPSpec(existing)
		reqApproval := strings.TrimSpace(incoming.Command) != "" && mcpExecChanged(existing, incoming)
		d := MCPDiff{
			Overlay:          overlayName,
			Name:             name,
			Action:           "modified",
			RequiresApproval: reqApproval,
			Existing:         &exCopy,
			Incoming:         incoming,
		}
		plan.mcpDiffs = append(plan.mcpDiffs, d)
		if reqApproval {
			plan.pendingApprovals = append(plan.pendingApprovals, d)
		}
		plan.mcpUpdates[name] = incoming
	}
	return plan
}

func mcpExecChanged(a, b formats.MCPServerSpec) bool {
	if a.Command != b.Command {
		return true
	}
	if !slices.Equal(a.Args, b.Args) {
		return true
	}
	return !equalStringMaps(a.EnvRefs, b.EnvRefs)
}

func mcpSpecsEqual(a, b formats.MCPServerSpec) bool {
	if mcpExecChanged(a, b) || a.URL != b.URL {
		return false
	}
	switch {
	case a.Enabled == nil && b.Enabled == nil:
		return true
	case a.Enabled == nil || b.Enabled == nil:
		return false
	default:
		return *a.Enabled == *b.Enabled
	}
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		bv, ok := b[k]
		if !ok || bv != v {
			return false
		}
	}
	return true
}

func cloneMCPSpec(s formats.MCPServerSpec) formats.MCPServerSpec {
	out := formats.MCPServerSpec{
		Command: s.Command,
		Args:    slices.Clone(s.Args),
		URL:     s.URL,
	}
	if len(s.EnvRefs) > 0 {
		out.EnvRefs = make(map[string]string, len(s.EnvRefs))
		for k, v := range s.EnvRefs {
			out.EnvRefs[k] = v
		}
	}
	if s.Enabled != nil {
		v := *s.Enabled
		out.Enabled = &v
	}
	return out
}

func cloneProfileForDiff(p formats.ProfileConfig) formats.ProfileConfig {
	out := p
	out.Packs = slices.Clone(p.Packs)
	if len(p.MCPs) > 0 {
		out.MCPs = make(map[string]formats.MCPServerSpec, len(p.MCPs))
		for k, v := range p.MCPs {
			out.MCPs[k] = cloneMCPSpec(v)
		}
	}
	return out
}

func applyLivePlanToProfile(prof *formats.ProfileConfig, plan livePatchPlan) {
	if len(plan.packsAdded) > 0 {
		prof.Packs = append(prof.Packs, plan.packsAdded...)
	}
	if len(plan.mcpUpdates) > 0 {
		if prof.MCPs == nil {
			prof.MCPs = make(map[string]formats.MCPServerSpec, len(plan.mcpUpdates))
		}
		for k, v := range plan.mcpUpdates {
			prof.MCPs[k] = cloneMCPSpec(v)
		}
	}
}

func readProfileSnapshot(profilePath string) (atomicfile.Snapshot, formats.ProfileConfig, error) {
	snap, err := atomicfile.ReadSnapshot(profilePath)
	if err != nil {
		return atomicfile.Snapshot{}, formats.ProfileConfig{}, err
	}
	if !snap.Exists {
		return snap, formats.ProfileConfig{}, nil
	}
	cfg, err := formats.LoadProfileYAML(snap.Bytes)
	if err != nil {
		return atomicfile.Snapshot{}, formats.ProfileConfig{}, fmt.Errorf("load %s: %w", profilePath, err)
	}
	return snap, cfg, nil
}

func applyProfilePatches(res paths.Resolver, profilePath string, snap atomicfile.Snapshot, prof formats.ProfileConfig, seedPlan *seedPatchPlan, livePlan livePatchPlan) error {
	patched := snap.Bytes
	var err error

	topOwned := make(map[string]any)
	if seedPlan != nil {
		for k, v := range seedPlan.topOwned {
			topOwned[k] = v
		}
		if len(seedPlan.cockpitOwned) > 0 {
			patched, err = formats.PatchYAML(patched, []string{"cockpit"}, seedPlan.cockpitOwned, nil)
			if err != nil {
				return fmt.Errorf("patch cockpit in %s: %w", profilePath, err)
			}
		}
		if len(seedPlan.daemonOwned) > 0 {
			patched, err = formats.PatchYAML(patched, []string{"daemon"}, seedPlan.daemonOwned, nil)
			if err != nil {
				return fmt.Errorf("patch daemon in %s: %w", profilePath, err)
			}
		}
	}

	if len(livePlan.packsAdded) > 0 {
		mergedPacks := slices.Clone(prof.Packs)
		seen := make(map[string]bool, len(mergedPacks)+len(livePlan.packsAdded))
		for _, p := range mergedPacks {
			seen[p] = true
		}
		for _, p := range livePlan.packsAdded {
			if !seen[p] {
				seen[p] = true
				mergedPacks = append(mergedPacks, p)
			}
		}
		topOwned["packs"] = mergedPacks
	}

	if len(topOwned) > 0 {
		patched, err = formats.PatchYAML(patched, nil, topOwned, nil)
		if err != nil {
			return fmt.Errorf("patch %s: %w", profilePath, err)
		}
	}

	if len(livePlan.mcpUpdates) > 0 {
		mcpOwned := make(map[string]any, len(livePlan.mcpUpdates))
		for k, v := range livePlan.mcpUpdates {
			mcpOwned[k] = v
		}
		patched, err = formats.PatchYAML(patched, []string{"mcps"}, mcpOwned, nil)
		if err != nil {
			return fmt.Errorf("patch mcps in %s: %w", profilePath, err)
		}
	}

	if bytes.Equal(snap.Bytes, patched) {
		return nil
	}
	if _, err := formats.LoadProfileYAML(patched); err != nil {
		return fmt.Errorf("validate patched %s: %w", profilePath, err)
	}

	var backupDir string
	var maxBackups int
	if dataDir, derr := res.DataDir(); derr == nil && strings.TrimSpace(dataDir) != "" {
		backupDir = filepath.Join(dataDir, "backups")
		maxBackups = atomicfile.DefaultMaxBackups
	}
	return atomicfile.WriteAtomic(profilePath, patched, 0, atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         true,
		BackupDir:      backupDir,
		MaxBackups:     maxBackups,
	})
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	var fullArgs []string
	if dir != "" {
		fullArgs = append(fullArgs, "-C", dir)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return stdout.String(), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, errMsg)
		}
		return stdout.String(), fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.String(), nil
}

func splitNonEmptyLines(raw string) []string {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	var out []string
	for _, line := range strings.Split(norm, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func formatPendingMCPNames(diffs []MCPDiff) string {
	names := make([]string, 0, len(diffs))
	for _, d := range diffs {
		names = append(names, fmt.Sprintf("%s (%s: %s)", d.Name, d.Action, d.Incoming.Command))
	}
	return strings.Join(names, ", ")
}
