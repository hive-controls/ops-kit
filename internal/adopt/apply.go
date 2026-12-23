package adopt

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// ValidCategories lists the canonical adoption item categories accepted by --only.
var ValidCategories = []string{
	"agent",
	"git_hook",
	"gitignore",
	"hook",
	"instruction",
	"legacy_path",
	"mcp",
	"plugin",
	"rule",
	"skill",
	"symlink",
}

// ParseCategoryFilter parses a comma-separated category list (e.g. "hook,symlink") into a
// deduplicated sorted slice, rejecting empty tokens or unknown categories.
func ParseCategoryFilter(csv string) ([]string, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	valid := make(map[string]bool, len(ValidCategories))
	for _, c := range ValidCategories {
		valid[c] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range strings.Split(csv, ",") {
		cat := strings.ToLower(strings.TrimSpace(raw))
		if cat == "" {
			return nil, fmt.Errorf("empty category in %q (valid: %s)", csv, strings.Join(ValidCategories, ", "))
		}
		if !valid[cat] {
			return nil, fmt.Errorf("unknown category %q (valid: %s)", cat, strings.Join(ValidCategories, ", "))
		}
		if !seen[cat] {
			seen[cat] = true
			out = append(out, cat)
		}
	}
	sort.Strings(out)
	return out, nil
}

// FilterPlanSelection clones plan and narrows selected actions strictly to onlyCategories
// (setting non-matching items to "keep" and deselecting recommended packs) without mutating
// Scan's item graph, coalescing, or inbound-reference metadata.
func FilterPlanSelection(plan Plan, onlyCategories []string) (Plan, error) {
	if len(onlyCategories) == 0 {
		return plan, nil
	}
	valid := make(map[string]bool, len(ValidCategories))
	for _, c := range ValidCategories {
		valid[c] = true
	}
	allowed := make(map[string]bool, len(onlyCategories))
	for _, raw := range onlyCategories {
		cat := strings.ToLower(strings.TrimSpace(raw))
		if !valid[cat] {
			return Plan{}, fmt.Errorf("unknown category %q (valid: %s)", raw, strings.Join(ValidCategories, ", "))
		}
		allowed[cat] = true
	}
	filtered := clonePlan(plan)
	for i := range filtered.Items {
		if !allowed[filtered.Items[i].Category] {
			filtered.Items[i].SelectedAction = "keep"
		}
	}
	for i := range filtered.RecommendedPacks {
		filtered.RecommendedPacks[i].Selected = false
	}
	filtered.PlanSHA256 = computePlanSHA256(filtered)
	return filtered, nil
}

// ParseApprovedPlanJSON validates raw untrusted plan JSON against adopt-plan.schema.json.
func ParseApprovedPlanJSON(raw []byte) (Plan, error) {
	if err := formats.ValidateAdoptPlanJSON(raw); err != nil {
		return Plan{}, err
	}
	var p Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return Plan{}, fmt.Errorf("decode adopt plan: %w", err)
	}
	return p, nil
}

// MergeApprovedPlan treats approved as untrusted input: it verifies scope parity, deep-copies
// the fresh local scan, defaults any omitted items to "keep" (and omitted packs to unselected),
// and accepts ONLY {item.id -> selected_action} within locally computed allowed_actions and
// {profile, public_repo, pack selections}, verifying per-item CAS SHA-256 digests.
func MergeApprovedPlan(fresh Plan, approved Plan) (Plan, error) {
	if strings.TrimSpace(approved.Scope) != "" && approved.Scope != fresh.Scope {
		return Plan{}, fmt.Errorf("approved plan scope %q does not match active scope %q", approved.Scope, fresh.Scope)
	}

	merged := clonePlan(fresh)
	byID := make(map[string]int, len(merged.Items))
	for i := range merged.Items {
		byID[merged.Items[i].ID] = i
		// Default omitted/unreviewed items safely to "keep".
		merged.Items[i].SelectedAction = "keep"
	}
	seenApproved := make(map[string]bool, len(approved.Items))
	for _, ap := range approved.Items {
		if seenApproved[ap.ID] {
			return Plan{}, fmt.Errorf("approved plan contains duplicate item ID %q", ap.ID)
		}
		seenApproved[ap.ID] = true
		idx, ok := byID[ap.ID]
		if !ok {
			return Plan{}, fmt.Errorf("approved plan references unknown or stale item ID %q (re-run `opskit adopt`)", ap.ID)
		}
		local := merged.Items[idx]
		if !slices.Contains(local.AllowedActions, ap.SelectedAction) {
			return Plan{}, fmt.Errorf("item %q: action %q is not in locally allowed actions %v", ap.ID, ap.SelectedAction, local.AllowedActions)
		}
		if ap.SHA256 != "" && local.SHA256 != "" && ap.SHA256 != local.SHA256 {
			return Plan{}, fmt.Errorf("item %q (%s) changed on disk since scan (CAS mismatch; re-run `opskit adopt`)", ap.ID, local.Target)
		}
		merged.Items[idx].SelectedAction = ap.SelectedAction
	}

	if approved.RecommendedProfile != "" {
		switch approved.RecommendedProfile {
		case "solo", "standard", "team":
			merged.RecommendedProfile = approved.RecommendedProfile
		default:
			return Plan{}, fmt.Errorf("invalid recommended_profile %q", approved.RecommendedProfile)
		}
	}
	merged.PublicRepo = approved.PublicRepo

	for i := range merged.RecommendedPacks {
		merged.RecommendedPacks[i].Selected = false
	}
	if len(approved.RecommendedPacks) > 0 {
		packIdx := make(map[string]int, len(merged.RecommendedPacks))
		for i, rp := range merged.RecommendedPacks {
			packIdx[rp.Pack] = i
		}
		for _, ap := range approved.RecommendedPacks {
			if idx, ok := packIdx[ap.Pack]; ok {
				merged.RecommendedPacks[idx].Selected = ap.Selected
			}
		}
	}
	merged.PlanSHA256 = computePlanSHA256(merged)
	return merged, nil
}

func cloneHookCmdSpec(spec *formats.PreCommitCommandSpec) *formats.PreCommitCommandSpec {
	if spec == nil {
		return nil
	}
	cp := *spec
	if cp.Argv != nil {
		cp.Argv = append([]string(nil), cp.Argv...)
	}
	return &cp
}

func clonePlan(p Plan) Plan {
	cp := p
	if p.Items != nil {
		cp.Items = make([]Item, len(p.Items))
		for i, it := range p.Items {
			itCopy := it
			if it.AllowedActions != nil {
				itCopy.AllowedActions = append([]string(nil), it.AllowedActions...)
			}
			if it.DuplicatePaths != nil {
				itCopy.DuplicatePaths = append([]string(nil), it.DuplicatePaths...)
			}
			if it.ReferencedBy != nil {
				itCopy.ReferencedBy = append([]string(nil), it.ReferencedBy...)
			}
			if it.MCPSectionPath != nil {
				itCopy.MCPSectionPath = append([]string(nil), it.MCPSectionPath...)
			}
			itCopy.PreCommitCommand = cloneHookCmdSpec(it.PreCommitCommand)
			itCopy.PrePushCommand = cloneHookCmdSpec(it.PrePushCommand)
			cp.Items[i] = itCopy
		}
	}
	if p.RecommendedPacks != nil {
		cp.RecommendedPacks = make([]PackRecommendation, len(p.RecommendedPacks))
		for i, rp := range p.RecommendedPacks {
			rpCopy := rp
			if rp.Evidence != nil {
				rpCopy.Evidence = append([]string(nil), rp.Evidence...)
			}
			cp.RecommendedPacks[i] = rpCopy
		}
	}
	if p.Warnings != nil {
		cp.Warnings = append([]string(nil), p.Warnings...)
	}
	return cp
}

// Apply executes Stage 1 transactional consolidation (pre-flight CAS + symlink rejection +
// per-file coalescing + write-ahead quarantine manifest + reverse-order auto-rollback)
// followed optionally by Stage 2 idempotent finalization (syncer.Apply / gitgate.Install).
func Apply(ctx context.Context, opts ApplyOptions) (ApplyReport, error) {
	fresh, err := Scan(ctx, opts.ScanOptions)
	if err != nil {
		return ApplyReport{}, err
	}
	plan := fresh
	if opts.ApprovedPlan != nil {
		plan, err = MergeApprovedPlan(fresh, *opts.ApprovedPlan)
		if err != nil {
			return ApplyReport{}, err
		}
	}
	if len(opts.OnlyCategories) > 0 {
		plan, err = FilterPlanSelection(plan, opts.OnlyCategories)
		if err != nil {
			return ApplyReport{}, err
		}
	}
	if wantSHA := strings.TrimSpace(opts.ExpectedPlanSHA256); wantSHA != "" && plan.PlanSHA256 != wantSHA {
		return ApplyReport{}, fmt.Errorf("plan SHA-256 mismatch (computed=%s, expected=%s; re-run `opskit adopt`)", plan.PlanSHA256, wantSHA)
	}

	resolver := opts.Resolver
	if resolver.GOOS == "" && resolver.HomeDir == nil {
		resolver = paths.Default()
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		if d, derr := resolver.DataDir(); derr == nil {
			dataDir = d
		}
	}
	if dataDir == "" && !opts.DryRun {
		return ApplyReport{}, errors.New("adopt apply: data directory is required for quarantine manifest")
	}

	// A repository that git cannot identify is refused before anything is changed; the same slug
	// later registers the repo, so a second read cannot disagree with the first.
	var repoSlug string
	if opts.Scope != ScopeMachine && plan.RepoRoot != "" && !opts.DryRun {
		slug, serr := repos.ResolveProjectSlug(ctx, plan.RepoRoot, "")
		if serr != nil {
			return ApplyReport{}, fmt.Errorf("adopt apply: could not identify repository %s; nothing was changed: %w", plan.RepoRoot, serr)
		}
		repoSlug = slug
	}

	includeRepo := (opts.Scope == "" || opts.Scope == ScopeRepo || opts.Scope == ScopeAll) && plan.RepoRoot != ""
	includeMachine := (opts.Scope == "" || opts.Scope == ScopeMachine || opts.Scope == ScopeAll) && plan.HomeDir != ""

	// Build surface maps by clean path using the single shared collector.
	target := harness.Target{RepoRoot: plan.RepoRoot, HomeDir: plan.HomeDir, Paths: resolver}
	if opts.Scope == ScopeRepo {
		target.ScopeFilter = harness.ScopeRepo
	} else if opts.Scope == ScopeMachine {
		target.ScopeFilter = harness.ScopeMachine
	}
	hookSurfaces, mcpSurfaces, _, _ := collectAdoptSurfaces(opts.Adapters, target, includeRepo, includeMachine)
	hookByPath := make(map[string]harness.HookSurface, len(hookSurfaces))
	for _, hs := range hookSurfaces {
		hookByPath[filepath.Clean(hs.surf.Path)] = hs.surf
	}
	mcpByPath := make(map[string]harness.MCPSurface, len(mcpSurfaces))
	for _, ms := range mcpSurfaces {
		mcpByPath[filepath.Clean(ms.surf.Path)] = ms.surf
	}

	// Stage 1 Phase 0: coalesce all approved edits per physical file and validate in memory.
	type filePatchOp struct {
		path      string
		perm      os.FileMode
		preBytes  []byte
		preSHA256 string
		preExists bool
		newBytes  []byte
		itemIDs   []string
	}
	type moveOp struct {
		itemID    string
		path      string
		root      string
		isDir     bool
		mode      os.FileMode
		fileModes map[string]uint32
		preSHA    string
	}
	type copyLocalOp struct {
		itemID        string
		src           string
		dst           string
		cleanupPath   string // when set (e.g. flat .md -> dir/SKILL.md), create_file rollback removes this dir
		isDir         bool
		mode          os.FileMode
		fileModes     map[string]uint32
		overrideBytes []byte // optional normalized bytes (e.g. migrating harness-native agent -> canonical .md)
	}
	type unlinkOp struct {
		itemID     string
		scope      string
		path       string
		root       string
		linkTarget string
		preSHA     string
	}

	var moves []moveOp
	movedPaths := map[string]bool{}
	var copyLocals []copyLocalOp
	var unlinks []unlinkOp
	seenCopyDst := map[string]bool{}
	seenSkillNames := map[string]bool{}
	seenAgentNames := map[string]bool{}
	if strings.TrimSpace(plan.RepoRoot) != "" {
		if existing, lerr := content.LoadSkillTreeOS(plan.RepoRoot, filepath.Join(plan.RepoRoot, ".opskit", "local-skills")); lerr == nil {
			for _, sk := range existing {
				seenSkillNames[sk.Name] = true
			}
		}
		if existingAg, lerr := content.LoadAgentTreeOS(plan.RepoRoot, filepath.Join(plan.RepoRoot, ".opskit", "local-agents")); lerr == nil {
			for _, ag := range existingAg {
				seenAgentNames[ag.Name] = true
			}
		}
	}
	patchGroups := map[string][]Item{}
	patchRootByPath := map[string]string{}
	var preservePathsToAdd []string
	var preCommitCmdsToAdd []formats.PreCommitCommandSpec
	totalChainablePreCommit := 0
	chainedPreCommitCount := 0
	chainedPreCommitSHA := ""
	var chainedPreCommitIDs []string
	var prePushCmdsToAdd []formats.PreCommitCommandSpec
	totalChainablePrePush := 0
	chainedPrePushCount := 0
	chainedPrePushSHA := ""
	var chainedPrePushIDs []string
	var migrateAgentsMDItem *Item

	rep := ApplyReport{DryRun: opts.DryRun, PlanSHA256: plan.PlanSHA256}

	for _, it := range plan.Items {
		// Enforce strict --scope isolation.
		if opts.Scope == ScopeRepo && it.Scope != "repo" {
			rep.SkippedCount++
			continue
		}
		if opts.Scope == ScopeMachine && it.Scope != "machine" {
			rep.SkippedCount++
			continue
		}
		if it.Category == "git_hook" && it.Scope == "repo" {
			if it.PreCommitCommand != nil {
				totalChainablePreCommit++
			}
			if it.PrePushCommand != nil {
				totalChainablePrePush++
			}
		}
		if it.SelectedAction == "keep" || it.SelectedAction == "migrate_secret" {
			rep.SkippedCount++
			continue
		}

		if it.SelectedAction != "unlink" {
			if err := verifyTargetContainmentAndNoSymlink(it.Target, it.Scope, plan.RepoRoot, plan.HomeDir); err != nil {
				return rep, fmt.Errorf("pre-flight %s: %w", it.ID, err)
			}
		}
		itemRoot := plan.HomeDir
		if it.Scope == "repo" {
			itemRoot = plan.RepoRoot
		}

		switch it.SelectedAction {
		case "quarantine":
			allPaths := append([]string{it.Target}, it.DuplicatePaths...)
			for _, p := range allPaths {
				if err := verifyTargetContainmentAndNoSymlink(p, it.Scope, plan.RepoRoot, plan.HomeDir); err != nil {
					return rep, fmt.Errorf("pre-flight %s: %w", it.ID, err)
				}
				info, err := os.Lstat(p)
				if err != nil {
					return rep, fmt.Errorf("pre-flight stat %s: %w", p, err)
				}
				if !info.IsDir() {
					if !info.Mode().IsRegular() {
						return rep, fmt.Errorf("pre-flight quarantine refused non-regular file %s", p)
					}
					if it.SHA256 != "" {
						snap, serr := atomicfile.ReadSnapshot(p)
						if serr != nil {
							return rep, fmt.Errorf("pre-flight snapshot %s: %w", p, serr)
						}
						if !snap.Exists || snap.SHA256 != it.SHA256 {
							return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", p)
						}
					}
				} else if it.Category == "skill" && it.SHA256 != "" {
					snap, serr := readSkillDirCASHash(p)
					if serr != nil {
						return rep, fmt.Errorf("pre-flight snapshot %s: %w", p, serr)
					}
					if !snap.Exists || snap.SHA256 != it.SHA256 {
						return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", p)
					}
				}
				var fileModes map[string]uint32
				if info.IsDir() {
					fileModes, err = collectTreeModes(p)
					if err != nil {
						return rep, fmt.Errorf("pre-flight walk %s: %w", p, err)
					}
				}
				moves = append(moves, moveOp{
					itemID:    it.ID,
					path:      filepath.Clean(p),
					root:      itemRoot,
					isDir:     info.IsDir(),
					mode:      info.Mode().Perm(),
					fileModes: fileModes,
					preSHA:    it.SHA256,
				})
				movedPaths[filepath.Clean(p)] = true
				rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("quarantine %s (%s)", p, it.Category))
			}

		case "strip":
			clean := filepath.Clean(it.Target)
			patchGroups[clean] = append(patchGroups[clean], it)
			patchRootByPath[clean] = itemRoot
			rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("strip %s [%s] from %s", it.Category, it.SubKey, it.Target))

		case "preserve":
			if it.Scope == "repo" && plan.RepoRoot != "" {
				if rel, err := filepath.Rel(plan.RepoRoot, it.Target); err == nil {
					preservePathsToAdd = append(preservePathsToAdd, filepath.ToSlash(rel))
					rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("preserve %s in .opskit.yaml preserve_paths", filepath.ToSlash(rel)))
				}
			}

		case "chain":
			if it.Scope == "repo" {
				if it.PreCommitCommand != nil {
					preCommitCmdsToAdd = append(preCommitCmdsToAdd, *it.PreCommitCommand)
					chainedPreCommitCount++
					chainedPreCommitSHA = it.SHA256
					chainedPreCommitIDs = append(chainedPreCommitIDs, it.ID)
					rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("chain pre_commit_command %q (%q) in .opskit.yaml", it.PreCommitCommand.Name, it.PreCommitCommand.Argv))
				}
				if it.PrePushCommand != nil {
					prePushCmdsToAdd = append(prePushCmdsToAdd, *it.PrePushCommand)
					chainedPrePushCount++
					chainedPrePushSHA = it.SHA256
					chainedPrePushIDs = append(chainedPrePushIDs, it.ID)
					rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("chain pre_push_command %q (%q) in .opskit.yaml", it.PrePushCommand.Name, it.PrePushCommand.Argv))
				}
			}

		case "migrate_local":
			if it.Scope == "repo" && plan.RepoRoot != "" {
				info, err := os.Lstat(it.Target)
				if err != nil {
					return rep, fmt.Errorf("pre-flight stat %s: %w", it.Target, err)
				}
				var dst, cleanupPath string
				var allSkillPaths []string
				var overrideBytes []byte
				if it.Category == "rule" {
					if !info.Mode().IsRegular() {
						return rep, fmt.Errorf("pre-flight migrate_local refused non-regular file %s", it.Target)
					}
					if it.SHA256 != "" {
						snap, serr := atomicfile.ReadSnapshot(it.Target)
						if serr != nil {
							return rep, fmt.Errorf("pre-flight snapshot %s: %w", it.Target, serr)
						}
						if !snap.Exists || snap.SHA256 != it.SHA256 {
							return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", it.Target)
						}
					}
					dst = filepath.Join(plan.RepoRoot, ".opskit", "local-rules", filepath.Base(it.Target))
				} else if it.Category == "skill" {
					var skillMD string
					if info.IsDir() {
						dst = filepath.Join(plan.RepoRoot, ".opskit", "local-skills", filepath.Base(it.Target))
						skillMD = filepath.Join(it.Target, "SKILL.md")
					} else {
						if !info.Mode().IsRegular() {
							return rep, fmt.Errorf("pre-flight migrate_local refused non-regular skill %s", it.Target)
						}
						skillMD = it.Target
					}
					if err := paths.RejectSymlinks(plan.RepoRoot, skillMD); err != nil {
						return rep, fmt.Errorf("pre-flight migrate_local %s: %w", it.Target, err)
					}
					sInfo, serr := os.Lstat(skillMD)
					if serr != nil {
						return rep, fmt.Errorf("pre-flight migrate_local stat %s: %w", skillMD, serr)
					}
					if !sInfo.Mode().IsRegular() {
						return rep, fmt.Errorf("pre-flight migrate_local refused non-regular %s", skillMD)
					}
					rawSkill, _, err := content.ReadBoundedOSFile(skillMD, content.MaxSkillAssetBytes)
					if err != nil {
						return rep, fmt.Errorf("pre-flight migrate_local read %s: %w", skillMD, err)
					}
					if it.SHA256 != "" && atomicfile.SHA256Hex(rawSkill) != it.SHA256 {
						return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", skillMD)
					}
					sName, _, err := content.ParseSkillFrontmatter(string(rawSkill))
					if err != nil {
						return rep, fmt.Errorf("pre-flight migrate_local invalid skill frontmatter in %s: %w", skillMD, err)
					}
					if err := harness.ValidateSkillName(sName); err != nil {
						return rep, fmt.Errorf("pre-flight migrate_local invalid skill name in %s: %w", skillMD, err)
					}
					if coreSkills, cerr := loadCoreSkillNameSet(); cerr == nil && coreSkills[sName] {
						return rep, fmt.Errorf("pre-flight migrate_local refused: skill %q collides with built-in opskit skill", sName)
					}
					if seenSkillNames[sName] {
						return rep, fmt.Errorf("pre-flight migrate_local refused: multiple skills share frontmatter name %q", sName)
					}
					seenSkillNames[sName] = true
					if !info.IsDir() {
						skillDir := filepath.Join(plan.RepoRoot, ".opskit", "local-skills", sName)
						dst = filepath.Join(skillDir, "SKILL.md")
						cleanupPath = skillDir
					}
					allSkillPaths = it.DuplicatePaths
				} else if it.Category == "agent" {
					if !info.Mode().IsRegular() {
						return rep, fmt.Errorf("pre-flight migrate_local refused non-regular agent %s", it.Target)
					}
					rawAgent, _, err := content.ReadBoundedOSFile(it.Target, content.MaxSkillAssetBytes)
					if err != nil {
						return rep, fmt.Errorf("pre-flight migrate_local read %s: %w", it.Target, err)
					}
					if it.SHA256 != "" && atomicfile.SHA256Hex(rawAgent) != it.SHA256 {
						return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", it.Target)
					}
					ext := filepath.Ext(it.Target)
					stem := strings.TrimSuffix(filepath.Base(it.Target), ext)
					normBytes, agName, nerr := normalizeAgentForLocalMigration(rawAgent, ext, stem)
					if nerr != nil {
						return rep, fmt.Errorf("pre-flight migrate_local invalid agent %s: %w", it.Target, nerr)
					}
					if seenAgentNames[agName] {
						return rep, fmt.Errorf("pre-flight migrate_local refused: agent %q already exists or collides", agName)
					}
					seenAgentNames[agName] = true
					dst = filepath.Join(plan.RepoRoot, ".opskit", "local-agents", agName+".md")
					overrideBytes = normBytes
				}
				if dst != "" {
					cleanDst := filepath.Clean(dst)
					checkDst := cleanDst
					if cleanupPath != "" {
						checkDst = filepath.Clean(cleanupPath)
					}
					if seenCopyDst[checkDst] {
						return rep, fmt.Errorf("pre-flight migrate_local refused: multiple items target the same destination %s", checkDst)
					}
					if err := paths.RejectSymlinks(plan.RepoRoot, checkDst); err != nil {
						return rep, fmt.Errorf("pre-flight migrate_local %s: %w", checkDst, err)
					}
					if _, err := os.Lstat(checkDst); err == nil {
						return rep, fmt.Errorf("pre-flight migrate_local refused: destination %s already exists", checkDst)
					}
					var primaryModes map[string]uint32
					if info.IsDir() {
						primaryModes, err = collectTreeModes(it.Target)
						if err != nil {
							return rep, fmt.Errorf("pre-flight walk %s: %w", it.Target, err)
						}
					}
					seenCopyDst[checkDst] = true
					copyLocals = append(copyLocals, copyLocalOp{
						itemID:        it.ID,
						src:           filepath.Clean(it.Target),
						dst:           cleanDst,
						cleanupPath:   checkDst,
						isDir:         info.IsDir(),
						mode:          info.Mode().Perm(),
						fileModes:     primaryModes,
						overrideBytes: overrideBytes,
					})
					moves = append(moves, moveOp{
						itemID:    it.ID,
						path:      filepath.Clean(it.Target),
						root:      plan.RepoRoot,
						isDir:     info.IsDir(),
						mode:      info.Mode().Perm(),
						fileModes: primaryModes,
						preSHA:    it.SHA256,
					})
					for _, sp := range allSkillPaths {
						if err := verifyTargetContainmentAndNoSymlink(sp, it.Scope, plan.RepoRoot, plan.HomeDir); err != nil {
							return rep, fmt.Errorf("pre-flight migrate_local %s: %w", sp, err)
						}
						spInfo, serr := os.Lstat(sp)
						if serr != nil {
							return rep, fmt.Errorf("pre-flight stat %s: %w", sp, serr)
						}
						var spModes map[string]uint32
						if spInfo.IsDir() {
							if it.SHA256 != "" {
								snap, cerr := readSkillDirCASHash(sp)
								if cerr != nil {
									return rep, fmt.Errorf("pre-flight snapshot %s: %w", sp, cerr)
								}
								if !snap.Exists || snap.SHA256 != it.SHA256 {
									return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", sp)
								}
							}
							spModes, err = collectTreeModes(sp)
							if err != nil {
								return rep, fmt.Errorf("pre-flight walk %s: %w", sp, err)
							}
						} else {
							if !spInfo.Mode().IsRegular() {
								return rep, fmt.Errorf("pre-flight migrate_local refused non-regular %s", sp)
							}
							if it.SHA256 != "" {
								snap, cerr := atomicfile.ReadSnapshot(sp)
								if cerr != nil {
									return rep, fmt.Errorf("pre-flight snapshot %s: %w", sp, cerr)
								}
								if !snap.Exists || snap.SHA256 != it.SHA256 {
									return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", sp)
								}
							}
						}
						moves = append(moves, moveOp{
							itemID:    it.ID,
							path:      filepath.Clean(sp),
							root:      plan.RepoRoot,
							isDir:     spInfo.IsDir(),
							mode:      spInfo.Mode().Perm(),
							fileModes: spModes,
							preSHA:    it.SHA256,
						})
					}
					rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("migrate_local %s -> %s", it.Target, cleanDst))
				}
			}

		case "migrate_agents_md":
			cp := it
			migrateAgentsMDItem = &cp
			rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("migrate_agents_md %s -> AGENTS.md", it.Target))

		case "unlink":
			linkTarget, preSHA, err := verifySymlinkUnlinkPreFlight(it.Target, it.Scope, plan.RepoRoot, plan.HomeDir, it.SymlinkTarget, it.SHA256)
			if err != nil {
				return rep, fmt.Errorf("pre-flight %s: %w", it.ID, err)
			}
			unlinks = append(unlinks, unlinkOp{
				itemID:     it.ID,
				scope:      it.Scope,
				path:       filepath.Clean(it.Target),
				root:       itemRoot,
				linkTarget: linkTarget,
				preSHA:     preSHA,
			})
			rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("unlink symlink %s -> %s", it.Target, linkTarget))
		}
	}

	// Collect selected recommended packs (repo scope only).
	var packsToAdd []string
	if opts.Scope != ScopeMachine && plan.RepoRoot != "" {
		for _, rp := range plan.RecommendedPacks {
			if rp.Selected {
				packsToAdd = append(packsToAdd, rp.Pack)
				rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("enable pack %q in .opskit.yaml", rp.Pack))
			}
		}
	}

	// Compute all coalesced file patches in memory with fresh CAS snapshots.
	var filePatches []filePatchOp
	patchPaths := make([]string, 0, len(patchGroups))
	for p := range patchGroups {
		patchPaths = append(patchPaths, p)
	}
	sort.Strings(patchPaths)

	for _, p := range patchPaths {
		items := patchGroups[p]
		if err := paths.RejectSymlinks(patchRootByPath[p], p); err != nil {
			return rep, err
		}
		snap, err := atomicfile.ReadSnapshot(p)
		if err != nil {
			return rep, fmt.Errorf("snapshot %s: %w", p, err)
		}
		if !snap.Exists {
			return rep, fmt.Errorf("target %s disappeared since scan", p)
		}
		for _, it := range items {
			if it.SHA256 != "" && it.SHA256 != snap.SHA256 {
				return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", p)
			}
		}
		cur := snap.Bytes
		perm := os.FileMode(0o644)
		if info, err := os.Lstat(p); err == nil && info.Mode().Perm() != 0 {
			perm = info.Mode().Perm()
		}
		if hs, ok := hookByPath[p]; ok && hs.Perm == 0o600 {
			perm = 0o600
		}
		if ms, ok := mcpByPath[p]; ok && ms.Perm == 0o600 {
			perm = 0o600
		}
		var ids []string
		for _, it := range items {
			ids = append(ids, it.ID)
			switch it.Category {
			case "hook":
				hs, ok := hookByPath[p]
				if !ok {
					return rep, fmt.Errorf("no hook surface registered for %s", p)
				}
				if it.HookCommand == "" || (it.HookEvent == "" && hs.Kind != "kimi_toml") {
					return rep, fmt.Errorf("item %s: missing structured hook_event/hook_command", it.ID)
				}
				wantGroup, wantEv, wantCmd := it.HookGroup, it.HookEvent, it.HookCommand
				cur, err = harness.StripHookEntries(cur, hs, func(g, ev, cmd string) bool {
					return g == wantGroup && ev == wantEv && cmd == wantCmd
				})
				if err != nil {
					return rep, fmt.Errorf("strip hook from %s: %w", p, err)
				}

			case "mcp":
				ms, ok := mcpByPath[p]
				if !ok {
					return rep, fmt.Errorf("no MCP surface registered for %s", p)
				}
				if it.MCPName == "" {
					return rep, fmt.Errorf("item %s: missing structured mcp_name", it.ID)
				}
				if len(it.MCPSectionPath) > 0 {
					ms.SectionPath = slices.Clone(it.MCPSectionPath)
					ms.LegacySectionPaths = nil
					ms.SkipContainerKeys = nil
				}
				cur, err = harness.StripMCPSurfaceKeys(cur, ms, it.ProjectPath, []string{it.MCPName})
				if err != nil {
					return rep, fmt.Errorf("strip MCP %q from %s: %w", it.MCPName, p, err)
				}

			case "plugin":
				if it.PluginID == "" {
					return rep, fmt.Errorf("item %s: missing structured plugin_id", it.ID)
				}
				cur, err = formats.PatchJSON(cur, []string{"enabledPlugins"}, nil, []string{it.PluginID})
				if err != nil {
					return rep, fmt.Errorf("strip plugin %q from %s: %w", it.PluginID, p, err)
				}
				if strings.TrimSpace(it.Marketplace) != "" {
					cur, err = formats.PatchJSON(cur, []string{"extraKnownMarketplaces"}, nil, []string{it.Marketplace})
					if err != nil {
						return rep, fmt.Errorf("strip marketplace %q from %s: %w", it.Marketplace, p, err)
					}
				}

			case "gitignore":
				if it.GitignoreLine == "" {
					return rep, fmt.Errorf("item %s: missing structured gitignore_line", it.ID)
				}
				cur = stripGitignoreLine(cur, it.GitignoreLine)
			}
		}
		if !bytes.Equal(atomicfile.NormalizeLF(cur), atomicfile.NormalizeLF(snap.Bytes)) {
			// When stripping leaves repo .claude/settings.json empty ({}) or .codex/config.toml
			// contentless (empty or comments/whitespace-only), convert to a reversible move_file
			// quarantine instead of writing a dead empty config file.
			if kind, rel, ok := isQuarantinableEmptyRepoConfig(plan.RepoRoot, p); ok && !movedPaths[p] && isContentlessConfig(kind, cur) {
				moves = append(moves, moveOp{
					itemID: strings.Join(ids, ","),
					path:   p,
					root:   plan.RepoRoot,
					isDir:  false,
					mode:   perm,
					preSHA: snap.SHA256,
				})
				movedPaths[p] = true
				rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("quarantine %s (empty after strip)", rel))
			} else {
				filePatches = append(filePatches, filePatchOp{
					path:      p,
					perm:      perm,
					preBytes:  snap.Bytes,
					preSHA256: snap.SHA256,
					preExists: true,
					newBytes:  cur,
					itemIDs:   ids,
				})
			}
		}
	}

	// Coalesce .opskit.yaml edits (preserve_paths, packs, pre_commit_commands, pre_push_commands) using PatchYAML.
	if opts.Scope != ScopeMachine && plan.RepoRoot != "" &&
		(len(preservePathsToAdd) > 0 || len(packsToAdd) > 0 || len(preCommitCmdsToAdd) > 0 || len(prePushCmdsToAdd) > 0) {
		opskitPath := filepath.Clean(filepath.Join(plan.RepoRoot, ".opskit.yaml"))
		if err := paths.RejectSymlinks(plan.RepoRoot, opskitPath); err != nil {
			return rep, err
		}
		snap, err := atomicfile.ReadSnapshot(opskitPath)
		if err != nil {
			return rep, fmt.Errorf("snapshot %s: %w", opskitPath, err)
		}
		updatedYAML, err := buildUpdatedOpskitYAML(snap.Bytes, snap.Exists, plan.RecommendedProfile, plan.PublicRepo, preservePathsToAdd, packsToAdd, preCommitCmdsToAdd, prePushCmdsToAdd)
		if err != nil {
			return rep, fmt.Errorf("prepare .opskit.yaml: %w", err)
		}
		// Schema-validate the resulting .opskit.yaml in memory before touching disk!
		if _, err := formats.LoadOpskitYAML(updatedYAML); err != nil {
			return rep, fmt.Errorf("validate updated .opskit.yaml: %w", err)
		}
		filePatches = append(filePatches, filePatchOp{
			path:      opskitPath,
			perm:      0o644,
			preBytes:  snap.Bytes,
			preSHA256: snap.SHA256,
			preExists: snap.Exists,
			newBytes:  updatedYAML,
			itemIDs:   []string{"opskit.yaml"},
		})
	}

	// When ALL custom commands in .githooks/{pre-commit,pre-push} were chained into .opskit.yaml,
	// replace the hook with the canonical opskit shim inside Stage 1 (with 0600 snapshot + CAS rollback)
	// so Stage 2 --git-gate succeeds without clobbering.
	if opts.Scope != ScopeMachine && plan.RepoRoot != "" {
		for _, hc := range []struct {
			name    string
			chained int
			total   int
			sha     string
			ids     []string
		}{
			{"pre-commit", chainedPreCommitCount, totalChainablePreCommit, chainedPreCommitSHA, chainedPreCommitIDs},
			{"pre-push", chainedPrePushCount, totalChainablePrePush, chainedPrePushSHA, chainedPrePushIDs},
		} {
			if hc.chained == 0 {
				continue
			}
			if hc.chained != hc.total {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf(".githooks/%s left intact because not all custom %s commands were chained", hc.name, hc.name))
				continue
			}
			hookPath := filepath.Clean(filepath.Join(plan.RepoRoot, ".githooks", hc.name))
			if err := paths.RejectSymlinks(plan.RepoRoot, hookPath); err != nil {
				return rep, err
			}
			hSnap, err := atomicfile.ReadSnapshot(hookPath)
			if err != nil {
				return rep, fmt.Errorf("snapshot %s: %w", hookPath, err)
			}
			if hSnap.Exists {
				if hc.sha != "" && hSnap.SHA256 != hc.sha {
					return rep, fmt.Errorf("CAS mismatch on %s (modified concurrently since scan)", hookPath)
				}
				shimBytes := []byte(gitgate.RenderHookShim("opskit", hc.name))
				if !bytes.Equal(atomicfile.NormalizeLF(hSnap.Bytes), atomicfile.NormalizeLF(shimBytes)) {
					filePatches = append(filePatches, filePatchOp{
						path:      hookPath,
						perm:      0o755,
						preBytes:  hSnap.Bytes,
						preSHA256: hSnap.SHA256,
						preExists: true,
						newBytes:  shimBytes,
						itemIDs:   hc.ids,
					})
					rep.ActionsTaken = append(rep.ActionsTaken, fmt.Sprintf("replace chained %s with canonical opskit shim (reversible via quarantine)", hookPath))
				}
			}
		}
	}

	// Prepare migrate_agents_md edits (CLAUDE.md -> AGENTS.md + "@AGENTS.md\n") if selected.
	if migrateAgentsMDItem != nil && plan.RepoRoot != "" {
		claudePath := filepath.Clean(migrateAgentsMDItem.Target)
		agentsPath := filepath.Clean(filepath.Join(plan.RepoRoot, "AGENTS.md"))
		if err := paths.RejectSymlinks(plan.RepoRoot, claudePath); err != nil {
			return rep, err
		}
		if err := paths.RejectSymlinks(plan.RepoRoot, agentsPath); err != nil {
			return rep, err
		}
		cSnap, err := atomicfile.ReadSnapshot(claudePath)
		if err != nil {
			return rep, err
		}
		if migrateAgentsMDItem.SHA256 != "" && cSnap.SHA256 != migrateAgentsMDItem.SHA256 {
			return rep, fmt.Errorf("CAS mismatch on CLAUDE.md since scan")
		}
		aSnap, err := atomicfile.ReadSnapshot(agentsPath)
		if err != nil {
			return rep, err
		}
		var newAgents []byte
		if aSnap.Exists && len(bytes.TrimSpace(aSnap.Bytes)) > 0 {
			newAgents = append(bytes.TrimRight(aSnap.Bytes, "\n"), '\n', '\n')
			newAgents = append(newAgents, bytes.TrimSpace(cSnap.Bytes)...)
			newAgents = append(newAgents, '\n')
		} else {
			newAgents = append(bytes.TrimSpace(cSnap.Bytes), '\n')
		}
		filePatches = append(filePatches,
			filePatchOp{
				path:      agentsPath,
				perm:      0o644,
				preBytes:  aSnap.Bytes,
				preSHA256: aSnap.SHA256,
				preExists: aSnap.Exists,
				newBytes:  newAgents,
				itemIDs:   []string{migrateAgentsMDItem.ID},
			},
			filePatchOp{
				path:      claudePath,
				perm:      0o644,
				preBytes:  cSnap.Bytes,
				preSHA256: cSnap.SHA256,
				preExists: true,
				newBytes:  []byte("@AGENTS.md\n"),
				itemIDs:   []string{migrateAgentsMDItem.ID},
			},
		)
	}

	var repoUnlinkPaths []string
	if plan.RepoRoot != "" {
		for _, u := range unlinks {
			if u.scope == "repo" {
				repoUnlinkPaths = append(repoUnlinkPaths, u.path)
			}
		}
	}

	rep.AppliedCount = len(moves) + len(filePatches) + len(unlinks)
	if opts.DryRun {
		for _, rel := range findTrackedGitPaths(plan.RepoRoot, repoUnlinkPaths) {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("symlink %s is tracked in the git index; after unlinking, run `git rm --cached %s` so `opskit doctor` (git.symlinks) passes cleanly", rel, rel))
		}
		return rep, nil
	}
	if rep.AppliedCount == 0 && len(copyLocals) == 0 {
		// Nothing to consolidate in Stage 1; still run optional Stage 2 if requested.
		return runStage2Finalization(ctx, opts, plan, dataDir, false, rep)
	}

	// Stage 1 Phase 1: create quarantine directory (0700) + write-ahead manifest.json (0600).
	qid := newQuarantineID()
	archiveDir := filepath.Join(dataDir, "quarantine", qid)
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return rep, fmt.Errorf("mkdir quarantine dir %s: %w", archiveDir, err)
	}
	manifestPath := filepath.Join(archiveDir, "manifest.json")
	manifest := QuarantineManifest{
		Version:      1,
		ID:           qid,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		Status:       "in_progress",
		Scope:        plan.Scope,
		RepoRoot:     plan.RepoRoot,
		HomeDir:      plan.HomeDir,
		ArchiveDir:   archiveDir,
		ManifestPath: manifestPath,
		Entries:      []QuarantineEntry{},
	}

	// Pre-populate manifest entries and save 0600 pre-mutation snapshots before touching live paths.
	snapDir := filepath.Join(archiveDir, "snapshots")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return rep, err
	}
	for _, cl := range copyLocals {
		origPath := cl.dst
		isDirEntry := cl.isDir
		if cl.cleanupPath != "" && cl.cleanupPath != cl.dst {
			origPath = cl.cleanupPath
			isDirEntry = true
		}
		manifest.Entries = append(manifest.Entries, QuarantineEntry{
			ItemID:       cl.itemID,
			Kind:         "create_file",
			OriginalPath: origPath,
			IsDir:        isDirEntry,
			State:        "pending",
		})
	}
	for i, fp := range filePatches {
		kind := "patch_file"
		backupPath := ""
		if !fp.preExists {
			kind = "create_file"
		} else {
			backupPath = filepath.Join(snapDir, fmt.Sprintf("patch-%03d-%s.bak", i, filepath.Base(fp.path)))
			if err := atomicfile.WriteAtomic(backupPath, fp.preBytes, 0o600, atomicfile.WriteOptions{}); err != nil {
				return rep, fmt.Errorf("write snapshot %s: %w", backupPath, err)
			}
		}
		manifest.Entries = append(manifest.Entries, QuarantineEntry{
			ItemID:       strings.Join(fp.itemIDs, ","),
			Kind:         kind,
			OriginalPath: fp.path,
			BackupPath:   backupPath,
			PreSHA256:    fp.preSHA256,
			Mode:         uint32(fp.perm),
			State:        "pending",
		})
	}
	for i, mv := range moves {
		kind := "move_file"
		if mv.isDir {
			kind = "move_dir"
		}
		dst := filepath.Join(archiveDir, "moved", fmt.Sprintf("%03d-%s", i, filepath.Base(mv.path)))
		manifest.Entries = append(manifest.Entries, QuarantineEntry{
			ItemID:       mv.itemID,
			Kind:         kind,
			OriginalPath: mv.path,
			BackupPath:   dst,
			PreSHA256:    mv.preSHA,
			Mode:         uint32(mv.mode),
			IsDir:        mv.isDir,
			FileModes:    mv.fileModes,
			State:        "pending",
		})
	}
	for _, u := range unlinks {
		manifest.Entries = append(manifest.Entries, QuarantineEntry{
			ItemID:        u.itemID,
			Kind:          "unlink_symlink",
			OriginalPath:  u.path,
			SymlinkTarget: u.linkTarget,
			PreSHA256:     u.preSHA,
			State:         "pending",
		})
	}
	if err := writeQuarantineManifest(manifestPath, manifest); err != nil {
		return rep, err
	}

	// Execute Stage 1 operations sequentially; rollback in reverse order on any error.
	entryIdx := 0
	var execErr error

	for _, cl := range copyLocals {
		filePerm := cl.mode
		if filePerm == 0 {
			filePerm = 0o644
		}
		var copyErr error
		if len(cl.overrideBytes) > 0 && !cl.isDir {
			copyErr = atomicfile.WriteAtomic(cl.dst, cl.overrideBytes, filePerm, atomicfile.WriteOptions{})
		} else {
			copyErr = copyTreeNoSymlinks(cl.src, cl.dst, cl.isDir, filePerm, 0o755, cl.fileModes)
		}
		if copyErr != nil {
			removeTarget := cl.dst
			if cl.cleanupPath != "" {
				removeTarget = cl.cleanupPath
			}
			_ = os.RemoveAll(removeTarget)
			manifest.Entries[entryIdx].State = "failed"
			manifest.Entries[entryIdx].Error = copyErr.Error()
			execErr = fmt.Errorf("copy local %s -> %s: %w", cl.src, cl.dst, copyErr)
			break
		}
		if !cl.isDir {
			if snap, serr := atomicfile.ReadSnapshot(cl.dst); serr == nil && snap.Exists {
				manifest.Entries[entryIdx].PostSHA256 = snap.SHA256
			}
		}
		manifest.Entries[entryIdx].State = "applied"
		entryIdx++
	}

	if execErr == nil {
		for _, fp := range filePatches {
			if err := atomicfile.WriteAtomic(fp.path, fp.newBytes, fp.perm, atomicfile.WriteOptions{
				CheckCAS:       true,
				ExpectedSHA256: fp.preSHA256,
			}); err != nil {
				manifest.Entries[entryIdx].State = "failed"
				manifest.Entries[entryIdx].Error = err.Error()
				execErr = fmt.Errorf("patch %s: %w", fp.path, err)
				break
			}
			manifest.Entries[entryIdx].PostSHA256 = atomicfile.SHA256Hex(fp.newBytes)
			manifest.Entries[entryIdx].State = "applied"
			entryIdx++
		}
	}

	if execErr == nil {
		for _, mv := range moves {
			dst := manifest.Entries[entryIdx].BackupPath
			if err := moveToQuarantineSecure(mv.root, mv.path, dst, mv.isDir, mv.preSHA, mv.fileModes); err != nil {
				manifest.Entries[entryIdx].State = "failed"
				manifest.Entries[entryIdx].Error = err.Error()
				execErr = fmt.Errorf("quarantine %s: %w", mv.path, err)
				break
			}
			manifest.Entries[entryIdx].State = "applied"
			entryIdx++
		}
	}

	if execErr == nil {
		for _, u := range unlinks {
			if err := unlinkSymlinkSecure(u.root, u.path, u.linkTarget); err != nil {
				manifest.Entries[entryIdx].State = "failed"
				manifest.Entries[entryIdx].Error = err.Error()
				execErr = fmt.Errorf("unlink %s: %w", u.path, err)
				break
			}
			manifest.Entries[entryIdx].State = "applied"
			entryIdx++
		}
	}

	if execErr != nil {
		// Reverse-order CAS auto-rollback of all prior applied steps.
		rollbackFailed := false
		for i := entryIdx - 1; i >= 0; i-- {
			if manifest.Entries[i].State != "applied" {
				continue
			}
			if rerr := rollbackEntry(manifest, manifest.Entries[i], false); rerr != nil {
				manifest.Entries[i].State = "rollback_failed"
				manifest.Entries[i].Error = rerr.Error()
				rollbackFailed = true
			} else {
				manifest.Entries[i].State = "rolled_back"
			}
		}
		if rollbackFailed {
			manifest.Status = "partial_failure"
		} else {
			manifest.Status = "rolled_back"
		}
		_ = writeQuarantineManifest(manifestPath, manifest)
		rep.QuarantineID = qid
		rep.ManifestPath = manifestPath
		return rep, fmt.Errorf("adopt Stage 1 failed (%s, manifest=%s): %w", manifest.Status, manifestPath, execErr)
	}

	// Pin trusted-hooks.json when chaining pre_commit_commands / pre_push_commands and caller consented.
	pinnedHooks := false
	if (len(preCommitCmdsToAdd) > 0 || len(prePushCmdsToAdd) > 0) && opts.TrustHooks && plan.RepoRoot != "" {
		if err := pinRepoTrustedHooks(dataDir, plan.RepoRoot); err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("could not pin trusted-hooks.json: %v", err))
		} else {
			pinnedHooks = true
		}
	}

	manifest.Status = "committed"
	if err := writeQuarantineManifest(manifestPath, manifest); err != nil {
		return rep, err
	}
	rep.QuarantineID = qid
	rep.ManifestPath = manifestPath

	for _, rel := range findTrackedGitPaths(plan.RepoRoot, repoUnlinkPaths) {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("unlinked symlink %s is still tracked in the git index; run `git rm --cached %s` so `opskit doctor` (git.symlinks) passes cleanly", rel, rel))
	}

	if opts.Scope != ScopeMachine && plan.RepoRoot != "" && !opts.RunSync && dataDir != "" {
		opskitPath := filepath.Join(plan.RepoRoot, ".opskit.yaml")
		if err := paths.RejectSymlinks(plan.RepoRoot, opskitPath); err == nil {
			if raw, rerr := os.ReadFile(opskitPath); rerr == nil {
				if cfg, lerr := formats.LoadOpskitYAML(raw); lerr == nil {
					if _, uerr := repos.Upsert(ctx, dataDir, repos.Entry{
						Root:       plan.RepoRoot,
						Slug:       repoSlug,
						Projection: harness.EffectiveProjection(cfg),
						PublicRepo: cfg.PublicRepo,
					}); uerr != nil {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("could not register repo in repos.json: %v", uerr))
					}
				}
			}
		}
	}

	return runStage2Finalization(ctx, opts, plan, dataDir, pinnedHooks, rep)
}

func pinRepoTrustedHooks(dataDir, repoRoot string) error {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(repoRoot) == "" {
		return nil
	}
	opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
	if err := paths.RejectSymlinks(repoRoot, opskitPath); err != nil {
		return err
	}
	raw, err := os.ReadFile(opskitPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	cfg, err := formats.LoadOpskitYAML(raw)
	if err != nil {
		return err
	}
	if cfg.Policy == nil || (len(cfg.Policy.PreCommitCommands) == 0 && len(cfg.Policy.PrePushCommands) == 0) {
		return nil
	}
	_, err = gitgate.RecordTrustedHooksAll(dataDir, repoRoot, cfg.Policy.PreCommitCommands, cfg.Policy.PrePushCommands)
	return err
}

func runStage2Finalization(ctx context.Context, opts ApplyOptions, plan Plan, dataDir string, pinnedHooks bool, rep ApplyReport) (ApplyReport, error) {
	if !opts.RunSync && !opts.RunGitGate {
		return rep, nil
	}
	rep.Stage2Ran = true
	refused := ""
	resolver := opts.Resolver
	if resolver.GOOS == "" && resolver.HomeDir == nil {
		resolver = paths.Default()
	}
	if opts.RunSync && len(opts.Adapters) > 0 {
		eng := syncer.NewEngine(opts.Adapters, resolver, syncer.NewFileLedgerStore())
		syncOpts := syncer.Options{
			RepoRoot:    plan.RepoRoot,
			HomeDir:     plan.HomeDir,
			RepoOnly:    opts.Scope == ScopeRepo,
			MachineOnly: opts.Scope == ScopeMachine,
		}
		res, err := eng.Apply(ctx, syncOpts)
		if err != nil {
			rep.Stage2Error = fmt.Sprintf("Stage 2 sync failed (Stage 1 committed; run `opskit sync` or `opskit adopt --restore %s`): %v", rep.QuarantineID, err)
			return rep, nil
		}
		if lines := syncer.RefusalLines(res.Items); len(lines) > 0 {
			// A refusal is reported, and git-gate is still installed: the gate guards the rest.
			refused = fmt.Sprintf("Stage 2 sync refused %d target(s) (Stage 1 committed; the rest was synced): %s", len(lines), strings.Join(lines, "; "))
		}
	}
	report := func(msg string) (ApplyReport, error) {
		rep.Stage2Error = strings.TrimPrefix(refused+"; "+msg, "; ")
		return rep, nil
	}
	if opts.RunGitGate && opts.Scope != ScopeMachine && plan.RepoRoot != "" {
		if opts.TrustHooks && !pinnedHooks && dataDir != "" {
			if terr := pinRepoTrustedHooks(dataDir, plan.RepoRoot); terr != nil {
				return report(fmt.Sprintf("Stage 2 trusted-hooks pin failed: %v", terr))
			}
		}
		backupDir := ""
		if dataDir != "" {
			backupDir = filepath.Join(dataDir, "backups")
		}
		if _, err := gitgate.InstallWithOptions(plan.RepoRoot, "opskit", gitgate.InstallOptions{BackupDir: backupDir}); err != nil {
			return report(fmt.Sprintf("Stage 2 git-gate install failed (Stage 1 committed): %v", err))
		}
	}
	rep.Stage2Error = refused
	return rep, nil
}

// ListQuarantine returns all quarantine manifests under <dataDir>/quarantine sorted newest-first.
func ListQuarantine(dataDir string) ([]QuarantineManifest, error) {
	return ListQuarantineWithMarkers(dataDir, nil)
}

// ListQuarantineWithMarkers returns all quarantine manifests sorted newest-first and annotates
// active applied entries whose quarantined backup still contains any of preserveMarkers.
func ListQuarantineWithMarkers(dataDir string, preserveMarkers []string) ([]QuarantineManifest, error) {
	qRoot := filepath.Join(strings.TrimSpace(dataDir), "quarantine")
	entries, err := os.ReadDir(qRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	cleanMarkers := make([]string, 0, len(preserveMarkers))
	for _, mk := range preserveMarkers {
		if t := strings.TrimSpace(mk); t != "" {
			cleanMarkers = append(cleanMarkers, t)
		}
	}
	var out []QuarantineManifest
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		mp := filepath.Join(qRoot, e.Name(), "manifest.json")
		raw, err := os.ReadFile(mp)
		if err != nil {
			continue
		}
		var m QuarantineManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if len(cleanMarkers) > 0 {
			for i := range m.Entries {
				ent := &m.Entries[i]
				if ent.State != "applied" && ent.State != "rollback_failed" {
					continue
				}
				if strings.TrimSpace(ent.BackupPath) == "" {
					continue
				}
				if matched := findPreserveMarkersOnDisk(ent.BackupPath, cleanMarkers); len(matched) > 0 {
					ent.PreserveMarkers = matched
				}
			}
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func findPreserveMarkersOnDisk(targetPath string, markers []string) []string {
	if len(markers) == 0 || strings.TrimSpace(targetPath) == "" {
		return nil
	}
	info, err := os.Lstat(targetPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	found := map[string]bool{}
	collect := func(p string) {
		st, lerr := os.Lstat(p)
		if lerr != nil || st.IsDir() || !st.Mode().IsRegular() || st.Size() > maxRefSurfaceBytes {
			return
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil || bytes.IndexByte(data, 0) >= 0 {
			return
		}
		text := string(data)
		for _, mk := range markers {
			if strings.Contains(text, mk) {
				found[mk] = true
			}
		}
	}
	if !info.IsDir() {
		collect(targetPath)
	} else {
		filesChecked := 0
		_ = filepath.WalkDir(targetPath, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if filesChecked >= maxRefSurfaceFiles {
				return fs.SkipAll
			}
			filesChecked++
			collect(p)
			return nil
		})
	}
	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for mk := range found {
		out = append(out, mk)
	}
	sort.Strings(out)
	return out
}

// RestoreQuarantine restores a previously committed, partially-restored, or partially-failed
// quarantine batch in reverse order with CAS conflict protection unless opts.Force is true.
// In DryRun mode it inspects all selected entries without aborting on the first collision,
// populating RestoreReport.Conflicts alongside ready RestoreReport.RestoredPaths.
func RestoreQuarantine(dataDir, id string, opts RestoreOptions) (RestoreReport, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" || strings.ContainsAny(cleanID, `/\`) || strings.Contains(cleanID, "..") {
		return RestoreReport{}, fmt.Errorf("invalid quarantine ID %q", id)
	}
	mp := filepath.Join(strings.TrimSpace(dataDir), "quarantine", cleanID, "manifest.json")
	raw, err := os.ReadFile(mp)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("read quarantine manifest %s: %w", mp, err)
	}
	var manifest QuarantineManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return RestoreReport{}, fmt.Errorf("parse quarantine manifest: %w", err)
	}
	selectedIdx, err := matchRestoreEntries(manifest, opts.Paths)
	if err != nil {
		return RestoreReport{ID: cleanID, DryRun: opts.DryRun}, err
	}

	rep := RestoreReport{ID: cleanID, DryRun: opts.DryRun}
	var candidateOrder []int
	for i := len(manifest.Entries) - 1; i >= 0; i-- {
		e := manifest.Entries[i]
		if e.State != "applied" && e.State != "rollback_failed" {
			continue
		}
		if selectedIdx != nil && !selectedIdx[i] {
			continue
		}
		candidateOrder = append(candidateOrder, i)
	}

	if opts.DryRun {
		for _, i := range candidateOrder {
			e := manifest.Entries[i]
			if _, perr := preflightRollbackEntry(manifest, e, opts.Force); perr != nil {
				rep.Conflicts = append(rep.Conflicts, RestoreConflict{
					OriginalPath: e.OriginalPath,
					Kind:         e.Kind,
					ItemID:       e.ItemID,
					Reason:       perr.Error(),
				})
				continue
			}
			rep.RestoredCount++
			rep.RestoredPaths = append(rep.RestoredPaths, e.OriginalPath)
		}
		if len(rep.Conflicts) > 0 {
			c0 := rep.Conflicts[0]
			return rep, fmt.Errorf("restore %s: %s (%d total conflict(s); see report or pass --path)", c0.OriginalPath, c0.Reason, len(rep.Conflicts))
		}
		return rep, nil
	}

	// Preflight all selected entries before mutating disk so mid-batch collisions stay atomic.
	for _, i := range candidateOrder {
		e := manifest.Entries[i]
		if _, perr := preflightRollbackEntry(manifest, e, opts.Force); perr != nil {
			rep.Conflicts = append(rep.Conflicts, RestoreConflict{
				OriginalPath: e.OriginalPath,
				Kind:         e.Kind,
				ItemID:       e.ItemID,
				Reason:       perr.Error(),
			})
		}
	}
	if len(rep.Conflicts) > 0 {
		c0 := rep.Conflicts[0]
		return rep, fmt.Errorf("restore %s: %s (%d total conflict(s); see report or pass --path)", c0.OriginalPath, c0.Reason, len(rep.Conflicts))
	}

	for _, i := range candidateOrder {
		e := manifest.Entries[i]
		if err := rollbackEntry(manifest, e, opts.Force); err != nil {
			if rep.RestoredCount > 0 {
				_ = writeQuarantineManifest(mp, manifest)
			}
			return rep, fmt.Errorf("restore %s: %w", e.OriginalPath, err)
		}
		manifest.Entries[i].State = "restored"
		rep.RestoredCount++
		rep.RestoredPaths = append(rep.RestoredPaths, e.OriginalPath)
	}

	remainingApplied := false
	for _, e := range manifest.Entries {
		if e.State == "applied" || e.State == "rollback_failed" {
			remainingApplied = true
			break
		}
	}
	if remainingApplied {
		manifest.Status = "partially_restored"
	} else {
		manifest.Status = "restored"
	}
	if err := writeQuarantineManifest(mp, manifest); err != nil {
		return rep, err
	}
	return rep, nil
}

func matchRestoreEntries(manifest QuarantineManifest, filterPaths []string) (map[int]bool, error) {
	if len(filterPaths) == 0 {
		return nil, nil
	}
	matched := map[int]bool{}
	for _, rawFilter := range filterPaths {
		trimmed := strings.TrimSpace(rawFilter)
		if trimmed == "" {
			return nil, fmt.Errorf("--path cannot be empty")
		}
		var candidates []string
		normInput := strings.ReplaceAll(trimmed, `\`, "/")
		if strings.HasPrefix(normInput, "~/") && strings.TrimSpace(manifest.HomeDir) != "" {
			candidates = append(candidates, filepath.Clean(filepath.Join(manifest.HomeDir, filepath.FromSlash(strings.TrimPrefix(normInput, "~/")))))
		} else if filepath.IsAbs(trimmed) {
			candidates = append(candidates, filepath.Clean(trimmed))
		} else {
			if strings.TrimSpace(manifest.RepoRoot) != "" {
				candidates = append(candidates, filepath.Clean(filepath.Join(manifest.RepoRoot, filepath.FromSlash(normInput))))
			}
			if abs, err := filepath.Abs(trimmed); err == nil {
				candidates = append(candidates, filepath.Clean(abs))
			}
		}
		hitCount := 0
		for i, e := range manifest.Entries {
			if e.State != "applied" && e.State != "rollback_failed" {
				continue
			}
			origClean := filepath.Clean(e.OriginalPath)
			for _, cand := range candidates {
				if origClean == cand || isProperDescendantPath(cand, origClean) || isProperDescendantPath(origClean, cand) {
					matched[i] = true
					hitCount++
					break
				}
			}
		}
		if hitCount == 0 {
			return nil, fmt.Errorf("--path %q matched no restorable entries in quarantine batch %s", rawFilter, manifest.ID)
		}
	}
	return matched, nil
}

func rootContainsTargetParent(root, target string) bool {
	if strings.TrimSpace(root) == "" {
		return false
	}
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)
	if cleanTarget == cleanRoot {
		return false
	}
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	_, err = paths.ContainPath(cleanRoot, filepath.Dir(cleanTarget))
	return err == nil
}

func containmentRootForEntry(m QuarantineManifest, target string) (string, error) {
	if rootContainsTargetParent(m.RepoRoot, target) {
		return m.RepoRoot, nil
	}
	if rootContainsTargetParent(m.HomeDir, target) {
		return m.HomeDir, nil
	}
	if strings.TrimSpace(m.RepoRoot) != "" || strings.TrimSpace(m.HomeDir) != "" {
		return "", fmt.Errorf("restore target %q escapes quarantine manifest roots", target)
	}
	return filepath.Dir(target), nil
}

type rollbackPreflight struct {
	root string
	snap atomicfile.Snapshot
}

func preflightRollbackEntry(m QuarantineManifest, e QuarantineEntry, force bool) (rollbackPreflight, error) {
	root, err := containmentRootForEntry(m, e.OriginalPath)
	if err != nil {
		return rollbackPreflight{}, err
	}
	switch e.Kind {
	case "patch_file":
		if e.BackupPath == "" {
			return rollbackPreflight{}, fmt.Errorf("missing backup snapshot for %s", e.OriginalPath)
		}
		if _, err := os.Stat(e.BackupPath); err != nil {
			return rollbackPreflight{}, err
		}
		if err := paths.RejectSymlinks(root, e.OriginalPath); err != nil {
			return rollbackPreflight{}, err
		}
		snap, err := atomicfile.ReadSnapshot(e.OriginalPath)
		if err != nil {
			return rollbackPreflight{}, err
		}
		if !force && e.PostSHA256 != "" && snap.Exists && snap.SHA256 != e.PostSHA256 {
			return rollbackPreflight{}, fmt.Errorf("file %s was modified after adopt (pass --force to overwrite)", e.OriginalPath)
		}
		return rollbackPreflight{root: root, snap: snap}, nil

	case "create_file":
		if err := paths.RejectSymlinks(root, e.OriginalPath); err != nil {
			return rollbackPreflight{}, err
		}
		info, err := os.Lstat(e.OriginalPath)
		if os.IsNotExist(err) {
			return rollbackPreflight{root: root}, nil
		}
		if err != nil {
			return rollbackPreflight{}, err
		}
		if !force && !e.IsDir && !info.IsDir() && e.PostSHA256 != "" {
			snap, err := atomicfile.ReadSnapshot(e.OriginalPath)
			if err != nil {
				return rollbackPreflight{}, err
			}
			if snap.Exists && snap.SHA256 != e.PostSHA256 {
				return rollbackPreflight{}, fmt.Errorf("created file %s was modified after adopt (pass --force to remove)", e.OriginalPath)
			}
		}
		return rollbackPreflight{root: root}, nil

	case "move_file", "move_dir":
		if e.BackupPath == "" {
			return rollbackPreflight{}, fmt.Errorf("missing quarantine backup path for %s", e.OriginalPath)
		}
		if _, err := os.Lstat(e.BackupPath); err != nil {
			return rollbackPreflight{}, err
		}
		if err := paths.RejectSymlinks(root, e.OriginalPath); err != nil {
			return rollbackPreflight{}, err
		}
		if _, err := os.Lstat(e.OriginalPath); err == nil && !force {
			return rollbackPreflight{}, fmt.Errorf("destination %s already exists (pass --force to overwrite)", e.OriginalPath)
		}
		return rollbackPreflight{root: root}, nil

	case "unlink_symlink":
		if strings.TrimSpace(e.SymlinkTarget) == "" {
			return rollbackPreflight{}, fmt.Errorf("missing symlink_target for %s", e.OriginalPath)
		}
		if err := validateSymlinkLeafParent(root, e.OriginalPath); err != nil {
			return rollbackPreflight{}, err
		}
		if _, err := os.Lstat(e.OriginalPath); err == nil && !force {
			return rollbackPreflight{}, fmt.Errorf("destination %s already exists (pass --force to overwrite)", e.OriginalPath)
		}
		return rollbackPreflight{root: root}, nil

	default:
		return rollbackPreflight{}, fmt.Errorf("unknown quarantine entry kind %q", e.Kind)
	}
}

func rollbackEntry(m QuarantineManifest, e QuarantineEntry, force bool) error {
	pre, err := preflightRollbackEntry(m, e, force)
	if err != nil {
		return err
	}
	switch e.Kind {
	case "patch_file":
		origBytes, err := os.ReadFile(e.BackupPath)
		if err != nil {
			return err
		}
		perm := os.FileMode(e.Mode)
		if perm == 0 {
			perm = 0o644
		}
		return atomicfile.WriteAtomic(e.OriginalPath, origBytes, perm, atomicfile.WriteOptions{
			CheckCAS:       !force && pre.snap.Exists,
			ExpectedSHA256: pre.snap.SHA256,
		})

	case "create_file":
		return os.RemoveAll(e.OriginalPath)

	case "move_file", "move_dir":
		if _, err := os.Lstat(e.OriginalPath); err == nil && force {
			if err := os.RemoveAll(e.OriginalPath); err != nil {
				return err
			}
		}
		defaultFilePerm := os.FileMode(0o644)
		if e.Mode != 0 && e.Kind == "move_file" {
			defaultFilePerm = os.FileMode(e.Mode)
		}
		if err := moveTreeSecure("", e.BackupPath, e.OriginalPath, e.Kind == "move_dir", "", 0o755, defaultFilePerm, 0o755, e.FileModes); err != nil {
			return err
		}
		if e.Mode != 0 && e.Kind == "move_file" {
			_ = os.Chmod(e.OriginalPath, os.FileMode(e.Mode))
		}
		return nil

	case "unlink_symlink":
		if _, err := os.Lstat(e.OriginalPath); err == nil && force {
			if err := os.RemoveAll(e.OriginalPath); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(filepath.Dir(e.OriginalPath), 0o755); err != nil {
			return err
		}
		return os.Symlink(e.SymlinkTarget, e.OriginalPath)

	default:
		return fmt.Errorf("unknown quarantine entry kind %q", e.Kind)
	}
}

func mergeHookCommandMaps(existing, add []formats.PreCommitCommandSpec) []any {
	merged := append([]formats.PreCommitCommandSpec(nil), existing...)
	seenName := map[string]bool{}
	seenArgv := map[string]bool{}
	for _, c := range merged {
		seenName[c.Name] = true
		seenArgv[strings.Join(c.Argv, "\x00")] = true
	}
	for _, c := range add {
		argvKey := strings.Join(c.Argv, "\x00")
		if seenArgv[argvKey] {
			continue
		}
		if seenName[c.Name] {
			base := c.Name
			for n := 2; ; n++ {
				cand := fmt.Sprintf("%s-%d", base, n)
				if !seenName[cand] {
					c.Name = cand
					break
				}
			}
		}
		merged = append(merged, c)
		seenName[c.Name] = true
		seenArgv[argvKey] = true
	}
	asMaps := make([]any, 0, len(merged))
	for _, c := range merged {
		m := map[string]any{"name": c.Name, "argv": c.Argv}
		if c.TimeoutSeconds > 0 {
			m["timeout_seconds"] = c.TimeoutSeconds
		}
		asMaps = append(asMaps, m)
	}
	return asMaps
}

func buildUpdatedOpskitYAML(src []byte, exists bool, profile string, publicRepo bool, preserveAdd, packsAdd []string, preCommitAdd, prePushAdd []formats.PreCommitCommandSpec) ([]byte, error) {
	var cur formats.OpskitConfig
	if exists && len(bytes.TrimSpace(src)) > 0 {
		parsed, err := formats.LoadOpskitYAML(src)
		if err != nil {
			return nil, err
		}
		cur = parsed
	} else {
		if profile == "" {
			profile = "standard"
		}
		cur = formats.OpskitConfig{Version: 1, Profile: profile, PublicRepo: publicRepo}
		baseFields := map[string]any{"version": 1, "profile": profile}
		if publicRepo {
			baseFields["public_repo"] = true
		}
		base, err := formats.PatchYAML(nil, nil, baseFields, nil)
		if err != nil {
			return nil, err
		}
		src = base
	}

	ownedTop := map[string]any{}
	if len(preserveAdd) > 0 {
		merged := mergeUniqueStrings(cur.PreservePaths, preserveAdd)
		ownedTop["preserve_paths"] = merged
	}
	if len(packsAdd) > 0 {
		merged := mergeUniqueStrings(cur.Packs, packsAdd)
		ownedTop["packs"] = merged
	}

	out := src
	var err error
	if len(ownedTop) > 0 {
		out, err = formats.PatchYAML(out, nil, ownedTop, nil)
		if err != nil {
			return nil, err
		}
	}
	policyPatch := map[string]any{}
	if len(preCommitAdd) > 0 {
		var existing []formats.PreCommitCommandSpec
		if cur.Policy != nil {
			existing = cur.Policy.PreCommitCommands
		}
		policyPatch["pre_commit_commands"] = mergeHookCommandMaps(existing, preCommitAdd)
	}
	if len(prePushAdd) > 0 {
		var existing []formats.PreCommitCommandSpec
		if cur.Policy != nil {
			existing = cur.Policy.PrePushCommands
		}
		policyPatch["pre_push_commands"] = mergeHookCommandMaps(existing, prePushAdd)
	}
	if len(policyPatch) > 0 {
		out, err = formats.PatchYAML(out, []string{"policy"}, policyPatch, nil)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func mergeUniqueStrings(existing, add []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(existing)+len(add))
	for _, s := range existing {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func stripGitignoreLine(src []byte, line string) []byte {
	want := strings.TrimSpace(line)
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.TrimSpace(l) == want {
			continue
		}
		kept = append(kept, l)
	}
	res := strings.Join(kept, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return []byte(res)
}

func verifyTargetContainmentAndNoSymlink(targetPath, scope, repoRoot, homeDir string) error {
	var root string
	if scope == "repo" {
		root = repoRoot
	} else {
		root = homeDir
	}
	if strings.TrimSpace(root) == "" {
		return fmt.Errorf("missing root for scope %q", scope)
	}
	if _, err := paths.ContainPath(root, targetPath); err != nil {
		return fmt.Errorf("target %q escapes %s containment: %w", targetPath, scope, err)
	}
	if err := paths.RejectSymlinks(root, targetPath); err != nil {
		return err
	}
	return nil
}

func validateSymlinkLeafParent(root, targetPath string) error {
	cleanRoot := filepath.Clean(strings.TrimSpace(root))
	cleanTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanRoot == "" || cleanTarget == "" {
		return fmt.Errorf("missing root or target path")
	}
	absRoot, err := filepath.Abs(cleanRoot)
	if err != nil {
		return fmt.Errorf("resolve root %q: %w", root, err)
	}
	absTarget, err := filepath.Abs(cleanTarget)
	if err != nil {
		return fmt.Errorf("resolve target %q: %w", targetPath, err)
	}
	if absTarget == absRoot {
		return fmt.Errorf("refusing symlink at root %s", absRoot)
	}
	relLex, err := filepath.Rel(absRoot, absTarget)
	if err != nil || relLex == "." || relLex == ".." || strings.HasPrefix(relLex, ".."+string(filepath.Separator)) {
		return fmt.Errorf("target %q escapes containment root %q", targetPath, root)
	}
	parent := filepath.Dir(absTarget)
	if _, err := paths.ContainPath(absRoot, parent); err != nil {
		return fmt.Errorf("target %q escapes containment root %q: %w", targetPath, root, err)
	}
	return paths.RejectSymlinks(absRoot, parent)
}

func inspectSymlinkContained(root, targetPath, expectedTarget, expectedSHA string) (string, string, error) {
	if err := validateSymlinkLeafParent(root, targetPath); err != nil {
		return "", "", err
	}
	info, err := os.Lstat(targetPath)
	if err != nil {
		return "", "", fmt.Errorf("lstat %s: %w", targetPath, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", "", fmt.Errorf("refusing unlink on non-symlink %s", targetPath)
	}
	linkTarget, err := os.Readlink(targetPath)
	if err != nil {
		return "", "", fmt.Errorf("readlink %s: %w", targetPath, err)
	}
	if expectedTarget != "" && linkTarget != expectedTarget {
		return "", "", fmt.Errorf("symlink %s target changed (%q != %q; re-run `opskit adopt`)", targetPath, linkTarget, expectedTarget)
	}
	actualSHA := atomicfile.SHA256Hex([]byte("symlink:" + linkTarget))
	if expectedSHA != "" && actualSHA != expectedSHA {
		return "", "", fmt.Errorf("symlink %s changed since scan (CAS mismatch; re-run `opskit adopt`)", targetPath)
	}
	return linkTarget, actualSHA, nil
}

func verifySymlinkUnlinkPreFlight(targetPath, scope, repoRoot, homeDir, expectedTarget, expectedSHA string) (string, string, error) {
	root := homeDir
	if scope == "repo" {
		root = repoRoot
	}
	if strings.TrimSpace(root) == "" {
		return "", "", fmt.Errorf("missing root for scope %q", scope)
	}
	return inspectSymlinkContained(root, targetPath, expectedTarget, expectedSHA)
}

func unlinkSymlinkSecure(root, targetPath, expectedTarget string) error {
	if _, _, err := inspectSymlinkContained(root, targetPath, expectedTarget, ""); err != nil {
		return err
	}
	return os.Remove(targetPath)
}

func loadCoreSkillNameSet() (map[string]bool, error) {
	loaded, err := content.LoadSkills()
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(loaded))
	for _, sk := range loaded {
		out[sk.Name] = true
	}
	return out, nil
}

func collectTreeModes(root string) (map[string]uint32, error) {
	modes := map[string]uint32{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink inside quarantined tree: %s", p)
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink inside quarantined tree: %s", p)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file inside quarantined tree: %s", p)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		modes[filepath.ToSlash(rel)] = uint32(info.Mode().Perm())
		return nil
	})
	if err != nil {
		return nil, err
	}
	return modes, nil
}

func readSkillDirCASHash(dir string) (atomicfile.Snapshot, error) {
	snap, err := atomicfile.ReadSnapshot(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		return atomicfile.Snapshot{}, err
	}
	if snap.Exists {
		return snap, nil
	}
	return atomicfile.ReadSnapshot(filepath.Join(dir, "skill.md"))
}

func isCrossDeviceRenameErr(err error) bool {
	if errors.Is(err, syscall.EXDEV) {
		return true
	}
	// Windows ERROR_NOT_SAME_DEVICE (17)
	if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(17)) {
		return true
	}
	return false
}

func moveToQuarantineSecure(root, src, dst string, isDir bool, expectedPreSHA string, capturedModes map[string]uint32) error {
	return moveTreeSecure(root, src, dst, isDir, expectedPreSHA, 0o700, 0o600, 0o700, capturedModes)
}

func moveTreeSecure(
	srcRoot, src, dst string,
	isDir bool,
	expectedPreSHA string,
	dstParentPerm, fallbackFilePerm, fallbackDirPerm os.FileMode,
	restoredModes map[string]uint32,
) error {
	if strings.TrimSpace(srcRoot) != "" {
		if err := paths.RejectSymlinks(srcRoot, src); err != nil {
			return err
		}
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink %s", src)
	}
	if !isDir {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file %s", src)
		}
		if expectedPreSHA != "" {
			snap, err := atomicfile.ReadSnapshot(src)
			if err != nil {
				return err
			}
			if !snap.Exists || snap.SHA256 != expectedPreSHA {
				return fmt.Errorf("CAS mismatch on %s before move", src)
			}
		}
	} else {
		if !info.IsDir() {
			return fmt.Errorf("expected directory %s", src)
		}
		// Pre-walk immediately before rename to reject any symlink or irregular file in the tree.
		freshModes, err := collectTreeModes(src)
		if err != nil {
			return err
		}
		if restoredModes == nil {
			restoredModes = freshModes
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), dstParentPerm); err != nil {
		return err
	}
	renameErr := atomicfile.RenameWithBackoff(src, dst)
	if renameErr == nil {
		return nil
	}
	if !isCrossDeviceRenameErr(renameErr) {
		return renameErr
	}
	// EXDEV fallback only: copy tree without symlinks, re-verify CAS on single files, then remove src.
	if err := copyTreeNoSymlinks(src, dst, isDir, fallbackFilePerm, fallbackDirPerm, restoredModes); err != nil {
		return err
	}
	if !isDir && expectedPreSHA != "" {
		snap, err := atomicfile.ReadSnapshot(src)
		if err != nil {
			return err
		}
		if !snap.Exists || snap.SHA256 != expectedPreSHA {
			return fmt.Errorf("concurrent modification on %s during move", src)
		}
	}
	return os.RemoveAll(src)
}

func copyTreeNoSymlinks(src, dst string, isDir bool, filePerm, dirPerm os.FileMode, restoredModes map[string]uint32) error {
	if !isDir {
		if err := paths.RejectSymlinks(filepath.Dir(src), src); err != nil {
			return err
		}
		info, err := os.Lstat(src)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file %s", src)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), dirPerm); err != nil {
			return err
		}
		return atomicfile.WriteAtomic(dst, data, filePerm, atomicfile.WriteOptions{})
	}
	if err := os.MkdirAll(filepath.Dir(dst), dirPerm); err != nil {
		return err
	}
	type dirModePair struct {
		path string
		mode os.FileMode
	}
	var dirChmods []dirModePair
	if err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink inside quarantined tree: %s", p)
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			dp := dirPerm
			if restoredModes != nil {
				if m, ok := restoredModes[relSlash]; ok && m != 0 {
					dp = os.FileMode(m)
				}
			}
			// Create directories writable during traversal so read-only dirs still accept child copies.
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			dirChmods = append(dirChmods, dirModePair{path: target, mode: dp})
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file inside quarantined tree: %s", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fp := filePerm
		if restoredModes != nil {
			if m, ok := restoredModes[relSlash]; ok && m != 0 {
				fp = os.FileMode(m)
			}
		}
		if err := atomicfile.WriteAtomic(target, data, fp, atomicfile.WriteOptions{}); err != nil {
			return err
		}
		if restoredModes != nil {
			if m, ok := restoredModes[relSlash]; ok && m != 0 {
				_ = os.Chmod(target, os.FileMode(m))
			}
		}
		return nil
	}); err != nil {
		return err
	}
	// Apply restrictive directory modes deepest-first after all children have been written.
	for i := len(dirChmods) - 1; i >= 0; i-- {
		if err := os.Chmod(dirChmods[i].path, dirChmods[i].mode); err != nil {
			return err
		}
	}
	return nil
}

func writeQuarantineManifest(manifestPath string, m QuarantineManifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteAtomic(manifestPath, raw, 0o600, atomicfile.WriteOptions{})
}

func newQuarantineID() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}

func isQuarantinableEmptyRepoConfig(repoRoot, targetPath string) (kind string, rel string, ok bool) {
	if strings.TrimSpace(repoRoot) == "" || strings.TrimSpace(targetPath) == "" {
		return "", "", false
	}
	r, err := filepath.Rel(filepath.Clean(repoRoot), filepath.Clean(targetPath))
	if err != nil {
		return "", "", false
	}
	switch filepath.ToSlash(r) {
	case ".claude/settings.json":
		return "json", ".claude/settings.json", true
	case ".codex/config.toml":
		return "toml", ".codex/config.toml", true
	default:
		return "", "", false
	}
}

// isContentlessConfig reports whether a JSON config has zero top-level keys (empty or `{}`)
// or a TOML config has zero active keys/tables (empty or comments/whitespace-only).
// Malformed files return false so we never quarantine unparseable user configs.
func isContentlessConfig(kind string, raw []byte) bool {
	switch kind {
	case "json":
		doc, err := formats.DecodeJSONObject(raw)
		return err == nil && len(doc) == 0
	case "toml":
		var doc map[string]any
		if err := toml.Unmarshal(raw, &doc); err != nil {
			return false
		}
		return len(doc) == 0
	default:
		return false
	}
}

// findTrackedGitPaths returns sorted repo-relative slash paths from targetPaths that are
// currently indexed in repoRoot's git index. Fails open (empty slice) outside git repos or
// if git is unavailable.
func findTrackedGitPaths(repoRoot string, targetPaths []string) []string {
	trimmedRoot := strings.TrimSpace(repoRoot)
	if trimmedRoot == "" || len(targetPaths) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(trimmedRoot, ".git")); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var rels []string
	for _, p := range targetPaths {
		rel, err := filepath.Rel(filepath.Clean(trimmedRoot), filepath.Clean(p))
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		sl := filepath.ToSlash(rel)
		if !seen[sl] {
			seen[sl] = true
			rels = append(rels, sl)
		}
	}
	if len(rels) == 0 {
		return nil
	}
	args := append([]string{"-C", trimmedRoot, "ls-files", "-z", "--"}, rels...)
	out, err := exec.Command("git", args...).Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	trackedSeen := map[string]bool{}
	var tracked []string
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		sl := filepath.ToSlash(string(rec))
		if !trackedSeen[sl] {
			trackedSeen[sl] = true
			tracked = append(tracked, sl)
		}
	}
	sort.Strings(tracked)
	return tracked
}
