package adopt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"mvdan.cc/sh/v3/syntax"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
)

const maxScanFileBytes = 1 << 20 // 1 MiB cap per ADR-0004 performance budget

type cachedFile struct {
	Exists    bool
	IsDir     bool
	IsSymlink bool
	Bytes     []byte
	SHA256    string
	Err       error
}

type cachedSymlink struct {
	Path  string
	Found bool
}

type cachedSurfaceHooks struct {
	Entries []harness.ExtractedHook
	SHA256  string
	Err     error
	OK      bool
}

type cachedSurfaceMCPs struct {
	Entries []harness.ExtractedMCP
	SHA256  string
	Err     error
	OK      bool
}

// scanCache is strictly scoped to a single adopt.Scan call (never reused by Apply).
type scanCache struct {
	files        map[string]cachedFile
	lookPath     map[string]bool
	symlinks     map[string]cachedSymlink
	hooks        map[string]cachedSurfaceHooks
	mcps         map[string]cachedSurfaceMCPs
	hooksPathRan bool
	hooksPathVal string
}

func newScanCache() *scanCache {
	return &scanCache{
		files:    make(map[string]cachedFile),
		lookPath: make(map[string]bool),
		symlinks: make(map[string]cachedSymlink),
		hooks:    make(map[string]cachedSurfaceHooks),
		mcps:     make(map[string]cachedSurfaceMCPs),
	}
}

func (c *scanCache) readFile(p string) cachedFile {
	clean := filepath.Clean(p)
	if entry, ok := c.files[clean]; ok {
		return entry
	}
	info, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			cf := cachedFile{Exists: false}
			c.files[clean] = cf
			return cf
		}
		cf := cachedFile{Err: err}
		c.files[clean] = cf
		return cf
	}
	if info.Mode()&os.ModeSymlink != 0 {
		cf := cachedFile{Exists: true, IsSymlink: true}
		c.files[clean] = cf
		return cf
	}
	if info.IsDir() {
		cf := cachedFile{Exists: true, IsDir: true}
		c.files[clean] = cf
		return cf
	}
	if info.Size() > maxScanFileBytes {
		cf := cachedFile{Exists: true, Err: fmt.Errorf("file exceeds %d byte scan cap", maxScanFileBytes)}
		c.files[clean] = cf
		return cf
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		cf := cachedFile{Exists: true, Err: err}
		c.files[clean] = cf
		return cf
	}
	cf := cachedFile{
		Exists: true,
		Bytes:  raw,
		SHA256: atomicfile.SHA256Hex(raw),
	}
	c.files[clean] = cf
	return cf
}

func (c *scanCache) binaryExists(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	if trimmed == "opskit" || strings.HasPrefix(trimmed, "opskit.") {
		return true
	}
	if ok, seen := c.lookPath[trimmed]; seen {
		return ok
	}
	_, err := exec.LookPath(trimmed)
	ok := err == nil
	c.lookPath[trimmed] = ok
	return ok
}

func (c *scanCache) gitHooksPath(repoRoot string) string {
	if c.hooksPathRan || strings.TrimSpace(repoRoot) == "" {
		return c.hooksPathVal
	}
	c.hooksPathRan = true
	if _, err := os.Stat(filepath.Join(repoRoot, ".git")); err != nil {
		return ""
	}
	out, err := exec.Command("git", "-C", repoRoot, "config", "--get", "core.hooksPath").Output()
	if err == nil {
		c.hooksPathVal = strings.TrimSpace(string(out))
	}
	return c.hooksPathVal
}

func (c *scanCache) findSymlink(root, targetPath string) (string, bool) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(targetPath) == "" {
		return "", false
	}
	key := filepath.Clean(root) + "\x00" + filepath.Clean(targetPath)
	if res, ok := c.symlinks[key]; ok {
		return res.Path, res.Found
	}
	symPath, found := findSymlinkInChain(root, targetPath)
	c.symlinks[key] = cachedSymlink{Path: symPath, Found: found}
	return symPath, found
}

func (c *scanCache) extractHooks(hs adoptHookSurface) ([]harness.ExtractedHook, string, error, bool) {
	key := filepath.Clean(hs.surf.Path) + "\x00" + hs.surf.Kind + "\x00" + strings.Join(hs.surf.SectionPath, "\x00")
	if res, ok := c.hooks[key]; ok {
		return res.Entries, res.SHA256, res.Err, res.OK
	}
	cf := c.readFile(hs.surf.Path)
	if !cf.Exists || cf.IsDir || cf.IsSymlink {
		c.hooks[key] = cachedSurfaceHooks{}
		return nil, "", nil, false
	}
	if cf.Err != nil {
		res := cachedSurfaceHooks{Err: fmt.Errorf("could not read hook surface %s: %w", hs.surf.LockKey, cf.Err)}
		c.hooks[key] = res
		return nil, "", res.Err, false
	}
	entries, err := harness.ExtractHookSurface(cf.Bytes, hs.surf)
	if err != nil {
		res := cachedSurfaceHooks{Err: fmt.Errorf("could not parse hook surface %s: %w", hs.surf.LockKey, err)}
		c.hooks[key] = res
		return nil, "", res.Err, false
	}
	res := cachedSurfaceHooks{Entries: entries, SHA256: cf.SHA256, OK: true}
	c.hooks[key] = res
	return entries, cf.SHA256, nil, true
}

func (c *scanCache) extractMCPs(ms adoptMCPSurface) ([]harness.ExtractedMCP, string, error, bool) {
	key := filepath.Clean(ms.surf.Path) + "\x00" + ms.surf.Format + "\x00" + strings.Join(ms.surf.SectionPath, "\x00") + "\x00" + ms.surf.ProjectMapKey
	if res, ok := c.mcps[key]; ok {
		return res.Entries, res.SHA256, res.Err, res.OK
	}
	cf := c.readFile(ms.surf.Path)
	if !cf.Exists || cf.IsDir || cf.IsSymlink {
		c.mcps[key] = cachedSurfaceMCPs{}
		return nil, "", nil, false
	}
	if cf.Err != nil {
		res := cachedSurfaceMCPs{Err: fmt.Errorf("could not read MCP surface %s: %w", ms.surf.LockKey, cf.Err)}
		c.mcps[key] = res
		return nil, "", res.Err, false
	}
	entries, err := harness.ExtractMCPSurface(cf.Bytes, ms.surf)
	if err != nil {
		res := cachedSurfaceMCPs{Err: fmt.Errorf("could not parse MCP surface %s: %w", ms.surf.LockKey, err)}
		c.mcps[key] = res
		return nil, "", res.Err, false
	}
	res := cachedSurfaceMCPs{Entries: entries, SHA256: cf.SHA256, OK: true}
	c.mcps[key] = res
	return entries, cf.SHA256, nil, true
}

type adoptHookSurface struct {
	adapter string
	surf    harness.HookSurface
}

type adoptMCPSurface struct {
	adapter string
	surf    harness.MCPSurface
}

type adoptSkillSurface struct {
	adapter string
	surf    harness.SkillSurface
}

type preserveMatcher struct {
	repoPatterns    []string
	machinePatterns []string
}

func (m preserveMatcher) matches(scope, rel string) bool {
	if scope == "repo" {
		return harness.MatchesRepoPreservePath(rel, m.repoPatterns)
	}
	return matchesMachinePreservePath(rel, m.machinePatterns)
}

func matchesMachinePreservePath(rel string, patterns []string) bool {
	norm := normalizeMachineRel(rel)
	if norm == "" {
		return false
	}
	for _, raw := range patterns {
		pat := normalizeMachineRel(raw)
		if pat == "" {
			continue
		}
		if pat == norm {
			return true
		}
		if ok, err := path.Match(pat, norm); err == nil && ok {
			return true
		}
	}
	return false
}

func normalizeMachineRel(p string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(p, `\`, `/`))
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "~/") {
		clean := path.Clean(strings.TrimPrefix(trimmed, "~/"))
		if clean == "." || strings.HasPrefix(clean, "..") {
			return ""
		}
		return "~/" + clean
	}
	clean := path.Clean(strings.TrimPrefix(trimmed, "/"))
	if clean == "." || strings.HasPrefix(clean, "..") {
		return ""
	}
	return "~/" + clean
}

// collectAdoptSurfaces collects deduplicated hook, MCP (including strictly non-adapter
// foreign surfaces like Cursor), skill, and agent surfaces for both Scan and Apply.
func collectAdoptSurfaces(
	adapters []harness.HarnessAdapter,
	target harness.Target,
	includeRepo, includeMachine bool,
) ([]adoptHookSurface, []adoptMCPSurface, []adoptSkillSurface, []adoptAgentSurface) {
	seenHooks := map[string]bool{}
	seenMCPs := map[string]bool{}
	seenSkills := map[string]bool{}
	seenAgents := map[string]bool{}
	var hookSurfaces []adoptHookSurface
	var mcpSurfaces []adoptMCPSurface
	var skillSurfaces []adoptSkillSurface
	var agentSurfaces []adoptAgentSurface

	for _, ad := range adapters {
		s := ad.Surfaces(target)
		for _, hs := range s.Hooks {
			clean := filepath.Clean(hs.Path)
			if clean == "" || seenHooks[clean] {
				continue
			}
			seenHooks[clean] = true
			hookSurfaces = append(hookSurfaces, adoptHookSurface{adapter: ad.Name(), surf: hs})
		}
		for _, ms := range s.MCPs {
			clean := filepath.Clean(ms.Path)
			if clean == "" || seenMCPs[clean] {
				continue
			}
			seenMCPs[clean] = true
			mcpSurfaces = append(mcpSurfaces, adoptMCPSurface{adapter: ad.Name(), surf: ms})
		}
		for _, sk := range s.Skills {
			clean := filepath.Clean(sk.Dir)
			if clean == "" || seenSkills[clean] {
				continue
			}
			seenSkills[clean] = true
			skillSurfaces = append(skillSurfaces, adoptSkillSurface{adapter: ad.Name(), surf: sk})
		}
		for _, ag := range s.Agents {
			clean := filepath.Clean(ag.Dir)
			if clean == "" || seenAgents[clean] {
				continue
			}
			seenAgents[clean] = true
			agentSurfaces = append(agentSurfaces, adoptAgentSurface{adapter: ad.Name(), surf: ag})
		}
	}

	// Strictly non-adapter foreign MCP surfaces (Cursor).
	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		p := filepath.Join(target.RepoRoot, ".cursor", "mcp.json")
		if !seenMCPs[filepath.Clean(p)] {
			seenMCPs[filepath.Clean(p)] = true
			mcpSurfaces = append(mcpSurfaces, adoptMCPSurface{
				adapter: "cursor",
				surf: harness.MCPSurface{
					Scope:       harness.ScopeRepo,
					Path:        p,
					LockKey:     ".cursor/mcp.json",
					Format:      "json",
					SectionPath: []string{"mcpServers"},
					Perm:        0o644,
				},
			})
		}
	}
	if includeMachine && strings.TrimSpace(target.HomeDir) != "" {
		p := filepath.Join(target.HomeDir, ".cursor", "mcp.json")
		if !seenMCPs[filepath.Clean(p)] {
			seenMCPs[filepath.Clean(p)] = true
			mcpSurfaces = append(mcpSurfaces, adoptMCPSurface{
				adapter: "cursor",
				surf: harness.MCPSurface{
					Scope:       harness.ScopeMachine,
					Path:        p,
					LockKey:     "~/.cursor/mcp.json",
					Format:      "json",
					SectionPath: []string{"mcpServers"},
					Perm:        0o600,
				},
			})
		}
	}
	return hookSurfaces, mcpSurfaces, skillSurfaces, agentSurfaces
}

// Scan performs a read-only discovery across repo and/or machine surfaces, consuming
// HarnessAdapter.Surfaces, non-adapter foreign surfaces, repo manifests, and optional
// overlay adopt-rules/*.yaml manifests.
func Scan(ctx context.Context, opts ScanOptions) (Plan, error) {
	if ctx != nil && ctx.Err() != nil {
		return Plan{}, ctx.Err()
	}
	scope := opts.Scope
	if scope == "" {
		if strings.TrimSpace(opts.RepoRoot) != "" {
			scope = ScopeAll
		} else {
			scope = ScopeMachine
		}
	}
	resolver := opts.Resolver
	if resolver.GOOS == "" && resolver.HomeDir == nil {
		resolver = paths.Default()
	}
	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		if h, err := resolver.Home(); err == nil {
			homeDir = h
		}
	}
	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot != "" {
		if abs, err := filepath.Abs(repoRoot); err == nil {
			repoRoot = abs
		}
	}

	includeRepo := (scope == ScopeRepo || scope == ScopeAll) && repoRoot != ""
	includeMachine := (scope == ScopeMachine || scope == ScopeAll) && homeDir != ""

	cache := newScanCache()
	plan := Plan{
		Version:            1,
		Scope:              string(scope),
		RepoRoot:           repoRoot,
		HomeDir:            homeDir,
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		RecommendedProfile: "standard",
		Items:              []Item{},
	}

	// Load existing .opskit.yaml and profile.yaml (if present) for preserve_paths / overlays.
	var opsCfg formats.OpskitConfig
	if includeRepo {
		opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
		if cf := cache.readFile(opskitPath); cf.Exists && !cf.IsDir {
			if cf.IsSymlink {
				plan.Warnings = append(plan.Warnings, "ignored symlink .opskit.yaml during adopt scan")
			} else if cf.Err != nil {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not read .opskit.yaml: %v", cf.Err))
			} else if parsed, err := formats.LoadOpskitYAML(cf.Bytes); err == nil {
				opsCfg = parsed
				plan.RecommendedProfile = parsed.Profile
				plan.PublicRepo = parsed.PublicRepo
			} else {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not parse .opskit.yaml: %v", err))
			}
		}
	}
	var profCfg formats.ProfileConfig
	if pPath, err := resolver.ProfilePath(); err == nil {
		if cf := cache.readFile(pPath); cf.Exists && !cf.IsDir {
			if cf.IsSymlink {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("ignored symlink %s during adopt scan", pPath))
			} else if cf.Err != nil {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not read %s: %v", pPath, cf.Err))
			} else if parsed, err := formats.LoadProfileYAML(cf.Bytes); err == nil {
				profCfg = parsed
			} else {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not parse %s: %v", pPath, err))
			}
		}
	}

	preserved := preserveMatcher{
		repoPatterns:    opsCfg.PreservePaths,
		machinePatterns: profCfg.PreservePaths,
	}

	// Load locked paths from repo & machine kit.lock so overlay rules never target managed files.
	lockedPaths := loadLockedPaths(cache, repoRoot, resolver, includeRepo, includeMachine, &plan)

	// Build harness target with matching ScopeFilter.
	target := harness.Target{
		RepoRoot: repoRoot,
		HomeDir:  homeDir,
		Paths:    resolver,
	}
	if scope == ScopeRepo {
		target.ScopeFilter = harness.ScopeRepo
	} else if scope == ScopeMachine {
		target.ScopeFilter = harness.ScopeMachine
	}

	hookSurfaces, mcpSurfaces, skillSurfaces, agentSurfaces := collectAdoptSurfaces(opts.Adapters, target, includeRepo, includeMachine)
	pb := newPlanBuilder(&plan)

	// 1. Scan harness hooks for broken targets (missing script/binary -> exit 127 hazard).
	for _, hs := range hookSurfaces {
		surfRoot := surfaceRootForScope(string(hs.surf.Scope), repoRoot, homeDir)
		if checkSurfaceSymlink(cache, pb, string(hs.surf.Scope), surfRoot, hs.surf.Path, hs.adapter, "unlink symlinked hook config so opskit can manage hooks safely") {
			continue
		}
		extracted, sha, err, ok := cache.extractHooks(hs)
		if err != nil {
			plan.Warnings = append(plan.Warnings, err.Error())
			continue
		}
		if !ok {
			continue
		}
		for _, hk := range extracted {
			if harness.IsOpskitHookCommand(hk.Command) {
				continue
			}
			missingTarget := findMissingCommandTarget(hk.Command, repoRoot, homeDir, cache)
			if missingTarget != "" {
				id := itemID("hook", string(hs.surf.Scope), hs.surf.LockKey, hk.Group+"\x00"+hk.Event+"\x00"+hk.Command)
				pb.addHook(Item{
					ID:                id,
					Scope:             string(hs.surf.Scope),
					Category:          "hook",
					Harness:           hs.adapter,
					Target:            hs.surf.Path,
					SubKey:            hk.Event + ": " + hk.Command,
					HookGroup:         hk.Group,
					HookEvent:         hk.Event,
					HookCommand:       hk.Command,
					Severity:          "broken",
					Source:            "builtin",
					Evidence:          redact.DLP(fmt.Sprintf("hook %s command target missing: %s", hk.Event, missingTarget)),
					SHA256:            sha,
					RecommendedAction: "strip",
					AllowedActions:    []string{"strip", "keep"},
					SelectedAction:    "strip",
					ReplacementHint:   "opskit manages verified lifecycle hooks natively via `opskit sync`",
				})
			}
		}
	}

	// 2. Scan MCP surfaces for broken commands, split-brain memory/bus servers, and plaintext env keys.
	for _, ms := range mcpSurfaces {
		surfRoot := surfaceRootForScope(string(ms.surf.Scope), repoRoot, homeDir)
		if checkSurfaceSymlink(cache, pb, string(ms.surf.Scope), surfRoot, ms.surf.Path, ms.adapter, "unlink symlinked MCP config so opskit can manage MCP servers safely") {
			continue
		}
		extracted, sha, err, ok := cache.extractMCPs(ms)
		if err != nil {
			plan.Warnings = append(plan.Warnings, err.Error())
			continue
		}
		if !ok {
			continue
		}
		for _, srv := range extracted {
			if strings.EqualFold(srv.Name, "opskit") {
				continue
			}
			displaySub, idDetail := mcpItemIdentity(srv, ms.surf.SectionPath)
			hasPlainEnv := len(srv.PlainEnvKeys) > 0
			secPath := slices.Clone(srv.SectionPath)
			// Broken stdio command / script?
			broken := false
			if srv.Command != "" {
				if missing := findMissingArgvTarget(append([]string{srv.Command}, srv.Args...), repoRoot, homeDir, cache, true); missing != "" {
					broken = true
					pb.addMCP(Item{
						ID:                itemID("mcp-broken", string(ms.surf.Scope), ms.surf.LockKey, idDetail),
						Scope:             string(ms.surf.Scope),
						Category:          "mcp",
						Harness:           ms.adapter,
						Target:            ms.surf.Path,
						SubKey:            displaySub,
						MCPName:           srv.Name,
						ProjectPath:       srv.ProjectPath,
						MCPSectionPath:    secPath,
						Severity:          "broken",
						Source:            "builtin",
						Evidence:          redact.DLP(fmt.Sprintf("MCP server %q target missing: %s", srv.Name, missing)),
						SHA256:            sha,
						RecommendedAction: "strip",
						AllowedActions:    []string{"strip", "keep"},
						SelectedAction:    "strip",
					}, hasPlainEnv)
				}
			}
			// Split-brain overlapping memory/messages/bus MCP? (Conservative keep default.)
			if !broken {
				lowerName := strings.ToLower(srv.Name)
				if strings.Contains(lowerName, "memory") ||
					strings.Contains(lowerName, "messages") ||
					strings.Contains(lowerName, "bus") {
					pb.addMCP(Item{
						ID:                itemID("mcp-overlap", string(ms.surf.Scope), ms.surf.LockKey, idDetail),
						Scope:             string(ms.surf.Scope),
						Category:          "mcp",
						Harness:           ms.adapter,
						Target:            ms.surf.Path,
						SubKey:            displaySub,
						MCPName:           srv.Name,
						ProjectPath:       srv.ProjectPath,
						MCPSectionPath:    secPath,
						Severity:          "conflict",
						Source:            "builtin",
						Evidence:          fmt.Sprintf("MCP server %q overlaps opskit memory/bus plane (split-brain risk)", srv.Name),
						SHA256:            sha,
						RecommendedAction: "strip",
						AllowedActions:    []string{"strip", "keep"},
						SelectedAction:    "keep",
						ReplacementHint:   "machine-global `opskit mcp` provides unified memory and bus tools",
					}, hasPlainEnv)
				}
			}
			// Plaintext env keys present in MCP config? Always evaluated independently (never masked by broken/overlap).
			if hasPlainEnv {
				pb.addMCP(Item{
					ID:                itemID("mcp-secret", string(ms.surf.Scope), ms.surf.LockKey, idDetail),
					Scope:             string(ms.surf.Scope),
					Category:          "mcp",
					Harness:           ms.adapter,
					Target:            ms.surf.Path,
					SubKey:            displaySub,
					MCPName:           srv.Name,
					ProjectPath:       srv.ProjectPath,
					MCPSectionPath:    secPath,
					Severity:          "security",
					Source:            "builtin",
					Evidence:          fmt.Sprintf("MCP server %q stores env key(s) [%s] directly in config", srv.Name, strings.Join(srv.PlainEnvKeys, ", ")),
					SHA256:            sha,
					RecommendedAction: "migrate_secret",
					AllowedActions:    []string{"keep", "strip"},
					SelectedAction:    "keep",
					ReplacementHint:   fmt.Sprintf("run `opskit equip secret %s <ref>` and configure env_refs in profile.yaml before stripping", srv.PlainEnvKeys[0]),
				}, true)
			}
		}
	}

	// Machine skill surfaces: surface symlinks (target, ancestor, or direct child symlink) without traversing.
	if includeMachine {
		scanMachineSkillSurfaceSymlinks(cache, homeDir, skillSurfaces, pb)
	}

	// 3. Repo-scoped scanners: instructions, existing rules/skills/agents, empty config leftovers, git hooks, toolchain packs.
	if includeRepo {
		scanRepoInstructionsAndStrata(cache, repoRoot, preserved, lockedPaths, skillSurfaces, pb)
		scanRepoUnmanagedAgents(cache, repoRoot, preserved, lockedPaths, agentSurfaces, pb)
		scanRepoEmptyConfigLeftovers(cache, repoRoot, preserved, lockedPaths, pb)
		scanRepoGitHooks(cache, repoRoot, homeDir, pb)
		plan.RecommendedPacks = detectRecommendedPacks(cache, repoRoot, opsCfg.Packs)
	}

	// 4. Overlay adopt-rules/*.yaml integration.
	trustSet := make(map[string]bool, len(opts.TrustOverlays))
	for _, n := range opts.TrustOverlays {
		trustSet[strings.TrimSpace(n)] = true
	}
	if resolvedOverlays, err := overlay.ResolveOverlays(resolver, profCfg); err != nil {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not resolve overlays: %v", err))
	} else if len(resolvedOverlays) > 0 {
		for i := range resolvedOverlays {
			if trustSet[resolvedOverlays[i].Name] {
				resolvedOverlays[i].TrustedAdoptRules = true
			}
		}
		if loadedRules, err := overlay.LoadAdoptRules(resolvedOverlays); err == nil {
			applyOverlayAdoptRules(cache, loadedRules, scope, repoRoot, homeDir, preserved, lockedPaths, hookSurfaces, mcpSurfaces, pb)
		} else {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("overlay adopt-rules skipped: %v", err))
		}
	}

	// 5. Universal inbound-reference guard (runs ONLY when >= 1 repo legacy_path has SelectedAction == "quarantine").
	if includeRepo {
		applyInboundReferenceGuard(repoRoot, opsCfg, hookSurfaces, cache, pb)
	}

	// Deterministic sort + plan_sha256.
	sort.Slice(plan.Items, func(i, j int) bool {
		if plan.Items[i].Scope != plan.Items[j].Scope {
			return plan.Items[i].Scope < plan.Items[j].Scope
		}
		if plan.Items[i].Category != plan.Items[j].Category {
			return plan.Items[i].Category < plan.Items[j].Category
		}
		return plan.Items[i].ID < plan.Items[j].ID
	})
	plan.PlanSHA256 = computePlanSHA256(plan)
	return plan, nil
}

type planBuilder struct {
	plan            *Plan
	idIndex         map[string]int
	hookKeyIndex    map[string]int
	hookMatches     map[string]int
	hookBaseSource  map[string]string
	baseEvid        map[string]string
	hookExtraEvid   map[string]string
	mcpKeyIndex     map[string]int
	mcpSecretKeys   map[string]bool
	fileTargetIndex map[string]int
}

func newPlanBuilder(plan *Plan) *planBuilder {
	return &planBuilder{
		plan:            plan,
		idIndex:         make(map[string]int),
		hookKeyIndex:    make(map[string]int),
		hookMatches:     make(map[string]int),
		hookBaseSource:  make(map[string]string),
		baseEvid:        make(map[string]string),
		hookExtraEvid:   make(map[string]string),
		mcpKeyIndex:     make(map[string]int),
		mcpSecretKeys:   make(map[string]bool),
		fileTargetIndex: make(map[string]int),
	}
}

func (pb *planBuilder) add(it Item) bool {
	if _, exists := pb.idIndex[it.ID]; exists {
		return false
	}
	if it.Category != "symlink" {
		if err := verifyTargetContainmentAndNoSymlink(it.Target, it.Scope, pb.plan.RepoRoot, pb.plan.HomeDir); err != nil {
			pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("skipped un-applicable item %s (%s): %v", it.ID, it.Target, err))
			return false
		}
	}
	pb.idIndex[it.ID] = len(pb.plan.Items)
	pb.plan.Items = append(pb.plan.Items, it)
	return true
}

func appendUniqueEvidence(cur, add string) string {
	if strings.TrimSpace(add) == "" {
		return cur
	}
	if strings.TrimSpace(cur) == "" {
		return add
	}
	if strings.Contains(cur, add) {
		return cur
	}
	return cur + "; " + add
}

func canonicalHookKey(it Item) string {
	return it.Scope + "\x00" + filepath.Clean(it.Target) + "\x00" + it.HookGroup + "\x00" + it.HookEvent + "\x00" + it.HookCommand
}

func canonicalMCPKey(it Item) string {
	return it.Scope + "\x00" + filepath.Clean(it.Target) + "\x00" + it.ProjectPath + "\x00" + strings.Join(it.MCPSectionPath, "\x00") + "\x00" + it.MCPName
}

func mcpItemIdentity(srv harness.ExtractedMCP, primarySectionPath []string) (displaySub, idDetail string) {
	displaySub = srv.Name
	idDetail = srv.Name
	if srv.ProjectPath != "" {
		displaySub = srv.ProjectPath + " -> " + srv.Name
		idDetail = srv.ProjectPath + "\x00" + srv.Name
	}
	if !slices.Equal(srv.SectionPath, primarySectionPath) {
		if secLabel := strings.Join(srv.SectionPath, "."); secLabel != "" {
			displaySub = secLabel + ": " + displaySub
		}
		idDetail = strings.Join(srv.SectionPath, "\x00") + "\x00" + idDetail
	}
	return displaySub, idDetail
}

func canonicalFileKey(scope, target string) string {
	return scope + "\x00" + filepath.Clean(target)
}

func (pb *planBuilder) addHook(it Item) {
	hkKey := canonicalHookKey(it)
	if idx, exists := pb.hookKeyIndex[hkKey]; exists {
		cur := &pb.plan.Items[idx]
		if it.Source == pb.hookBaseSource[hkKey] {
			n := pb.hookMatches[hkKey] + 1
			pb.hookMatches[hkKey] = n
			base := pb.baseEvid[hkKey]
			if base != "" {
				if n > 1 {
					base = fmt.Sprintf("%s (%d matchers)", base, n)
				}
				cur.Evidence = appendUniqueEvidence(base, pb.hookExtraEvid[hkKey])
			}
			return
		}
		pb.hookExtraEvid[hkKey] = appendUniqueEvidence(pb.hookExtraEvid[hkKey], it.Evidence)
		cur.Evidence = appendUniqueEvidence(cur.Evidence, it.Evidence)
		if strings.HasPrefix(it.Source, "overlay:") {
			cur.Source = it.Source
		}
		if cur.Severity != "broken" {
			cur.Severity = it.Severity
			cur.SelectedAction = it.SelectedAction
		}
		if cur.ReplacementHint == "" && it.ReplacementHint != "" {
			cur.ReplacementHint = it.ReplacementHint
		}
		return
	}
	if pb.add(it) {
		pb.hookKeyIndex[hkKey] = len(pb.plan.Items) - 1
		pb.hookMatches[hkKey] = 1
		pb.hookBaseSource[hkKey] = it.Source
		pb.baseEvid[hkKey] = it.Evidence
	}
}

func (pb *planBuilder) addMCP(it Item, hasPlainEnv bool) {
	mKey := canonicalMCPKey(it)
	if idx, exists := pb.mcpKeyIndex[mKey]; exists {
		cur := &pb.plan.Items[idx]
		cur.Evidence = appendUniqueEvidence(cur.Evidence, it.Evidence)
		if len(cur.MCPSectionPath) == 0 && len(it.MCPSectionPath) > 0 {
			cur.MCPSectionPath = slices.Clone(it.MCPSectionPath)
		}
		if strings.HasPrefix(it.Source, "overlay:") {
			cur.Source = it.Source
		}
		if hasPlainEnv || pb.mcpSecretKeys[mKey] {
			pb.mcpSecretKeys[mKey] = true
			cur.Severity = "security"
			cur.RecommendedAction = "migrate_secret"
			cur.AllowedActions = []string{"keep", "strip"}
			cur.SelectedAction = "keep" // Safety invariant: never strip credentials before equip secret
			if hasPlainEnv && it.ReplacementHint != "" {
				cur.ReplacementHint = it.ReplacementHint
			} else if cur.ReplacementHint == "" && it.ReplacementHint != "" {
				cur.ReplacementHint = it.ReplacementHint
			}
			return
		}
		if cur.Severity != "broken" {
			if it.Severity == "broken" || strings.HasPrefix(it.Source, "overlay:") {
				cur.Severity = it.Severity
			}
			if it.SelectedAction == "strip" || strings.HasPrefix(it.Source, "overlay:") {
				cur.SelectedAction = it.SelectedAction
			}
		}
		cur.AllowedActions = mergeUniqueStrings(cur.AllowedActions, it.AllowedActions)
		if it.ReplacementHint != "" {
			cur.ReplacementHint = it.ReplacementHint
		}
		return
	}
	if pb.add(it) {
		pb.mcpKeyIndex[mKey] = len(pb.plan.Items) - 1
		if hasPlainEnv {
			pb.mcpSecretKeys[mKey] = true
		}
	}
}

func isFileTargetCategory(cat string) bool {
	switch cat {
	case "instruction", "rule", "skill", "legacy_path":
		return true
	default:
		return false
	}
}

func isProperDescendantPath(cleanDir, cleanCandidate string) bool {
	rel, err := filepath.Rel(cleanDir, cleanCandidate)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (pb *planBuilder) rebuildIndices() {
	clear(pb.idIndex)
	clear(pb.hookKeyIndex)
	clear(pb.mcpKeyIndex)
	clear(pb.fileTargetIndex)
	for i, it := range pb.plan.Items {
		pb.idIndex[it.ID] = i
		switch {
		case it.Category == "hook":
			pb.hookKeyIndex[canonicalHookKey(it)] = i
		case it.Category == "mcp":
			pb.mcpKeyIndex[canonicalMCPKey(it)] = i
		case isFileTargetCategory(it.Category):
			pb.fileTargetIndex[canonicalFileKey(it.Scope, it.Target)] = i
			for _, dup := range it.DuplicatePaths {
				pb.fileTargetIndex[canonicalFileKey(it.Scope, dup)] = i
			}
		}
	}
}

func (pb *planBuilder) coalesceFileDescendants(scope, cleanDir string) {
	changed := false
	kept := make([]Item, 0, len(pb.plan.Items))
	for _, it := range pb.plan.Items {
		if it.Scope != scope || !isFileTargetCategory(it.Category) {
			kept = append(kept, it)
			continue
		}
		var remainingDups []string
		for _, dup := range it.DuplicatePaths {
			if isProperDescendantPath(cleanDir, filepath.Clean(dup)) {
				changed = true
				continue
			}
			remainingDups = append(remainingDups, dup)
		}
		if isProperDescendantPath(cleanDir, filepath.Clean(it.Target)) {
			changed = true
			if len(remainingDups) == 0 {
				continue
			}
			it.Target = remainingDups[0]
			it.DuplicatePaths = remainingDups[1:]
			kept = append(kept, it)
			continue
		}
		it.DuplicatePaths = remainingDups
		kept = append(kept, it)
	}
	if changed {
		pb.plan.Items = kept
		pb.rebuildIndices()
	}
}

func (pb *planBuilder) addFileItem(it Item) bool {
	if !pb.add(it) {
		return false
	}
	idx := len(pb.plan.Items) - 1
	pb.fileTargetIndex[canonicalFileKey(it.Scope, it.Target)] = idx
	for _, dup := range it.DuplicatePaths {
		pb.fileTargetIndex[canonicalFileKey(it.Scope, dup)] = idx
	}
	return true
}

func surfaceRootForScope(scope, repoRoot, homeDir string) string {
	if scope == "repo" {
		return repoRoot
	}
	return homeDir
}

func relDisplayForRoot(scope, root, p string) string {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(p))
	if err != nil {
		return filepath.ToSlash(p)
	}
	slashed := filepath.ToSlash(rel)
	if scope == "machine" {
		return "~/" + slashed
	}
	return slashed
}

// findSymlinkInChain walks from root down to targetPath and returns the first symlink
// encountered (either an intermediate ancestor directory or targetPath itself).
func findSymlinkInChain(root, targetPath string) (string, bool) {
	cleanRoot := filepath.Clean(strings.TrimSpace(root))
	cleanTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanRoot == "" || cleanTarget == "" {
		return "", false
	}
	absRoot, err := filepath.Abs(cleanRoot)
	if err != nil {
		return "", false
	}
	absTarget, err := filepath.Abs(cleanTarget)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	cur := absRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			return "", false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return cur, true
		}
	}
	return "", false
}

func checkSurfaceSymlink(cache *scanCache, pb *planBuilder, scope, root, targetPath, harnessName, hint string) bool {
	if strings.TrimSpace(root) == "" {
		return false
	}
	symPath, ok := cache.findSymlink(root, targetPath)
	if !ok {
		return false
	}
	relDisplay := relDisplayForRoot(scope, root, symPath)
	addSymlinkItem(pb, scope, root, symPath, relDisplay, harnessName, "conflict", "unlink", hint)
	return true
}

func scanMachineSkillSurfaceSymlinks(cache *scanCache, homeDir string, skillSurfaces []adoptSkillSurface, pb *planBuilder) {
	if strings.TrimSpace(homeDir) == "" {
		return
	}
	for _, skSurf := range skillSurfaces {
		if skSurf.surf.Scope != harness.ScopeMachine || strings.TrimSpace(skSurf.surf.Dir) == "" {
			continue
		}
		if checkSurfaceSymlink(cache, pb, "machine", homeDir, skSurf.surf.Dir, skSurf.adapter, "unlink legacy cross-harness skill symlink so opskit sync can project real copies") {
			continue
		}
		entries, err := os.ReadDir(skSurf.surf.Dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			entryPath := filepath.Join(skSurf.surf.Dir, e.Name())
			eInfo, lerr := os.Lstat(entryPath)
			if lerr != nil {
				continue
			}
			if eInfo.Mode()&os.ModeSymlink != 0 {
				rel := relDisplayForRoot("machine", homeDir, entryPath)
				addSymlinkItem(pb, "machine", homeDir, entryPath, rel, skSurf.adapter, "conflict", "unlink", "unlink symlinked skill entry")
			}
		}
	}
}

func addSymlinkItem(pb *planBuilder, scope, root, fullPath, relDisplay, harnessName, severity, selectedAction, hint string) {
	linkTarget, sha, err := inspectSymlinkContained(root, fullPath, "", "")
	if err != nil {
		pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("ignored symlink %s: %v", relDisplay, err))
		return
	}
	cleanPath := filepath.Clean(fullPath)
	pb.add(Item{
		ID:                itemID("symlink", scope, relDisplay, ""),
		Scope:             scope,
		Category:          "symlink",
		Harness:           harnessName,
		Target:            cleanPath,
		SubKey:            relDisplay + " -> " + linkTarget,
		SymlinkTarget:     linkTarget,
		Severity:          severity,
		Source:            "builtin",
		Evidence:          fmt.Sprintf("legacy symlink %s -> %s (opskit prohibits symlinks)", relDisplay, linkTarget),
		SHA256:            sha,
		RecommendedAction: "unlink",
		AllowedActions:    []string{"unlink", "keep"},
		SelectedAction:    selectedAction,
		ReplacementHint:   hint,
	})
}

type skillCandidate struct {
	item Item
}

func detectSkillEntryFile(skillDir string) (hasUpper, hasLower bool) {
	entries, err := os.ReadDir(skillDir)
	if err != nil {
		return false, false
	}
	for _, e := range entries {
		switch e.Name() {
		case "SKILL.md":
			hasUpper = true
		case "skill.md":
			hasLower = true
		}
	}
	return hasUpper, hasLower
}

func walkNestedSkillSymlinks(pb *planBuilder, repoRoot, skillDir, skipPath, relSkillDir, adapter string) {
	_ = filepath.WalkDir(skillDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == skillDir || p == skipPath {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if relSub, rerr := filepath.Rel(skillDir, p); rerr == nil {
				addSymlinkItem(pb, "repo", repoRoot, p, relSkillDir+"/"+filepath.ToSlash(relSub), adapter, "conflict", "unlink", "unlink nested symlink inside skill bundle")
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
		}
		return nil
	})
}

func scanRepoInstructionsAndStrata(cache *scanCache, repoRoot string, preserved preserveMatcher, locked map[string]bool, skillSurfaces []adoptSkillSurface, pb *planBuilder) {
	// Symlinked AGENTS.md (keep default so operator resolves prose before unlinking).
	agentsPath := filepath.Join(repoRoot, "AGENTS.md")
	if cf := cache.readFile(agentsPath); cf.Exists && cf.IsSymlink && !locked[filepath.Clean(agentsPath)] {
		addSymlinkItem(pb, "repo", repoRoot, agentsPath, "AGENTS.md", "", "conflict", "keep", "replace AGENTS.md symlink with a regular file before unlinking")
	}

	// Hand-authored or symlinked CLAUDE.md (not just "@AGENTS.md").
	claudePath := filepath.Join(repoRoot, "CLAUDE.md")
	if cf := cache.readFile(claudePath); cf.Exists && !cf.IsDir && cf.Err == nil {
		if cf.IsSymlink {
			if !locked[filepath.Clean(claudePath)] {
				addSymlinkItem(pb, "repo", repoRoot, claudePath, "CLAUDE.md", "claude", "conflict", "keep", "replace CLAUDE.md symlink with @AGENTS.md or a regular file")
			}
		} else {
			trimmed := strings.TrimSpace(string(cf.Bytes))
			if trimmed != "" && trimmed != "@AGENTS.md" && !preserved.matches("repo", "CLAUDE.md") {
				est := budget.Measure([]budget.Item{{Name: "CLAUDE.md", Text: string(cf.Bytes)}}).EstimatedTokens
				pb.addFileItem(Item{
					ID:                itemID("instruction", "repo", "CLAUDE.md", ""),
					Scope:             "repo",
					Category:          "instruction",
					Harness:           "claude",
					Target:            claudePath,
					Severity:          "preserve",
					Source:            "builtin",
					Evidence:          fmt.Sprintf("hand-authored CLAUDE.md (%d bytes, ~%d tokens); without preserve_paths opskit sync overwrites with @AGENTS.md", len(cf.Bytes), est),
					SHA256:            cf.SHA256,
					Bytes:             len(cf.Bytes),
					EstTokens:         est,
					RecommendedAction: "preserve",
					AllowedActions:    []string{"preserve", "migrate_agents_md", "keep"},
					SelectedAction:    "preserve",
					ReplacementHint:   "add CLAUDE.md to preserve_paths (keeping it intact) or migrate prose into AGENTS.md",
				})
			}
		}
	}

	// Foreign instruction strata (.cursorrules, .github/copilot-instructions.md).
	for _, rel := range []string{".cursorrules", ".github/copilot-instructions.md"} {
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if symPath, ok := cache.findSymlink(repoRoot, full); ok {
			addSymlinkItem(pb, "repo", repoRoot, symPath, relDisplayForRoot("repo", repoRoot, symPath), "", "conflict", "keep", "unlink legacy symlinked instruction file")
			continue
		}
		if cf := cache.readFile(full); cf.Exists && !cf.IsDir && cf.Err == nil {
			if preserved.matches("repo", rel) {
				continue
			}
			est := budget.Measure([]budget.Item{{Name: rel, Text: string(cf.Bytes)}}).EstimatedTokens
			pb.addFileItem(Item{
				ID:                itemID("instruction", "repo", rel, ""),
				Scope:             "repo",
				Category:          "instruction",
				Target:            full,
				Severity:          "info",
				Source:            "builtin",
				Evidence:          fmt.Sprintf("existing instruction file %s (%d bytes, ~%d tokens)", rel, len(cf.Bytes), est),
				SHA256:            cf.SHA256,
				Bytes:             len(cf.Bytes),
				EstTokens:         est,
				RecommendedAction: "keep",
				AllowedActions:    []string{"keep", "quarantine"},
				SelectedAction:    "keep",
				ReplacementHint:   "opskit manages canonical rules via AGENTS.md and packs",
			})
		}
	}

	// Existing .claude/rules/*.md (not managed by opskit); never traverse symlinked .claude/rules.
	rulesDir := filepath.Join(repoRoot, ".claude", "rules")
	if !checkSurfaceSymlink(cache, pb, "repo", repoRoot, rulesDir, "claude", "unlink legacy symlinked .claude/rules directory") {
		if entries, err := os.ReadDir(rulesDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
					continue
				}
				full := filepath.Join(rulesDir, e.Name())
				rel := filepath.ToSlash(filepath.Join(".claude", "rules", e.Name()))
				cf := cache.readFile(full)
				if !cf.Exists || cf.Err != nil {
					continue
				}
				if cf.IsSymlink {
					if !locked[filepath.Clean(full)] {
						addSymlinkItem(pb, "repo", repoRoot, full, rel, "claude", "conflict", "unlink", "unlink legacy symlinked rule file")
					}
					continue
				}
				if locked[filepath.Clean(full)] || preserved.matches("repo", rel) {
					continue
				}
				est := budget.Measure([]budget.Item{{Name: rel, Text: string(cf.Bytes)}}).EstimatedTokens
				pb.addFileItem(Item{
					ID:                itemID("rule", "repo", rel, ""),
					Scope:             "repo",
					Category:          "rule",
					Harness:           "claude",
					Target:            full,
					Severity:          "redundant",
					Source:            "builtin",
					Evidence:          fmt.Sprintf("existing Claude rule %s (%d bytes, ~%d tokens)", rel, len(cf.Bytes), est),
					SHA256:            cf.SHA256,
					Bytes:             len(cf.Bytes),
					EstTokens:         est,
					RecommendedAction: "keep",
					AllowedActions:    []string{"keep", "migrate_local", "quarantine"},
					SelectedAction:    "keep",
					ReplacementHint:   "quarantine if replaced by an opskit pack, or migrate_local into .opskit/local-rules/",
				})
			}
		}
	}

	// Existing unmanaged repo skills across all adapter-declared repo SkillSurfaces
	// (fallback to .claude/skills if no adapters were passed).
	coreSkills := map[string]bool{}
	if loaded, err := content.LoadSkills(); err == nil {
		for _, sk := range loaded {
			coreSkills[sk.Name] = true
		}
	}
	repoSkillDirs := make([]adoptSkillSurface, 0, len(skillSurfaces)+1)
	seenSkillDir := map[string]bool{}
	for _, sk := range skillSurfaces {
		if sk.surf.Scope != harness.ScopeRepo || strings.TrimSpace(sk.surf.Dir) == "" {
			continue
		}
		cleanDir := filepath.Clean(sk.surf.Dir)
		if seenSkillDir[cleanDir] {
			continue
		}
		seenSkillDir[cleanDir] = true
		repoSkillDirs = append(repoSkillDirs, sk)
	}
	defaultClaudeSkills := filepath.Clean(filepath.Join(repoRoot, ".claude", "skills"))
	if !seenSkillDir[defaultClaudeSkills] {
		repoSkillDirs = append(repoSkillDirs, adoptSkillSurface{
			adapter: "claude",
			surf: harness.SkillSurface{
				Scope:      harness.ScopeRepo,
				Dir:        defaultClaudeSkills,
				LockPrefix: ".claude/skills/",
			},
		})
	}

	var candidates []skillCandidate
	for _, skSurf := range repoSkillDirs {
		if checkSurfaceSymlink(cache, pb, "repo", repoRoot, skSurf.surf.Dir, skSurf.adapter, "unlink legacy cross-harness skill symlink so opskit sync can project real copies") {
			continue
		}
		entries, err := os.ReadDir(skSurf.surf.Dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			skillPath := filepath.Join(skSurf.surf.Dir, e.Name())
			relSkillPath := strings.TrimSuffix(skSurf.surf.LockPrefix, "/") + "/" + e.Name()
			eInfo, lerr := os.Lstat(skillPath)
			if lerr != nil {
				continue
			}
			if eInfo.Mode()&os.ModeSymlink != 0 {
				addSymlinkItem(pb, "repo", repoRoot, skillPath, relSkillPath, skSurf.adapter, "conflict", "unlink", "unlink symlinked skill entry; migrate source into .opskit/local-skills/ if needed")
				continue
			}
			if !eInfo.IsDir() {
				// Flat *.md skill file directly inside a repo SkillSurface.
				if !eInfo.Mode().IsRegular() || !strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
					continue
				}
				if locked[filepath.Clean(skillPath)] || preserved.matches("repo", relSkillPath) {
					continue
				}
				cf := cache.readFile(skillPath)
				if !cf.Exists || cf.IsSymlink || cf.Err != nil {
					continue
				}
				skillBase := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
				allowed := []string{"keep", "quarantine"}
				isCoreColl := false
				hint := ""
				if parsedName, _, ferr := content.ParseSkillFrontmatter(string(cf.Bytes)); ferr == nil {
					if !harness.IsSafeSkillName(parsedName) {
						hint = fmt.Sprintf("invalid skill frontmatter name %q (cannot migrate_local); quarantine or fix frontmatter", parsedName)
					} else if coreSkills[skillBase] || coreSkills[parsedName] {
						isCoreColl = true
						hint = fmt.Sprintf("collides with built-in opskit skill %q (cannot migrate_local); quarantine to use opskit core skill", parsedName)
					} else {
						allowed = []string{"keep", "migrate_local", "quarantine"}
						hint = "migrate_local converts into .opskit/local-skills/<name>/SKILL.md or quarantine if redundant"
					}
				} else if coreSkills[skillBase] {
					isCoreColl = true
					hint = fmt.Sprintf("collides with built-in opskit skill %q (cannot migrate_local); quarantine to use opskit core skill", skillBase)
				} else {
					hint = fmt.Sprintf("flat .md skill lacks valid SKILL.md frontmatter (%v; cannot migrate_local); quarantine or convert to <name>/SKILL.md", ferr)
				}
				candidates = append(candidates, skillCandidate{
					item: Item{
						ID:                itemID("skill", "repo", relSkillPath, ""),
						Scope:             "repo",
						Category:          "skill",
						Harness:           skSurf.adapter,
						Target:            filepath.Clean(skillPath),
						SubKey:            e.Name(),
						SkillName:         skillBase,
						Severity:          "redundant",
						Source:            "builtin",
						Evidence:          fmt.Sprintf("unmanaged flat repo skill %s", relSkillPath),
						SHA256:            cf.SHA256,
						Bytes:             len(cf.Bytes),
						RecommendedAction: "keep",
						AllowedActions:    allowed,
						SelectedAction:    "keep",
						ReplacementHint:   hint,
						IsCoreCollision:   isCoreColl,
					},
				})
				continue
			}

			hasUpperSkill, hasLowerSkill := detectSkillEntryFile(skillPath)
			if hasUpperSkill {
				skillMD := filepath.Join(skillPath, "SKILL.md")
				cf := cache.readFile(skillMD)
				if cf.Err != nil || !cf.Exists {
					continue
				}
				if cf.IsSymlink {
					addSymlinkItem(pb, "repo", repoRoot, skillMD, relSkillPath+"/SKILL.md", skSurf.adapter, "conflict", "unlink", "unlink symlinked SKILL.md")
					continue
				}
				if locked[filepath.Clean(skillMD)] || preserved.matches("repo", relSkillPath) || preserved.matches("repo", relSkillPath+"/SKILL.md") {
					continue
				}
				walkNestedSkillSymlinks(pb, repoRoot, skillPath, skillMD, relSkillPath, skSurf.adapter)
				allowed := []string{"keep", "migrate_local", "quarantine"}
				isCoreColl := false
				hint := "migrate_local copies into .opskit/local-skills/ or quarantine if redundant"
				if parsedName, _, ferr := content.ParseSkillFrontmatter(string(cf.Bytes)); ferr != nil {
					allowed = []string{"keep", "quarantine"}
					if coreSkills[e.Name()] {
						isCoreColl = true
						hint = fmt.Sprintf("collides with built-in opskit skill %q (cannot migrate_local); quarantine to use opskit core skill", e.Name())
					} else {
						hint = fmt.Sprintf("missing or invalid SKILL.md frontmatter (%v; cannot migrate_local); quarantine or add frontmatter", ferr)
					}
				} else if !harness.IsSafeSkillName(parsedName) {
					allowed = []string{"keep", "quarantine"}
					hint = fmt.Sprintf("invalid skill frontmatter name %q (cannot migrate_local); quarantine or fix SKILL.md", parsedName)
				} else if coreSkills[e.Name()] || coreSkills[parsedName] {
					allowed = []string{"keep", "quarantine"}
					isCoreColl = true
					hint = fmt.Sprintf("collides with built-in opskit skill %q (cannot migrate_local); quarantine to use opskit core skill", parsedName)
				}
				candidates = append(candidates, skillCandidate{
					item: Item{
						ID:                itemID("skill", "repo", relSkillPath, ""),
						Scope:             "repo",
						Category:          "skill",
						Harness:           skSurf.adapter,
						Target:            filepath.Clean(skillPath),
						SubKey:            e.Name(),
						SkillName:         e.Name(),
						Severity:          "redundant",
						Source:            "builtin",
						Evidence:          fmt.Sprintf("unmanaged repo skill %s", relSkillPath),
						SHA256:            cf.SHA256,
						Bytes:             len(cf.Bytes),
						RecommendedAction: "keep",
						AllowedActions:    allowed,
						SelectedAction:    "keep",
						ReplacementHint:   hint,
						IsCoreCollision:   isCoreColl,
					},
				})
				continue
			}

			// Lowercase skill.md fallback when SKILL.md is absent.
			if !hasLowerSkill {
				continue
			}
			lowerSkillMD := filepath.Join(skillPath, "skill.md")
			lcf := cache.readFile(lowerSkillMD)
			if !lcf.Exists || lcf.Err != nil || lcf.IsDir {
				continue
			}
			if lcf.IsSymlink {
				addSymlinkItem(pb, "repo", repoRoot, lowerSkillMD, relSkillPath+"/skill.md", skSurf.adapter, "conflict", "unlink", "unlink symlinked skill.md")
				continue
			}
			if locked[filepath.Clean(lowerSkillMD)] || preserved.matches("repo", relSkillPath) || preserved.matches("repo", relSkillPath+"/skill.md") {
				continue
			}
			walkNestedSkillSymlinks(pb, repoRoot, skillPath, lowerSkillMD, relSkillPath, skSurf.adapter)
			candidates = append(candidates, skillCandidate{
				item: Item{
					ID:                itemID("skill", "repo", relSkillPath, ""),
					Scope:             "repo",
					Category:          "skill",
					Harness:           skSurf.adapter,
					Target:            filepath.Clean(skillPath),
					SubKey:            e.Name(),
					SkillName:         e.Name(),
					Severity:          "redundant",
					Source:            "builtin",
					Evidence:          fmt.Sprintf("unmanaged repo skill %s (lowercase skill.md)", relSkillPath),
					SHA256:            lcf.SHA256,
					Bytes:             len(lcf.Bytes),
					RecommendedAction: "keep",
					AllowedActions:    []string{"keep", "quarantine"},
					SelectedAction:    "keep",
					ReplacementHint:   "lowercase skill.md detected (opskit requires uppercase SKILL.md); rename to SKILL.md before migrate_local or quarantine",
					IsCoreCollision:   coreSkills[e.Name()],
				},
			})
		}
	}

	// Group identical cross-harness skill copies by (SkillName, SHA256), preferring .claude/skills/... as primary Target.
	groups := map[string][]skillCandidate{}
	var groupOrder []string
	for _, c := range candidates {
		gKey := c.item.SkillName + "\x00" + c.item.SHA256
		if _, ok := groups[gKey]; !ok {
			groupOrder = append(groupOrder, gKey)
		}
		groups[gKey] = append(groups[gKey], c)
	}
	for _, gKey := range groupOrder {
		grp := groups[gKey]
		sort.Slice(grp, func(i, j int) bool {
			iClaude := isClaudeSkillTarget(repoRoot, grp[i].item.Target)
			jClaude := isClaudeSkillTarget(repoRoot, grp[j].item.Target)
			if iClaude != jClaude {
				return iClaude
			}
			return grp[i].item.Target < grp[j].item.Target
		})
		primary := grp[0].item
		if len(grp) > 1 {
			dups := make([]string, 0, len(grp)-1)
			for _, c := range grp[1:] {
				dups = append(dups, c.item.Target)
			}
			sort.Strings(dups)
			primary.DuplicatePaths = dups
			noun := "copy"
			if len(dups) > 1 {
				noun = "copies"
			}
			primary.Evidence = fmt.Sprintf("%s (+%d duplicate harness %s)", primary.Evidence, len(dups), noun)
		}
		pb.addFileItem(primary)
	}
}

func isClaudeSkillTarget(repoRoot, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(repoRoot), filepath.Clean(target))
	if err != nil {
		return false
	}
	return strings.HasPrefix(filepath.ToSlash(rel), ".claude/skills/")
}

func scanRepoEmptyConfigLeftovers(cache *scanCache, repoRoot string, preserved preserveMatcher, locked map[string]bool, pb *planBuilder) {
	candidates := []struct {
		rel     string
		harness string
		kind    string
	}{
		{rel: ".claude/settings.json", harness: "claude", kind: "json"},
		{rel: ".codex/config.toml", harness: "codex", kind: "toml"},
	}
	for _, cand := range candidates {
		full := filepath.Clean(filepath.Join(repoRoot, filepath.FromSlash(cand.rel)))
		if _, isSym := cache.findSymlink(repoRoot, full); isSym {
			continue
		}
		cf := cache.readFile(full)
		if !cf.Exists || cf.IsDir || cf.IsSymlink || cf.Err != nil {
			continue
		}
		if locked[full] || preserved.matches("repo", cand.rel) {
			continue
		}
		if !isContentlessConfig(cand.kind, cf.Bytes) {
			continue
		}
		pb.addFileItem(Item{
			ID:                itemID("empty-config", "repo", cand.rel, ""),
			Scope:             "repo",
			Category:          "legacy_path",
			Harness:           cand.harness,
			Target:            full,
			Severity:          "redundant",
			Source:            "builtin",
			Evidence:          fmt.Sprintf("empty %s config leftover (%d bytes, no active keys)", cand.rel, len(cf.Bytes)),
			SHA256:            cf.SHA256,
			Bytes:             len(cf.Bytes),
			RecommendedAction: "quarantine",
			AllowedActions:    []string{"quarantine", "keep"},
			SelectedAction:    "quarantine",
			ReplacementHint:   "quarantine dead empty config file (reversible via opskit adopt --restore)",
		})
	}
}

func hookPolicyField(hookName string) string {
	if hookName == "pre-push" {
		return "pre_push_commands"
	}
	return "pre_commit_commands"
}

func customHookEvidence(hookName string) string {
	switch hookName {
	case "pre-commit":
		return "custom shell logic in .githooks/pre-commit cannot be auto-converted to strict argv; wrap in a script and add to policy.pre_commit_commands"
	case "pre-push":
		return "custom shell logic in .githooks/pre-push cannot be auto-converted to strict argv; wrap in a script and add to policy.pre_push_commands"
	case "commit-msg":
		return "custom shell logic in .githooks/commit-msg; git-gate manages commit-msg shims"
	default:
		return fmt.Sprintf("custom .githooks/%s hook detected (git-gate does not overwrite %s)", hookName, hookName)
	}
}

func customHookHint(hookName string, broken bool) string {
	if !broken {
		return ""
	}
	switch hookName {
	case "pre-push":
		return "fix or remove broken reference in .githooks/pre-push, or wrap healthy logic in a script and add to policy.pre_push_commands"
	case "pre-commit":
		return "fix or remove broken reference in .githooks/pre-commit, or wrap healthy logic in a script and add to policy.pre_commit_commands"
	case "post-commit", "post-merge":
		return fmt.Sprintf("fix or remove broken reference in .githooks/%s (git-gate does not overwrite %s)", hookName, hookName)
	default:
		return fmt.Sprintf("fix or remove broken reference in .githooks/%s", hookName)
	}
}

func scanRepoGitHooks(cache *scanCache, repoRoot, homeDir string, pb *planBuilder) {
	hooksPath := cache.gitHooksPath(repoRoot)
	if hooksPath != "" && !gitgate.IsCanonicalHooksPath(repoRoot, hooksPath) {
		pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("repo currently uses core.hooksPath=%q; installing opskit git-gate switches it to .githooks", hooksPath))
	}
	hooksToScan := []string{"pre-commit", "commit-msg", "pre-push", "post-commit", "post-merge"}
	managedSet := map[string]bool{}
	for _, mh := range gitgate.ManagedHooks {
		managedSet[mh] = true
	}
	for _, h := range hooksToScan {
		p := filepath.Join(repoRoot, ".githooks", h)
		if checkSurfaceSymlink(cache, pb, "repo", repoRoot, p, "", "unlink symlinked git hook") {
			continue
		}
		cf := cache.readFile(p)
		if !cf.Exists || cf.IsDir || cf.IsSymlink || cf.Err != nil {
			continue
		}
		if managedSet[h] && gitgate.IsManagedShimContent(cf.Bytes, "opskit", h) {
			continue
		}
		if h == "pre-commit" || h == "pre-push" {
			if cmds := extractSimpleHookArgv(cf.Bytes, h); len(cmds) > 0 {
				var missingTargets []string
				for _, cmdSpec := range cmds {
					if m := findMissingArgvTarget(cmdSpec.Argv, repoRoot, homeDir, cache, false); m != "" {
						missingTargets = append(missingTargets, m)
					}
				}
				if len(missingTargets) > 0 {
					pb.add(Item{
						ID:                itemID("githook", "repo", ".githooks/"+h, "broken"),
						Scope:             "repo",
						Category:          "git_hook",
						Target:            p,
						Severity:          "broken",
						Source:            "builtin",
						Evidence:          redact.DLP(fmt.Sprintf(".githooks/%s references missing target: %s", h, strings.Join(missingTargets, ", "))),
						SHA256:            cf.SHA256,
						RecommendedAction: "keep",
						AllowedActions:    []string{"keep"},
						SelectedAction:    "keep",
						ReplacementHint:   customHookHint(h, true),
					})
					continue
				}
				field := hookPolicyField(h)
				for _, cmdSpec := range cmds {
					cp := cmdSpec
					it := Item{
						ID:                itemID("githook", "repo", ".githooks/"+h, cmdSpec.Name+"\x00"+strings.Join(cmdSpec.Argv, "\x00")),
						Scope:             "repo",
						Category:          "git_hook",
						Target:            p,
						SubKey:            cmdSpec.Name,
						Severity:          "preserve",
						Source:            "builtin",
						Evidence:          fmt.Sprintf("custom %s command detected: %q", h, cmdSpec.Argv),
						SHA256:            cf.SHA256,
						RecommendedAction: "chain",
						AllowedActions:    []string{"chain", "keep"},
						SelectedAction:    "chain",
						ReplacementHint:   fmt.Sprintf("add to .opskit.yaml policy.%s so git-gate install preserves it", field),
					}
					if h == "pre-push" {
						it.PrePushCommand = &cp
					} else {
						it.PreCommitCommand = &cp
					}
					pb.add(it)
				}
				continue
			}
		}

		severity := "info"
		evidence := customHookEvidence(h)
		hint := ""
		if missing := findMissingCommandTargetOpts(string(cf.Bytes), repoRoot, homeDir, cache, false); missing != "" {
			severity = "broken"
			evidence = redact.DLP(fmt.Sprintf(".githooks/%s references missing target: %s", h, missing))
			hint = customHookHint(h, true)
		}
		pb.add(Item{
			ID:                itemID("githook", "repo", ".githooks/"+h, "custom"),
			Scope:             "repo",
			Category:          "git_hook",
			Target:            p,
			Severity:          severity,
			Source:            "builtin",
			Evidence:          evidence,
			SHA256:            cf.SHA256,
			RecommendedAction: "keep",
			AllowedActions:    []string{"keep"},
			SelectedAction:    "keep",
			ReplacementHint:   hint,
		})
	}
	// Check .git/hooks/* non-sample hooks.
	for _, h := range gitgate.ManagedHooks {
		p := filepath.Join(repoRoot, ".git", "hooks", h)
		if cf := cache.readFile(p); cf.Exists && !cf.IsDir && !cf.IsSymlink {
			pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("existing .git/hooks/%s will be bypassed once core.hooksPath=.githooks is enabled", h))
			if hooksPath == "" && (h == "pre-commit" || h == "pre-push") {
				if info, err := os.Lstat(p); err == nil && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
					pb.add(Item{
						ID:                itemID("githook", "repo", ".git/hooks/"+h, "active-unset"),
						Scope:             "repo",
						Category:          "git_hook",
						Target:            p,
						Severity:          "info",
						Source:            "builtin",
						Evidence:          fmt.Sprintf("executable .git/hooks/%s is active while core.hooksPath is unset (will be bypassed once core.hooksPath=.githooks is enabled)", h),
						SHA256:            cf.SHA256,
						RecommendedAction: "keep",
						AllowedActions:    []string{"keep"},
						SelectedAction:    "keep",
						ReplacementHint:   fmt.Sprintf("migrate any needed checks into .opskit.yaml policy.%s before installing git-gate", hookPolicyField(h)),
					})
				}
			}
		}
	}
}

// extractSimpleHookArgv parses a shell git hook with mvdan.cc/sh/v3/syntax
// and returns ONLY simple static CallExpr commands (ignoring standalone PATH=... assignments
// and opskit git-gate shim calls). Fails closed on inline env assignments (VAR=val cmd),
// pipelines, control flow, redirections, or non-opskit dynamic shell expansions.
func extractSimpleHookArgv(raw []byte, hookName string) []formats.PreCommitCommandSpec {
	parser := syntax.NewParser(syntax.Variant(syntax.LangPOSIX))
	file, err := parser.Parse(bytes.NewReader(raw), hookName)
	if err != nil {
		return nil
	}
	var rawArgvs [][]string
	for _, stmt := range file.Stmts {
		if stmt.Negated || stmt.Background || len(stmt.Redirs) > 0 {
			return nil
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			// Complex control flow / pipeline / binary cmd -> refuse unsafe auto-conversion.
			return nil
		}
		if len(call.Args) == 0 {
			continue // standalone assignment like PATH=...
		}
		if len(call.Assigns) > 0 {
			// Inline env assignment (e.g. `FOO=bar pytest`) cannot be faithfully converted to strict argv.
			return nil
		}
		var argv []string
		skippedOpskit := false
		for _, word := range call.Args {
			lit, static := staticShellWord(word)
			if !static {
				// Dynamic expansion (e.g. "$@") -> skip ONLY opskit / exec opskit shim lines; fail closed otherwise.
				if isOpskitShimCall(call.Args) {
					skippedOpskit = true
					break
				}
				return nil
			}
			if lit == "" {
				return nil
			}
			argv = append(argv, lit)
		}
		if skippedOpskit || len(argv) == 0 {
			continue
		}
		if argv[0] == "exec" {
			argv = argv[1:]
		}
		if len(argv) == 0 || isOpskitExe(argv[0]) || argv[0] == "set" {
			continue
		}
		rawArgvs = append(rawArgvs, argv)
	}
	if len(rawArgvs) == 0 {
		return nil
	}

	// Count base names so duplicate tools (e.g. `ruff check` + `ruff format`) get distinct readable names.
	baseCounts := map[string]int{}
	for _, argv := range rawArgvs {
		baseCounts[filepath.Base(argv[0])]++
	}
	usedNames := map[string]int{}
	out := make([]formats.PreCommitCommandSpec, 0, len(rawArgvs))
	for _, argv := range rawArgvs {
		base := filepath.Base(argv[0])
		name := base
		if baseCounts[base] > 1 && len(argv) > 1 {
			if sub := sanitizeCommandToken(argv[1]); sub != "" {
				name = base + "-" + sub
			}
		}
		if n := usedNames[name]; n > 0 {
			usedNames[name] = n + 1
			name = fmt.Sprintf("%s-%d", name, n+1)
		} else {
			usedNames[name] = 1
		}
		out = append(out, formats.PreCommitCommandSpec{
			Name:           name,
			Argv:           argv,
			TimeoutSeconds: 60,
		})
	}
	return out
}

func isOpskitExe(exe string) bool {
	return harness.IsOpskitExe(exe)
}

func isOpskitShimCall(args []*syntax.Word) bool {
	if len(args) == 0 {
		return false
	}
	first, ok := harness.StaticShellWord(args[0])
	if !ok {
		return false
	}
	if isOpskitExe(first) {
		return true
	}
	if first == "exec" && len(args) >= 2 {
		second, ok := harness.StaticShellWord(args[1])
		return ok && isOpskitExe(second)
	}
	return false
}

func sanitizeCommandToken(tok string) string {
	var b strings.Builder
	for _, r := range tok {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), "-_")
	if len(s) > 24 {
		s = s[:24]
	}
	return s
}

func staticShellWord(w *syntax.Word) (string, bool) {
	return harness.StaticShellWord(w)
}

func detectRecommendedPacks(cache *scanCache, repoRoot string, existingPacks []string) []PackRecommendation {
	already := map[string]bool{}
	for _, p := range existingPacks {
		already[p] = true
	}
	addIf := func(recs *[]PackRecommendation, pack string, files ...string) {
		if already[pack] {
			return
		}
		var hits []string
		for _, rel := range files {
			if cf := cache.readFile(filepath.Join(repoRoot, filepath.FromSlash(rel))); cf.Exists {
				hits = append(hits, rel)
			}
		}
		if len(hits) > 0 {
			*recs = append(*recs, PackRecommendation{
				Pack:     pack,
				Evidence: hits,
				Selected: true,
			})
		}
	}

	var recs []PackRecommendation
	addIf(&recs, "python", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "ruff.toml", "setup.py", "Pipfile", ".python-version")
	addIf(&recs, "go", "go.mod")

	// Single-pass parse of package.json for accurate typescript & react detection.
	var pkgDeps struct {
		Dependencies     map[string]any `json:"dependencies"`
		DevDependencies  map[string]any `json:"devDependencies"`
		PeerDependencies map[string]any `json:"peerDependencies"`
	}
	hasPkgJSON := false
	if cf := cache.readFile(filepath.Join(repoRoot, "package.json")); cf.Exists && !cf.IsDir && cf.Err == nil {
		if err := json.Unmarshal(cf.Bytes, &pkgDeps); err == nil {
			hasPkgJSON = true
		}
	}
	hasPkgDep := func(name string) bool {
		if !hasPkgJSON {
			return false
		}
		return pkgDeps.Dependencies[name] != nil || pkgDeps.DevDependencies[name] != nil || pkgDeps.PeerDependencies[name] != nil
	}

	if !already["typescript"] {
		var tsEvidence []string
		if cf := cache.readFile(filepath.Join(repoRoot, "tsconfig.json")); cf.Exists && !cf.IsDir {
			tsEvidence = append(tsEvidence, "tsconfig.json")
		} else if matches, err := filepath.Glob(filepath.Join(repoRoot, "tsconfig.*.json")); err == nil && len(matches) > 0 {
			sort.Strings(matches)
			tsEvidence = append(tsEvidence, filepath.Base(matches[0]))
		}
		if hasPkgDep("typescript") {
			tsEvidence = append(tsEvidence, "package.json (typescript dependency)")
		}
		if len(tsEvidence) > 0 {
			recs = append(recs, PackRecommendation{
				Pack:     "typescript",
				Evidence: tsEvidence,
				Selected: true,
			})
		}
	}

	addIf(&recs, "rust", "Cargo.toml")
	addIf(&recs, "swift", "Package.swift")
	addIf(&recs, "luau", "default.project.json", ".luaurc")
	addIf(&recs, "ui-verify", "playwright.config.ts", "playwright.config.js", "cypress.config.ts", "cypress.config.js")
	if !already["ci-light"] && !already["ci-full"] {
		if cf := cache.readFile(filepath.Join(repoRoot, ".github", "workflows")); cf.Exists && cf.IsDir {
			recs = append(recs, PackRecommendation{
				Pack:     "ci-light",
				Evidence: []string{".github/workflows"},
				Selected: true,
			})
		}
	}
	if !already["react"] && hasPkgDep("react") {
		recs = append(recs, PackRecommendation{
			Pack:     "react",
			Evidence: []string{"package.json (react dependency)"},
			Selected: true,
		})
	}
	if !already["tauri"] {
		var tauriEvidence []string
		for _, rel := range []string{"src-tauri/tauri.conf.json", "tauri.conf.json"} {
			if cf := cache.readFile(filepath.Join(repoRoot, filepath.FromSlash(rel))); cf.Exists && !cf.IsDir {
				tauriEvidence = append(tauriEvidence, rel)
			}
		}
		if hasPkgDep("@tauri-apps/api") {
			tauriEvidence = append(tauriEvidence, "package.json (@tauri-apps/api dependency)")
		}
		if hasPkgDep("@tauri-apps/cli") {
			tauriEvidence = append(tauriEvidence, "package.json (@tauri-apps/cli dependency)")
		}
		if len(tauriEvidence) > 0 {
			recs = append(recs, PackRecommendation{
				Pack:     "tauri",
				Evidence: tauriEvidence,
				Selected: true,
			})
		}
	}
	if !already["electron"] && hasPkgDep("electron") {
		recs = append(recs, PackRecommendation{
			Pack:     "electron",
			Evidence: []string{"package.json (electron dependency)"},
			Selected: true,
		})
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Pack < recs[j].Pack })
	return recs
}

func staticPathPrefix(p string) string {
	idx := strings.IndexAny(p, "*?[")
	if idx < 0 {
		return p
	}
	return filepath.Dir(p[:idx])
}

const maxLegacyFileCountWalk = 100000

func countDirFilesBounded(dir string) int {
	count := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			count++
			if count >= maxLegacyFileCountWalk {
				return fs.SkipAll
			}
		}
		return nil
	})
	return count
}

func isProperDescendantOfIndexed(scope, cleanPath string, idx map[string]int) bool {
	for dir := filepath.Dir(cleanPath); ; dir = filepath.Dir(dir) {
		if _, ok := idx[canonicalFileKey(scope, dir)]; ok {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
	}
}

func applyOverlayAdoptRules(
	cache *scanCache,
	loaded []overlay.LoadedAdoptRules,
	scope Scope,
	repoRoot, homeDir string,
	preserved preserveMatcher,
	locked map[string]bool,
	hookSurfaces []adoptHookSurface,
	mcpSurfaces []adoptMCPSurface,
	pb *planBuilder,
) {
	includeRepo := (scope == ScopeRepo || scope == ScopeAll) && repoRoot != ""
	includeMachine := (scope == ScopeMachine || scope == ScopeAll) && homeDir != ""

	for _, lr := range loaded {
		src := "overlay:" + lr.OverlayName
		effectiveActions := func(baseRecommended, def string) (recommended, selected string) {
			recommended = baseRecommended
			if def == "keep" {
				recommended = "keep"
			}
			if !lr.Trusted {
				return recommended, "keep" // untrusted overlays MUST be opt-in
			}
			if def != "" {
				return recommended, def
			}
			return recommended, baseRecommended
		}

		// 1. Paths
		for _, pr := range lr.Manifest.Paths {
			if pr.Scope == "repo" && !includeRepo {
				continue
			}
			if pr.Scope == "machine" && !includeMachine {
				continue
			}
			var root, full string
			if pr.Scope == "machine" {
				root = homeDir
				full = filepath.Join(homeDir, filepath.FromSlash(strings.TrimPrefix(pr.Path, "~/")))
			} else {
				root = repoRoot
				full = filepath.Join(repoRoot, filepath.FromSlash(pr.Path))
			}
			if prefix := staticPathPrefix(full); prefix != "" {
				checkSurfaceSymlink(cache, pb, pr.Scope, root, prefix, "", "unlink symlinked path so opskit can manage files safely")
			}
			matches := expandAdoptPath(full)
			preserveMarkers := mergeUniqueStrings(lr.Manifest.PreserveMarkers, pr.PreserveMarkers)
			for _, m := range matches {
				if checkSurfaceSymlink(cache, pb, pr.Scope, root, m, "", "unlink symlinked path so opskit can manage files safely") {
					continue
				}
				cf := cache.readFile(m)
				if !cf.Exists || cf.IsSymlink {
					continue
				}
				r, err := filepath.Rel(root, m)
				if err != nil || strings.HasPrefix(r, "..") {
					continue
				}
				rel := filepath.ToSlash(r)
				if pr.Scope == "machine" {
					rel = "~/" + rel
				}
				// Re-validate every concrete post-glob match against structural boundaries (defense in depth).
				if err := overlay.ValidateAdoptRulePath(rel, pr.Scope, lr.Trusted); err != nil {
					pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("overlay %q skipped unsafe expanded path %q: %v", lr.OverlayName, rel, err))
					continue
				}
				if locked[filepath.Clean(m)] || preserved.matches(pr.Scope, rel) {
					continue // kit.lock and preserve_paths take absolute supremacy
				}

				hint := pr.ReplacementHint
				if pr.ReplacementPack != "" && hint == "" {
					hint = fmt.Sprintf("replaced by opskit pack %q", pr.ReplacementPack)
				}

				cleanM := filepath.Clean(m)
				recAction, selAction := effectiveActions("quarantine", pr.DefaultAction)
				contentNote := ""
				if recAction != "keep" || selAction != "keep" {
					if marker, stockMismatch := inspectAdoptTargetContentSafety(cleanM, cf, preserveMarkers, pr.StockMarkers, pr.StockSHA256); marker != "" {
						recAction = "keep"
						selAction = "keep"
						contentNote = fmt.Sprintf("contains preserved marker %q (auto-capped to keep)", marker)
					} else if stockMismatch {
						recAction = "keep"
						selAction = "keep"
						contentNote = "content differs from stock signature (auto-capped to keep)"
					}
				}

				fKey := canonicalFileKey(pr.Scope, cleanM)
				if idx, exists := pb.fileTargetIndex[fKey]; exists {
					cur := &pb.plan.Items[idx]
					cur.Evidence = appendUniqueEvidence(cur.Evidence, pr.Reason)
					if contentNote != "" {
						cur.Evidence = appendUniqueEvidence(cur.Evidence, contentNote)
					}
					cur.Source = src
					cur.RecommendedAction = recAction
					cur.AllowedActions = mergeUniqueStrings(cur.AllowedActions, []string{"quarantine", "keep"})
					cur.SelectedAction = selAction
					if hint != "" {
						cur.ReplacementHint = hint
					}
					continue
				}
				if isProperDescendantOfIndexed(pr.Scope, cleanM, pb.fileTargetIndex) {
					continue // inside a discovered skill dir or legacy directory
				}

				fileCount := 0
				evidence := pr.Reason
				if cf.IsDir {
					pb.coalesceFileDescendants(pr.Scope, cleanM)
					fileCount = countDirFilesBounded(cleanM)
					if fileCount > 0 {
						if fileCount >= maxLegacyFileCountWalk {
							evidence = fmt.Sprintf("%s (%d+ files)", evidence, fileCount)
						} else {
							evidence = fmt.Sprintf("%s (%d files)", evidence, fileCount)
						}
					}
				}
				if contentNote != "" {
					evidence = appendUniqueEvidence(evidence, contentNote)
				}

				id := itemID("overlay-path", pr.Scope, rel, lr.OverlayName)
				pb.addFileItem(Item{
					ID:                id,
					Scope:             pr.Scope,
					Category:          "legacy_path",
					Target:            cleanM,
					Severity:          "redundant",
					Source:            src,
					Evidence:          evidence,
					SHA256:            cf.SHA256,
					Bytes:             len(cf.Bytes),
					FileCount:         fileCount,
					RecommendedAction: recAction,
					AllowedActions:    []string{"quarantine", "keep"},
					SelectedAction:    selAction,
					ReplacementHint:   hint,
				})
			}
		}

		// 2. Claude plugins
		if includeMachine && len(lr.Manifest.ClaudePlugins) > 0 {
			settingsPath := filepath.Join(homeDir, ".claude", "settings.json")
			if !checkSurfaceSymlink(cache, pb, "machine", homeDir, settingsPath, "claude", "unlink symlinked Claude settings.json") {
				if cf := cache.readFile(settingsPath); cf.Exists && !cf.IsDir && !cf.IsSymlink && cf.Err == nil {
					var root map[string]any
					if err := json.Unmarshal(cf.Bytes, &root); err != nil {
						pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("could not parse ~/.claude/settings.json for plugin scan: %v", err))
					} else {
						ep, _ := root["enabledPlugins"].(map[string]any)
						em, _ := root["extraKnownMarketplaces"].(map[string]any)
						for _, pl := range lr.Manifest.ClaudePlugins {
							_, hasP := ep[pl.ID]
							_, hasM := em[pl.Marketplace]
							if !hasP && (!hasM || pl.Marketplace == "") {
								continue
							}
							subKey := pl.ID
							if pl.Marketplace != "" {
								subKey += " (" + pl.Marketplace + ")"
							}
							id := itemID("overlay-plugin", "machine", "~/.claude/settings.json", pl.ID+"\x00"+pl.Marketplace)
							recAction, selAction := effectiveActions("strip", pl.DefaultAction)
							pb.add(Item{
								ID:                id,
								Scope:             "machine",
								Category:          "plugin",
								Harness:           "claude",
								Target:            settingsPath,
								SubKey:            subKey,
								PluginID:          pl.ID,
								Marketplace:       pl.Marketplace,
								Severity:          "conflict",
								Source:            src,
								Evidence:          pl.Reason,
								SHA256:            cf.SHA256,
								RecommendedAction: recAction,
								AllowedActions:    []string{"strip", "keep"},
								SelectedAction:    selAction,
								ReplacementHint:   pl.ReplacementHint,
							})
						}
					}
				}
			}
		}

		// 3. MCP servers (exact literal matches)
		if len(lr.Manifest.MCPServers) > 0 {
			for _, ms := range mcpSurfaces {
				surfRoot := surfaceRootForScope(string(ms.surf.Scope), repoRoot, homeDir)
				if checkSurfaceSymlink(cache, pb, string(ms.surf.Scope), surfRoot, ms.surf.Path, ms.adapter, "unlink symlinked MCP config so opskit can manage MCP servers safely") {
					continue
				}
				extracted, sha, _, ok := cache.extractMCPs(ms)
				if !ok {
					continue
				}
				for _, srv := range extracted {
					for _, rule := range lr.Manifest.MCPServers {
						if srv.Name != rule.Name {
							continue
						}
						displaySub, idDetail := mcpItemIdentity(srv, ms.surf.SectionPath)
						hasPlainEnv := len(srv.PlainEnvKeys) > 0
						id := itemID("overlay-mcp", string(ms.surf.Scope), ms.surf.LockKey, idDetail)
						recAction, selAction := effectiveActions("strip", rule.DefaultAction)
						pb.addMCP(Item{
							ID:                id,
							Scope:             string(ms.surf.Scope),
							Category:          "mcp",
							Harness:           ms.adapter,
							Target:            ms.surf.Path,
							SubKey:            displaySub,
							MCPName:           srv.Name,
							ProjectPath:       srv.ProjectPath,
							MCPSectionPath:    slices.Clone(srv.SectionPath),
							Severity:          "conflict",
							Source:            src,
							Evidence:          rule.Reason,
							SHA256:            sha,
							RecommendedAction: recAction,
							AllowedActions:    []string{"strip", "keep"},
							SelectedAction:    selAction,
							ReplacementHint:   rule.ReplacementHint,
						}, hasPlainEnv)
					}
				}
			}
		}

		// 4. Hook substrings (all hookSurfaces including InspectOnly)
		if len(lr.Manifest.HookSubstrings) > 0 {
			for _, hs := range hookSurfaces {
				surfRoot := surfaceRootForScope(string(hs.surf.Scope), repoRoot, homeDir)
				if checkSurfaceSymlink(cache, pb, string(hs.surf.Scope), surfRoot, hs.surf.Path, hs.adapter, "unlink symlinked hook config so opskit can manage hooks safely") {
					continue
				}
				extracted, sha, _, ok := cache.extractHooks(hs)
				if !ok {
					continue
				}
				for _, hk := range extracted {
					if harness.IsOpskitHookCommand(hk.Command) {
						continue
					}
					for _, rule := range lr.Manifest.HookSubstrings {
						if rule.Scope != "" && rule.Scope != "all" && rule.Scope != string(hs.surf.Scope) {
							continue
						}
						if !strings.Contains(hk.Command, rule.Substring) {
							continue
						}
						id := itemID("overlay-hook", string(hs.surf.Scope), hs.surf.LockKey, hk.Group+"\x00"+hk.Event+"\x00"+hk.Command)
						recAction, selAction := effectiveActions("strip", rule.DefaultAction)
						pb.addHook(Item{
							ID:                id,
							Scope:             string(hs.surf.Scope),
							Category:          "hook",
							Harness:           hs.adapter,
							Target:            hs.surf.Path,
							SubKey:            hk.Event + ": " + hk.Command,
							HookGroup:         hk.Group,
							HookEvent:         hk.Event,
							HookCommand:       hk.Command,
							Severity:          "conflict",
							Source:            src,
							Evidence:          rule.Reason,
							SHA256:            sha,
							RecommendedAction: recAction,
							AllowedActions:    []string{"strip", "keep"},
							SelectedAction:    selAction,
							ReplacementHint:   rule.ReplacementHint,
						})
						break
					}
				}
			}
		}

		// 5. Gitignore lines
		if includeRepo && len(lr.Manifest.GitignoreLines) > 0 {
			giPath := filepath.Join(repoRoot, ".gitignore")
			if cf := cache.readFile(giPath); cf.Exists && !cf.IsDir && !cf.IsSymlink && cf.Err == nil {
				lineSet := map[string]bool{}
				for _, l := range strings.Split(strings.ReplaceAll(string(cf.Bytes), "\r\n", "\n"), "\n") {
					lineSet[strings.TrimSpace(l)] = true
				}
				for _, rule := range lr.Manifest.GitignoreLines {
					trimmedLine := strings.TrimSpace(rule.Line)
					if !lineSet[trimmedLine] {
						continue
					}
					id := itemID("overlay-gitignore", "repo", ".gitignore", trimmedLine)
					recAction, selAction := effectiveActions("strip", rule.DefaultAction)
					pb.add(Item{
						ID:                id,
						Scope:             "repo",
						Category:          "gitignore",
						Target:            giPath,
						SubKey:            trimmedLine,
						GitignoreLine:     trimmedLine,
						Severity:          "redundant",
						Source:            src,
						Evidence:          rule.Reason,
						SHA256:            cf.SHA256,
						RecommendedAction: recAction,
						AllowedActions:    []string{"strip", "keep"},
						SelectedAction:    selAction,
					})
				}
			}
		}
	}
}

func inspectAdoptTargetContentSafety(
	targetPath string,
	cf cachedFile,
	preserveMarkers, stockMarkers, stockSHA256 []string,
) (matchedPreserveMarker string, stockMismatch bool) {
	needPreserve := len(preserveMarkers) > 0
	needStock := len(stockMarkers) > 0 || len(stockSHA256) > 0
	if !needPreserve && !needStock {
		return "", false
	}

	if !cf.IsDir {
		text := ""
		if cf.Err == nil && bytes.IndexByte(cf.Bytes, 0) < 0 {
			text = string(cf.Bytes)
		}
		for _, mk := range preserveMarkers {
			if strings.TrimSpace(mk) != "" && strings.Contains(text, mk) {
				return mk, false
			}
		}
		if needStock {
			matched := false
			for _, sha := range stockSHA256 {
				if cf.SHA256 != "" && strings.EqualFold(cf.SHA256, strings.TrimSpace(sha)) {
					matched = true
					break
				}
			}
			if !matched {
				for _, mk := range stockMarkers {
					if strings.TrimSpace(mk) != "" && strings.Contains(text, mk) {
						matched = true
						break
					}
				}
			}
			if !matched {
				return "", true
			}
		}
		return "", false
	}

	// Directory target: bound file scan at maxRefSurfaceFiles / maxRefSurfaceBytes.
	filesChecked := 0
	stockMatched := !needStock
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
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxRefSurfaceBytes {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return nil
		}
		filesChecked++
		text := string(data)
		for _, mk := range preserveMarkers {
			if strings.TrimSpace(mk) != "" && strings.Contains(text, mk) {
				matchedPreserveMarker = mk
				return fs.SkipAll
			}
		}
		if !stockMatched {
			sum := sha256.Sum256(atomicfile.NormalizeLF(data))
			hexSum := hex.EncodeToString(sum[:])
			for _, sha := range stockSHA256 {
				if strings.EqualFold(hexSum, strings.TrimSpace(sha)) {
					stockMatched = true
					break
				}
			}
			if !stockMatched {
				for _, mk := range stockMarkers {
					if strings.TrimSpace(mk) != "" && strings.Contains(text, mk) {
						stockMatched = true
						break
					}
				}
			}
		}
		return nil
	})
	if matchedPreserveMarker != "" {
		return matchedPreserveMarker, false
	}
	if needStock && !stockMatched {
		return "", true
	}
	return "", false
}

func expandAdoptPath(full string) []string {
	if strings.ContainsAny(full, "*?[") {
		if matches, err := filepath.Glob(full); err == nil {
			sort.Strings(matches)
			return matches
		}
		return nil
	}
	return []string{full}
}

const (
	maxRefSurfaceBytes = 256 * 1024
	maxRefSurfaceFiles = 500
	maxReferencedBy    = 8
)

type inboundRefSurface struct {
	label      string
	executable bool
	isDoc      bool
	content    string
}

const maxScriptReachDepth = 5

func applyInboundReferenceGuard(repoRoot string, opsCfg formats.OpskitConfig, hookSurfaces []adoptHookSurface, cache *scanCache, pb *planBuilder) {
	if strings.TrimSpace(repoRoot) == "" {
		return
	}
	var candIndices []int
	quarantinedRels := map[string]bool{}
	for i, it := range pb.plan.Items {
		if it.Scope == "repo" && it.SelectedAction == "quarantine" &&
			(it.Category == "legacy_path" || it.Category == "rule" || it.Category == "skill" || it.Category == "agent" || it.Category == "instruction") {
			candIndices = append(candIndices, i)
			for _, p := range append([]string{it.Target}, it.DuplicatePaths...) {
				if rel, err := filepath.Rel(repoRoot, p); err == nil {
					relNorm := filepath.ToSlash(filepath.Clean(rel))
					if relNorm != "" && relNorm != "." && !strings.HasPrefix(relNorm, "..") {
						quarantinedRels[relNorm] = true
					}
				}
			}
		}
	}
	if len(candIndices) == 0 {
		return
	}

	surfaces := collectInboundRefSurfaces(repoRoot, opsCfg, hookSurfaces, quarantinedRels, cache, pb)

	docWarnSet := map[string][]string{}
	for _, idx := range candIndices {
		it := &pb.plan.Items[idx]
		var relNorms []string
		for _, p := range append([]string{it.Target}, it.DuplicatePaths...) {
			rel, err := filepath.Rel(repoRoot, p)
			if err != nil {
				continue
			}
			relNorm := filepath.ToSlash(filepath.Clean(rel))
			if relNorm == "" || relNorm == "." || strings.HasPrefix(relNorm, "..") {
				continue
			}
			relNorms = append(relNorms, relNorm)
		}
		if len(relNorms) == 0 {
			continue
		}

		var execRefs, docRefs, orphanScriptRefs []string
		for _, surf := range surfaces {
			for _, relNorm := range relNorms {
				if surf.isDoc && surf.label == relNorm {
					continue
				}
				if contentReferencesPath(surf.content, relNorm) {
					switch {
					case surf.executable:
						execRefs = append(execRefs, surf.label)
					case surf.isDoc:
						docRefs = append(docRefs, surf.label)
					default:
						orphanScriptRefs = append(orphanScriptRefs, surf.label)
					}
					break
				}
			}
		}
		if len(execRefs) == 0 && len(docRefs) == 0 && len(orphanScriptRefs) == 0 {
			continue
		}
		execRefs = mergeUniqueStrings(nil, execRefs)
		docRefs = mergeUniqueStrings(nil, docRefs)
		orphanScriptRefs = mergeUniqueStrings(nil, orphanScriptRefs)
		sort.Strings(execRefs)
		sort.Strings(docRefs)
		sort.Strings(orphanScriptRefs)

		allRefs := mergeUniqueStrings(execRefs, append(append([]string(nil), docRefs...), orphanScriptRefs...))
		sort.Strings(allRefs)
		if len(allRefs) > maxReferencedBy {
			extra := len(allRefs) - maxReferencedBy
			allRefs = append(allRefs[:maxReferencedBy], fmt.Sprintf("... (+%d more)", extra))
		}
		it.ReferencedBy = allRefs

		if len(execRefs) > 0 {
			it.SelectedAction = "keep" // auto-cap to keep while preserving "quarantine" in AllowedActions
			display := execRefs
			if len(display) > 3 {
				display = append(append([]string(nil), display[:3]...), fmt.Sprintf("... (+%d more)", len(execRefs)-3))
			}
			it.Evidence = appendUniqueEvidence(it.Evidence, fmt.Sprintf("referenced by executable surface(s): %s (auto-capped to keep)", strings.Join(display, ", ")))
		}
		if len(docRefs) > 0 {
			it.Evidence = appendUniqueEvidence(it.Evidence, fmt.Sprintf("referenced in docs: %s (update docs after quarantining)", strings.Join(docRefs, ", ")))
			if it.SelectedAction == "quarantine" {
				for _, doc := range docRefs {
					docWarnSet[doc] = append(docWarnSet[doc], relNorms[0])
				}
			}
		}
		if len(orphanScriptRefs) > 0 && len(execRefs) == 0 {
			it.Evidence = appendUniqueEvidence(it.Evidence, fmt.Sprintf("referenced only by unreferenced script(s): %s (not invoked by active entrypoints)", strings.Join(orphanScriptRefs, ", ")))
		}
	}

	if len(docWarnSet) > 0 {
		var docs []string
		for d := range docWarnSet {
			docs = append(docs, d)
		}
		sort.Strings(docs)
		for _, d := range docs {
			targets := mergeUniqueStrings(nil, docWarnSet[d])
			sort.Strings(targets)
			preview := targets
			if len(preview) > 4 {
				preview = append(append([]string(nil), preview[:4]...), fmt.Sprintf("... (+%d more)", len(targets)-4))
			}
			pb.plan.Warnings = append(pb.plan.Warnings, fmt.Sprintf("preserved instruction doc %s references quarantined path(s): %s", d, strings.Join(preview, ", ")))
		}
	}
}

func isInsideQuarantinedTarget(relSlash string, quarantinedRels map[string]bool) bool {
	if quarantinedRels[relSlash] {
		return true
	}
	for q := range quarantinedRels {
		if strings.HasPrefix(relSlash, q+"/") {
			return true
		}
	}
	return false
}

func collectInboundRefSurfaces(
	repoRoot string,
	opsCfg formats.OpskitConfig,
	hookSurfaces []adoptHookSurface,
	quarantinedRels map[string]bool,
	cache *scanCache,
	pb *planBuilder,
) []inboundRefSurface {
	var entrypoints []inboundRefSurface
	var docs []inboundRefSurface
	filesScanned := 0

	addBoundedSurface := func(dst *[]inboundRefSurface, fullPath, relLabel string, executable, isDoc bool) bool {
		if filesScanned >= maxRefSurfaceFiles {
			return false
		}
		info, err := os.Lstat(fullPath)
		if err != nil || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxRefSurfaceBytes {
			return false
		}
		data, err := os.ReadFile(fullPath)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return false
		}
		filesScanned++
		*dst = append(*dst, inboundRefSurface{
			label:      relLabel,
			executable: executable,
			isDoc:      isDoc,
			content:    string(data),
		})
		return true
	}

	// 1. .githooks/*
	githooksDir := filepath.Join(repoRoot, ".githooks")
	if _, isSym := cache.findSymlink(repoRoot, githooksDir); !isSym {
		if entries, err := os.ReadDir(githooksDir); err == nil {
			for _, e := range entries {
				if filesScanned >= maxRefSurfaceFiles {
					break
				}
				if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				rel := ".githooks/" + e.Name()
				if isInsideQuarantinedTarget(rel, quarantinedRels) {
					continue
				}
				addBoundedSurface(&entrypoints, filepath.Join(githooksDir, e.Name()), rel, true, false)
			}
		}
	}

	// 2. .github/workflows/*.{yml,yaml}: YAML-parsed jobs.*.steps[] + local ./.github/actions/* composite steps.
	wfDir := filepath.Join(repoRoot, ".github", "workflows")
	if _, isSym := cache.findSymlink(repoRoot, wfDir); !isSym {
		if entries, err := os.ReadDir(wfDir); err == nil {
			for _, e := range entries {
				if filesScanned >= maxRefSurfaceFiles {
					break
				}
				if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if ext != ".yml" && ext != ".yaml" {
					continue
				}
				rel := ".github/workflows/" + e.Name()
				if isInsideQuarantinedTarget(rel, quarantinedRels) {
					continue
				}
				fullWF := filepath.Join(wfDir, e.Name())
				info, err := os.Lstat(fullWF)
				if err != nil || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxRefSurfaceBytes {
					continue
				}
				data, err := os.ReadFile(fullWF)
				if err != nil || bytes.IndexByte(data, 0) >= 0 {
					continue
				}
				filesScanned++
				wfStepsContent, pathsIgnoreWarn := parseWorkflowRefInfo(repoRoot, rel, data, cache, &filesScanned)
				if pathsIgnoreWarn != "" {
					pb.plan.Warnings = append(pb.plan.Warnings, pathsIgnoreWarn)
				}
				if wfStepsContent != "" {
					entrypoints = append(entrypoints, inboundRefSurface{
						label:      rel,
						executable: true,
						content:    wfStepsContent,
					})
				}
			}
		}
	}

	// 3. Kept harness hooks (NEVER count hooks already marked "strip").
	strippedHooks := map[string]bool{}
	for _, it := range pb.plan.Items {
		if it.Category == "hook" && it.SelectedAction == "strip" {
			strippedHooks[canonicalHookKey(it)] = true
		}
	}
	for _, hs := range hookSurfaces {
		if hs.surf.Scope != harness.ScopeRepo {
			continue
		}
		if _, isSym := cache.findSymlink(repoRoot, hs.surf.Path); isSym {
			continue
		}
		extracted, _, _, ok := cache.extractHooks(hs)
		if !ok {
			continue
		}
		for _, hk := range extracted {
			key := "repo\x00" + filepath.Clean(hs.surf.Path) + "\x00" + hk.Group + "\x00" + hk.Event + "\x00" + hk.Command
			if strippedHooks[key] {
				continue
			}
			entrypoints = append(entrypoints, inboundRefSurface{
				label:      hs.surf.LockKey + " (hook " + hk.Event + ")",
				executable: true,
				content:    hk.Command,
			})
		}
	}

	// 4. Root Makefile & package.json "scripts" as active entrypoints.
	if cf := cache.readFile(filepath.Join(repoRoot, "Makefile")); cf.Exists && !cf.IsDir && !cf.IsSymlink && cf.Err == nil && len(cf.Bytes) <= maxRefSurfaceBytes && bytes.IndexByte(cf.Bytes, 0) < 0 {
		entrypoints = append(entrypoints, inboundRefSurface{
			label:      "Makefile",
			executable: true,
			content:    string(cf.Bytes),
		})
	}
	if cf := cache.readFile(filepath.Join(repoRoot, "package.json")); cf.Exists && !cf.IsDir && !cf.IsSymlink && cf.Err == nil && len(cf.Bytes) <= maxRefSurfaceBytes {
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if err := json.Unmarshal(cf.Bytes, &pkg); err == nil && len(pkg.Scripts) > 0 {
			var scriptLines []string
			for k, v := range pkg.Scripts {
				scriptLines = append(scriptLines, k+": "+v)
			}
			sort.Strings(scriptLines)
			entrypoints = append(entrypoints, inboundRefSurface{
				label:      "package.json (scripts)",
				executable: true,
				content:    strings.Join(scriptLines, "\n"),
			})
		}
	}

	// 4b. .opskit.yaml policy commands & lifecycle hooks.
	if opsCfg.Policy != nil {
		for idx, spec := range opsCfg.Policy.PreCommitCommands {
			if len(spec.Argv) == 0 {
				continue
			}
			label := spec.Name
			if label == "" {
				label = fmt.Sprintf("#%d", idx+1)
			}
			entrypoints = append(entrypoints, inboundRefSurface{
				label:      fmt.Sprintf(".opskit.yaml pre_commit_commands[%s]", label),
				executable: true,
				content:    strings.Join(spec.Argv, " "),
			})
		}
		for idx, spec := range opsCfg.Policy.PrePushCommands {
			if len(spec.Argv) == 0 {
				continue
			}
			label := spec.Name
			if label == "" {
				label = fmt.Sprintf("#%d", idx+1)
			}
			entrypoints = append(entrypoints, inboundRefSurface{
				label:      fmt.Sprintf(".opskit.yaml pre_push_commands[%s]", label),
				executable: true,
				content:    strings.Join(spec.Argv, " "),
			})
		}
	}
	if opsCfg.LifecycleHooks != nil {
		addLifecycle := func(event string, specs []formats.LifecycleHookSpec) {
			for idx, spec := range specs {
				if len(spec.Argv) == 0 {
					continue
				}
				label := spec.Name
				if label == "" {
					label = fmt.Sprintf("#%d", idx+1)
				}
				entrypoints = append(entrypoints, inboundRefSurface{
					label:      fmt.Sprintf(".opskit.yaml lifecycle_hooks.%s[%s]", event, label),
					executable: true,
					content:    strings.Join(spec.Argv, " "),
				})
			}
		}
		addLifecycle("session_start", opsCfg.LifecycleHooks.SessionStart)
		addLifecycle("pre_tool_use", opsCfg.LifecycleHooks.PreToolUse)
		addLifecycle("post_tool_use", opsCfg.LifecycleHooks.PostToolUse)
		addLifecycle("stop", opsCfg.LifecycleHooks.Stop)
	}

	// 5. scripts/**/* with bounded transitive reachability (maxScriptReachDepth hops):
	// hop 1 seeds from live entrypoints; hops 2..N expand through parsed script invocations
	// (ignoring comments, supporting caller-relative paths); orphaned scripts stay executable=false.
	var scriptSurfaces []inboundRefSurface
	scriptsDir := filepath.Join(repoRoot, "scripts")
	if _, isSym := cache.findSymlink(repoRoot, scriptsDir); !isSym {
		if info, err := os.Lstat(scriptsDir); err == nil && info.IsDir() {
			_ = filepath.WalkDir(scriptsDir, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				if filesScanned >= maxRefSurfaceFiles {
					return fs.SkipAll
				}
				if d.Type()&os.ModeSymlink != 0 {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				name := d.Name()
				if d.IsDir() && (name == ".git" || name == "node_modules") {
					return filepath.SkipDir
				}
				rel, rerr := filepath.Rel(repoRoot, p)
				if rerr != nil {
					return nil
				}
				relSlash := filepath.ToSlash(rel)
				if isInsideQuarantinedTarget(relSlash, quarantinedRels) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.IsDir() {
					addBoundedSurface(&scriptSurfaces, p, relSlash, false, false)
				}
				return nil
			})
		}
	}
	var frontier []int
	for i := range scriptSurfaces {
		for _, ep := range entrypoints {
			if contentReferencesPath(ep.content, scriptSurfaces[i].label) {
				scriptSurfaces[i].executable = true
				frontier = append(frontier, i)
				break
			}
		}
	}
	for depth := 1; depth < maxScriptReachDepth && len(frontier) > 0; depth++ {
		var nextFrontier []int
		for _, idx := range frontier {
			invocations := extractScriptInvocationTargets(scriptSurfaces[idx].label, scriptSurfaces[idx].content)
			if len(invocations) == 0 {
				continue
			}
			joined := strings.Join(invocations, "\n")
			for j := range scriptSurfaces {
				if scriptSurfaces[j].executable {
					continue
				}
				if contentReferencesPath(joined, scriptSurfaces[j].label) {
					scriptSurfaces[j].executable = true
					nextFrontier = append(nextFrontier, j)
				}
			}
		}
		frontier = nextFrontier
	}

	// 6. Doc surfaces: root AGENTS.md, CLAUDE.md, GEMINI.md (<= 256 KiB).
	for _, docName := range []string{"AGENTS.md", "CLAUDE.md", "GEMINI.md"} {
		full := filepath.Join(repoRoot, docName)
		cf := cache.readFile(full)
		if !cf.Exists || cf.IsDir || cf.IsSymlink || cf.Err != nil || len(cf.Bytes) > maxRefSurfaceBytes {
			continue
		}
		if bytes.IndexByte(cf.Bytes, 0) >= 0 {
			continue
		}
		docs = append(docs, inboundRefSurface{
			label:      docName,
			executable: false,
			isDoc:      true,
			content:    string(cf.Bytes),
		})
	}

	var surfaces []inboundRefSurface
	surfaces = append(surfaces, entrypoints...)
	surfaces = append(surfaces, scriptSurfaces...)
	surfaces = append(surfaces, docs...)
	return surfaces
}

func parseWorkflowRefInfo(repoRoot, relWF string, data []byte, cache *scanCache, filesScanned *int) (stepsContent string, pathsIgnoreWarn string) {
	var wf map[string]any
	if err := yaml.Unmarshal(data, &wf); err != nil || wf == nil {
		return "", ""
	}

	// Check on.*.paths-ignore for .claude/** without .agents/** / .codex/** / .opskit*
	if onRaw, ok := wf["on"].(map[string]any); ok {
		coversClaude := false
		coversOpskit := false
		for _, trigRaw := range onRaw {
			trigMap, ok := trigRaw.(map[string]any)
			if !ok {
				continue
			}
			piList, ok := trigMap["paths-ignore"].([]any)
			if !ok {
				continue
			}
			for _, patRaw := range piList {
				pat, ok := patRaw.(string)
				if !ok {
					continue
				}
				norm := strings.ToLower(strings.TrimSpace(pat))
				if strings.Contains(norm, ".claude") {
					coversClaude = true
				}
				if strings.Contains(norm, ".agents") || strings.Contains(norm, ".codex") || strings.Contains(norm, ".opskit") {
					coversOpskit = true
				}
			}
		}
		if coversClaude && !coversOpskit {
			pathsIgnoreWarn = fmt.Sprintf("workflow %s excludes .claude/** in paths-ignore without excluding .agents/**, .codex/**, or .opskit*; opskit sync commits will still trigger it", relWF)
		}
	}

	var stepParts []string
	var localActions []string
	collectStepsList := func(rawSteps any) {
		steps, ok := rawSteps.([]any)
		if !ok {
			return
		}
		for _, stRaw := range steps {
			st, ok := stRaw.(map[string]any)
			if !ok {
				continue
			}
			if runStr, ok := st["run"].(string); ok && strings.TrimSpace(runStr) != "" {
				stepParts = append(stepParts, runStr)
			}
			if usesStr, ok := st["uses"].(string); ok && strings.TrimSpace(usesStr) != "" {
				stepParts = append(stepParts, usesStr)
				cleanedUse := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(usesStr)), "./")
				if strings.HasPrefix(cleanedUse, ".github/actions/") {
					localActions = append(localActions, cleanedUse)
				}
			}
			if withMap, ok := st["with"].(map[string]any); ok {
				for _, v := range withMap {
					if vs, ok := v.(string); ok && strings.TrimSpace(vs) != "" {
						stepParts = append(stepParts, vs)
					}
				}
			}
		}
	}

	if jobsMap, ok := wf["jobs"].(map[string]any); ok {
		for _, jobRaw := range jobsMap {
			if jobMap, ok := jobRaw.(map[string]any); ok {
				collectStepsList(jobMap["steps"])
			}
		}
	}

	// Follow 1-hop local composite actions (./.github/actions/<name>/action.y*ml)
	seenAct := map[string]bool{}
	for _, actRel := range localActions {
		if seenAct[actRel] || *filesScanned >= maxRefSurfaceFiles {
			continue
		}
		seenAct[actRel] = true
		actDir := filepath.Join(repoRoot, filepath.FromSlash(actRel))
		if _, isSym := cache.findSymlink(repoRoot, actDir); isSym {
			continue
		}
		for _, fname := range []string{"action.yml", "action.yaml"} {
			fp := filepath.Join(actDir, fname)
			cf := cache.readFile(fp)
			if !cf.Exists || cf.IsDir || cf.IsSymlink || cf.Err != nil || len(cf.Bytes) > maxRefSurfaceBytes || bytes.IndexByte(cf.Bytes, 0) >= 0 {
				continue
			}
			*filesScanned++
			var actDoc map[string]any
			if err := yaml.Unmarshal(cf.Bytes, &actDoc); err == nil && actDoc != nil {
				if runsMap, ok := actDoc["runs"].(map[string]any); ok {
					collectStepsList(runsMap["steps"])
				}
			}
			break
		}
	}

	return strings.Join(stepParts, "\n"), pathsIgnoreWarn
}

func extractScriptInvocationTargets(callerLabel, content string) []string {
	callerDir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(callerLabel)))
	if callerDir == "." {
		callerDir = ""
	}
	ext := strings.ToLower(filepath.Ext(callerLabel))
	isShell := ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".ksh" || strings.HasPrefix(strings.TrimSpace(content), "#!") && strings.Contains(strings.SplitN(content, "\n", 2)[0], "sh")
	if isShell {
		p := syntax.NewParser(syntax.Variant(syntax.LangBash))
		file, err := p.Parse(strings.NewReader(content), callerLabel)
		if err == nil {
			var out []string
			syntax.Walk(file, func(n syntax.Node) bool {
				call, ok := n.(*syntax.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				for _, arg := range call.Args {
					raw := renderShellArgForScriptRef(arg)
					if raw == "" {
						continue
					}
					out = append(out, normalizeCallerScriptRef(callerDir, raw)...)
				}
				return true
			})
			return out
		}
	}
	// Fallback for Python/JS/TS or unparseable scripts: strip full-line comments and extract quoted/token paths.
	var stripped []string
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, "//") {
			continue
		}
		stripped = append(stripped, line)
	}
	if len(stripped) == 0 {
		return nil
	}
	joined := strings.Join(stripped, "\n")
	if callerDir != "" {
		return []string{joined}
	}
	return []string{joined}
}

func renderShellArgForScriptRef(w *syntax.Word) string {
	if s, ok := staticShellWord(w); ok {
		return s
	}
	var b strings.Builder
	if err := syntax.NewPrinter().Print(&b, w); err != nil {
		return ""
	}
	return strings.Trim(b.String(), `"'`)
}

func normalizeCallerScriptRef(callerDir, raw string) []string {
	norm := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	norm = strings.TrimPrefix(norm, `"`)
	norm = strings.TrimSuffix(norm, `"`)
	if norm == "" {
		return nil
	}
	var out []string
	out = append(out, norm)
	for _, marker := range []string{
		"${SCRIPT_DIR}/", "$SCRIPT_DIR/",
		"${DIR}/", "$DIR/",
		"${BASE_DIR}/", "$BASE_DIR/",
		"$(dirname \"$0\")/", "$(dirname \"${BASH_SOURCE[0]}\")/",
		"${CLAUDE_PROJECT_DIR:-.}/", "${CLAUDE_PROJECT_DIR}/", "$CLAUDE_PROJECT_DIR/",
	} {
		if idx := strings.Index(norm, marker); idx >= 0 {
			rest := strings.TrimLeft(norm[idx+len(marker):], "/")
			if rest != "" {
				if callerDir != "" && !strings.Contains(marker, "PROJECT_DIR") {
					out = append(out, filepath.ToSlash(filepath.Clean(filepath.Join(filepath.FromSlash(callerDir), filepath.FromSlash(rest)))))
				} else {
					out = append(out, rest)
				}
			}
		}
	}
	if strings.HasPrefix(norm, "./") || strings.HasPrefix(norm, "../") {
		if callerDir != "" {
			resolved := filepath.ToSlash(filepath.Clean(filepath.Join(filepath.FromSlash(callerDir), filepath.FromSlash(norm))))
			out = append(out, resolved)
		}
	}
	return out
}

func isPathWordOrDot(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
}

func contentReferencesPath(haystack, relTarget string) bool {
	if relTarget == "" || haystack == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], relTarget)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(relTarget)
		beforeOK := pos == 0 || !isPathWordOrDot(haystack[pos-1])
		afterOK := end == len(haystack) || !isPathWordOrDot(haystack[end])
		if beforeOK && afterOK {
			return true
		}
		offset = pos + 1
	}
}

var shellBuiltins = map[string]bool{
	"set": true, "cd": true, "command": true, "export": true, "unset": true,
	"local": true, "readonly": true, "test": true, "[": true, "[[": true,
	"true": true, "false": true, "echo": true, "printf": true, "eval": true,
	"exec": true, ".": true, "source": true, "exit": true, "return": true,
	"shift": true, "trap": true, "umask": true, "pwd": true, "type": true,
	"hash": true, "ulimit": true, "wait": true, "read": true, "builtin": true,
	"alias": true, "unalias": true, "kill": true, "jobs": true, "fg": true,
	"bg": true, "times": true, "getopts": true, "let": true, "shopt": true,
	"declare": true, "typeset": true, ":": true,
}

func expandCommandToken(raw, repoRoot, homeDir string) (string, bool) {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), `"'`))
	if s == "" {
		return "", false
	}
	if homeDir != "" {
		s = strings.ReplaceAll(s, "$HOME", homeDir)
		s = strings.ReplaceAll(s, "${HOME}", homeDir)
		if strings.HasPrefix(s, "~/") {
			s = filepath.Join(homeDir, s[2:])
		}
	}
	if repoRoot != "" {
		s = strings.ReplaceAll(s, "$CLAUDE_PROJECT_DIR", repoRoot)
		s = strings.ReplaceAll(s, "${CLAUDE_PROJECT_DIR}", repoRoot)
	}
	if strings.Contains(s, "$") {
		return "", false
	}
	return strings.TrimSpace(s), true
}

func checkCandidatePathExists(candidate, repoRoot string, cache *scanCache) bool {
	p := strings.TrimSpace(candidate)
	if p == "" {
		return true
	}
	if !filepath.IsAbs(p) && repoRoot != "" {
		p = filepath.Join(repoRoot, p)
	}
	return cache.readFile(p).Exists
}

func checkArgvMissingTarget(argv []string, repoRoot, homeDir string, cache *scanCache, checkBareBinaries bool) string {
	if len(argv) == 0 {
		return ""
	}
	exe, ok := expandCommandToken(argv[0], repoRoot, homeDir)
	if !ok || shellBuiltins[exe] {
		return ""
	}
	if strings.ContainsAny(exe, `/\`) {
		if !checkCandidatePathExists(exe, repoRoot, cache) {
			return exe
		}
	} else if checkBareBinaries && !cache.binaryExists(exe) {
		return exe
	}
	// Check interpreter script argument (e.g., `bash scripts/foo.sh`, `python3 scripts/bar.py`),
	// stopping immediately when inline-code flags (`-c`, `-e`, `-m`, `-lc`, etc.) are present.
	baseExe := strings.ToLower(strings.TrimSuffix(filepath.Base(exe), ".exe"))
	switch baseExe {
	case "bash", "sh", "zsh", "dash", "python", "python3", "node", "ruby", "perl":
		endOfFlags := false
		inlineCode := false
		var scriptArg string
		for _, rawArg := range argv[1:] {
			arg, ok := expandCommandToken(rawArg, repoRoot, homeDir)
			if !ok {
				inlineCode = true
				break
			}
			if !endOfFlags && arg == "--" {
				endOfFlags = true
				continue
			}
			if !endOfFlags && strings.HasPrefix(arg, "-") {
				if isInterpreterInlineFlag(baseExe, arg) {
					inlineCode = true
					break
				}
				continue
			}
			scriptArg = arg
			break
		}
		if !inlineCode && scriptArg != "" {
			if strings.ContainsAny(scriptArg, `/\`) || strings.HasSuffix(scriptArg, ".sh") || strings.HasSuffix(scriptArg, ".py") || strings.HasSuffix(scriptArg, ".js") {
				if !checkCandidatePathExists(scriptArg, repoRoot, cache) {
					return scriptArg
				}
			}
		}
	}
	return ""
}

func findMissingArgvTarget(argv []string, repoRoot, homeDir string, cache *scanCache, checkBareBinaries bool) string {
	return checkArgvMissingTarget(argv, repoRoot, homeDir, cache, checkBareBinaries)
}

func findMissingCommandTarget(cmdLine, repoRoot, homeDir string, cache *scanCache) string {
	return findMissingCommandTargetOpts(cmdLine, repoRoot, homeDir, cache, true)
}

func findMissingCommandTargetOpts(cmdLine, repoRoot, homeDir string, cache *scanCache, checkBareBinaries bool) string {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return ""
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(trimmed), "hook")
	if err != nil || len(file.Stmts) == 0 {
		return ""
	}
	printWord := func(w *syntax.Word) (string, bool) {
		var buf bytes.Buffer
		if err := syntax.NewPrinter().Print(&buf, w); err != nil {
			return "", false
		}
		return expandCommandToken(buf.String(), repoRoot, homeDir)
	}

	for _, stmt := range file.Stmts {
		for _, call := range collectTopLevelCalls(stmt.Cmd) {
			if len(call.Args) == 0 {
				continue
			}
			argv := make([]string, 0, len(call.Args))
			for _, w := range call.Args {
				tok, ok := printWord(w)
				if !ok {
					if len(argv) == 0 {
						break
					}
					// Dynamic arg stops interpreter script check safely (treat as inline/dynamic).
					argv = append(argv, "-c")
					break
				}
				argv = append(argv, tok)
			}
			if len(argv) > 0 && argv[0] == "exec" {
				argv = argv[1:]
			}
			if missing := checkArgvMissingTarget(argv, repoRoot, homeDir, cache, checkBareBinaries); missing != "" {
				return missing
			}
		}
	}
	return ""
}

func collectTopLevelCalls(cmd syntax.Command) []*syntax.CallExpr {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return []*syntax.CallExpr{c}
	case *syntax.BinaryCmd:
		var out []*syntax.CallExpr
		if c.X != nil {
			out = append(out, collectTopLevelCalls(c.X.Cmd)...)
		}
		if c.Y != nil {
			out = append(out, collectTopLevelCalls(c.Y.Cmd)...)
		}
		return out
	default:
		return nil
	}
}

func isInterpreterInlineFlag(baseExe, flag string) bool {
	if !strings.HasPrefix(flag, "-") || flag == "-" || flag == "--" {
		return false
	}
	switch baseExe {
	case "bash", "sh", "zsh", "dash":
		if strings.HasPrefix(flag, "--") {
			return flag == "--command"
		}
		return strings.ContainsRune(flag[1:], 'c')
	case "python", "python3":
		if strings.HasPrefix(flag, "--") {
			return false
		}
		return strings.ContainsAny(flag[1:], "cm")
	case "node", "ruby", "perl":
		if strings.HasPrefix(flag, "--") {
			return flag == "--eval" || flag == "--print"
		}
		return strings.ContainsAny(flag[1:], "epnE")
	}
	return false
}

func loadLockedPaths(cache *scanCache, repoRoot string, resolver paths.Resolver, includeRepo, includeMachine bool, plan *Plan) map[string]bool {
	out := map[string]bool{}
	if includeRepo && repoRoot != "" {
		if cf := cache.readFile(filepath.Join(repoRoot, ".opskit", "kit.lock")); cf.Exists && cf.Err == nil {
			if lock, err := formats.LoadKitLockJSON(cf.Bytes); err == nil {
				for k := range lock.Entries {
					out[filepath.Clean(filepath.Join(repoRoot, filepath.FromSlash(k)))] = true
				}
			} else if plan != nil {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not parse .opskit/kit.lock: %v", err))
			}
		}
	}
	if includeMachine {
		if lockPath, err := resolver.MachineLockPath(); err == nil {
			if cf := cache.readFile(lockPath); cf.Exists && cf.Err == nil {
				if lock, err := formats.LoadKitLockJSON(cf.Bytes); err == nil {
					if home, herr := resolver.Home(); herr == nil && home != "" {
						for k := range lock.Entries {
							if strings.HasPrefix(k, "~/") {
								out[filepath.Clean(filepath.Join(home, filepath.FromSlash(k[2:])))] = true
							}
						}
					}
				} else if plan != nil {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not parse machine kit.lock: %v", err))
				}
			}
		}
	}
	return out
}

func itemID(kind, scope, target, detail string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + scope + "\x00" + target + "\x00" + detail))
	return fmt.Sprintf("%s-%s", kind, hex.EncodeToString(sum[:6]))
}

func computePlanSHA256(p Plan) string {
	cp := p
	cp.PlanSHA256 = ""
	cp.GeneratedAt = ""
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
