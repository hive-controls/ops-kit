// Package overlay resolves user-configured local/private overlay repositories and
// merges their fleet-index, providers, dispatch targets, packs, rules, and skills.
package overlay

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// Overlay represents a resolved, enabled local overlay root directory.
type Overlay struct {
	Name              string
	Root              string
	TrustedAdoptRules bool
}

// ResolveOverlayRoot expands ~/ and resolves relative overlay paths against cfgDir consistently.
func ResolveOverlayRoot(resolver paths.Resolver, rawPath string) (string, error) {
	expanded, err := resolver.ExpandHome(rawPath)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(expanded) {
		if cfgDir, cerr := resolver.ConfigDir(); cerr == nil && strings.TrimSpace(cfgDir) != "" {
			expanded = filepath.Join(cfgDir, expanded)
		}
	}
	return filepath.Clean(expanded), nil
}

// ResolveOverlays expands and validates all enabled overlays declared in profile.yaml,
// preserving declaration order so later overlays can override earlier ones.
func ResolveOverlays(resolver paths.Resolver, prof formats.ProfileConfig) ([]Overlay, error) {
	if len(prof.Overlays) == 0 {
		return nil, nil
	}
	out := make([]Overlay, 0, len(prof.Overlays))
	seen := make(map[string]bool, len(prof.Overlays))

	for _, ov := range prof.Overlays {
		if ov.Enabled != nil && !*ov.Enabled {
			continue
		}
		name := strings.TrimSpace(ov.Name)
		if name == "" {
			return nil, fmt.Errorf("overlay entry missing name")
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate enabled overlay name %q", name)
		}
		seen[name] = true

		cleanRoot, err := ResolveOverlayRoot(resolver, ov.Path)
		if err != nil {
			return nil, fmt.Errorf("resolve overlay %q path %q: %w", name, ov.Path, err)
		}

		info, err := os.Lstat(cleanRoot)
		if err != nil {
			return nil, fmt.Errorf("stat overlay %q (%s): %w", name, cleanRoot, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("overlay %q root %s is a symlink (symlinks disallowed)", name, cleanRoot)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("overlay %q root %s is not a directory", name, cleanRoot)
		}
		out = append(out, Overlay{
			Name:              name,
			Root:              cleanRoot,
			TrustedAdoptRules: ov.TrustedAdoptRules,
		})
	}
	return out, nil
}

// RepoOverrideBundle holds per-repository rules, skills, agents, and merged repo.yaml config
// loaded across overlays for a canonical repository slug.
type RepoOverrideBundle struct {
	Rules  []content.Rule
	Skills []content.Skill
	Agents []content.Agent
	Config *formats.RepoOverrideConfig
}

// LoadRules loads <overlay>/rules/*.md across all overlays in order (rejecting symlinks),
// deduplicating by filename with later overlays taking precedence.
func LoadRules(overlays []Overlay) ([]content.Rule, error) {
	if len(overlays) == 0 {
		return nil, nil
	}
	byBase := make(map[string]content.Rule)
	for _, ov := range overlays {
		dir := filepath.Join(ov.Root, "rules")
		if err := loadOverlayMarkdownRulesDir(ov.Name, ov.Root, dir, "overlay-", byBase); err != nil {
			return nil, fmt.Errorf("overlay %q rules: %w", ov.Name, err)
		}
	}
	return sortedRulesMap(byBase), nil
}

// LoadRepoRules loads <overlay>/repo-rules/<repoSlug>/*.md across all overlays in order
// (rejecting symlinks and traversal), deduplicating by filename with later overlays taking precedence.
func LoadRepoRules(overlays []Overlay, repoSlug string) ([]content.Rule, error) {
	if len(overlays) == 0 {
		return nil, nil
	}
	slug, err := validateRepoSlug(repoSlug)
	if err != nil {
		return nil, nil
	}
	byBase := make(map[string]content.Rule)
	for _, ov := range overlays {
		parentDir := filepath.Join(ov.Root, "repo-rules")
		if err := rejectSymlinkDir(parentDir); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("overlay %q repo-rules: %w", ov.Name, err)
		}
		dir := filepath.Join(parentDir, slug)
		if err := loadOverlayMarkdownRulesDir(ov.Name, ov.Root, dir, "overlay-repo-", byBase); err != nil {
			return nil, fmt.Errorf("overlay %q repo-rules/%s: %w", ov.Name, slug, err)
		}
	}
	return sortedRulesMap(byBase), nil
}

// LoadRepoOverride loads per-repository overrides across overlays in declaration order:
//  1. Backward-compatible <overlay>/repo-rules/<slug>/*.md
//  2. Symmetric <overlay>/repos/<slug>/rules/*.md (overriding same filename from legacy or earlier overlays)
//  3. <overlay>/repos/<slug>/skills/*/SKILL.md (via content.LoadSkillTreeOS)
//  4. <overlay>/repos/<slug>/repo.yaml (validated via formats.LoadRepoOverrideYAML and merged)
func LoadRepoOverride(overlays []Overlay, repoSlug string) (RepoOverrideBundle, error) {
	slug, err := validateRepoSlug(repoSlug)
	if err != nil {
		return RepoOverrideBundle{}, err
	}
	if len(overlays) == 0 {
		return RepoOverrideBundle{}, nil
	}

	byRuleBase := make(map[string]content.Rule)
	bySkillName := make(map[string]content.Skill)
	byAgentName := make(map[string]content.Agent)
	var mergedCfg *formats.RepoOverrideConfig

	for _, ov := range overlays {
		// 1. Legacy <overlay>/repo-rules/<slug>/*.md
		legacyParent := filepath.Join(ov.Root, "repo-rules")
		if err := checkOptionalOverlayDir(ov.Root, legacyParent); err != nil {
			return RepoOverrideBundle{}, fmt.Errorf("overlay %q repo-rules: %w", ov.Name, err)
		} else if dirExists(legacyParent) {
			legacyDir := filepath.Join(legacyParent, slug)
			if err := loadOverlayMarkdownRulesDir(ov.Name, ov.Root, legacyDir, "overlay-repo-", byRuleBase); err != nil {
				return RepoOverrideBundle{}, fmt.Errorf("overlay %q repo-rules/%s: %w", ov.Name, slug, err)
			}
		}

		// 2-4. Symmetric <overlay>/repos/<slug>/
		slugDir, ok, err := resolveOverlayRepoDir(ov, slug)
		if err != nil {
			return RepoOverrideBundle{}, err
		}
		if !ok {
			continue
		}

		rulesDir := filepath.Join(slugDir, "rules")
		if err := loadOverlayMarkdownRulesDir(ov.Name, ov.Root, rulesDir, "overlay-repo-", byRuleBase); err != nil {
			return RepoOverrideBundle{}, fmt.Errorf("overlay %q repos/%s/rules: %w", ov.Name, slug, err)
		}

		skillsDir := filepath.Join(slugDir, "skills")
		loadedSkills, err := content.LoadSkillTreeOS(ov.Root, skillsDir)
		if err != nil {
			return RepoOverrideBundle{}, fmt.Errorf("overlay %q repos/%s/skills: %w", ov.Name, slug, err)
		}
		for _, sk := range loadedSkills {
			bySkillName[sk.Name] = sk
		}

		agentsDir := filepath.Join(slugDir, "agents")
		loadedAgents, err := content.LoadAgentTreeOS(ov.Root, agentsDir)
		if err != nil {
			return RepoOverrideBundle{}, fmt.Errorf("overlay %q repos/%s/agents: %w", ov.Name, slug, err)
		}
		for _, ag := range loadedAgents {
			ag.Source = "overlay-repo:" + ov.Name
			byAgentName[ag.Name] = ag
		}

		parsedCfg, err := loadOverlayRepoYAMLFile(ov, slugDir, slug)
		if err != nil {
			return RepoOverrideBundle{}, err
		}
		mergedCfg = mergeRepoOverrideConfig(mergedCfg, parsedCfg)
	}

	return RepoOverrideBundle{
		Rules:  sortedRulesMap(byRuleBase),
		Skills: sortedSkillsMap(bySkillName),
		Agents: sortedAgentsMap(byAgentName),
		Config: mergedCfg,
	}, nil
}

// LoadRepoOverrideConfig loads and merges ONLY <overlay>/repos/<slug>/repo.yaml across overlays
// in declaration order without reading repo-rules/, rules/*.md, or walking skills/.
func LoadRepoOverrideConfig(overlays []Overlay, repoSlug string) (*formats.RepoOverrideConfig, error) {
	slug, err := validateRepoSlug(repoSlug)
	if err != nil {
		return nil, err
	}
	if len(overlays) == 0 {
		return nil, nil
	}

	var mergedCfg *formats.RepoOverrideConfig
	for _, ov := range overlays {
		slugDir, ok, err := resolveOverlayRepoDir(ov, slug)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		parsedCfg, err := loadOverlayRepoYAMLFile(ov, slugDir, slug)
		if err != nil {
			return nil, err
		}
		mergedCfg = mergeRepoOverrideConfig(mergedCfg, parsedCfg)
	}
	return mergedCfg, nil
}

func resolveOverlayRepoDir(ov Overlay, slug string) (string, bool, error) {
	reposParent := filepath.Join(ov.Root, "repos")
	if err := checkOptionalOverlayDir(ov.Root, reposParent); err != nil {
		return "", false, fmt.Errorf("overlay %q repos: %w", ov.Name, err)
	}
	if !dirExists(reposParent) {
		return "", false, nil
	}
	slugDir := filepath.Join(reposParent, slug)
	if err := checkOptionalOverlayDir(ov.Root, slugDir); err != nil {
		return "", false, fmt.Errorf("overlay %q repos/%s: %w", ov.Name, slug, err)
	}
	if !dirExists(slugDir) {
		return "", false, nil
	}
	return slugDir, true, nil
}

func loadOverlayRepoYAMLFile(ov Overlay, slugDir, slug string) (*formats.RepoOverrideConfig, error) {
	repoYAMLPath := filepath.Join(slugDir, "repo.yaml")
	info, err := os.Lstat(repoYAMLPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat overlay %q repos/%s/repo.yaml: %w", ov.Name, slug, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("overlay %q repos/%s/repo.yaml is a symlink (symlinks disallowed)", ov.Name, slug)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("overlay %q repos/%s/repo.yaml is not a regular file", ov.Name, slug)
	}
	if err := paths.RejectSymlinks(ov.Root, repoYAMLPath); err != nil {
		return nil, fmt.Errorf("overlay %q repos/%s/repo.yaml: %w", ov.Name, slug, err)
	}
	raw, _, err := content.ReadBoundedOSFile(repoYAMLPath, content.MaxSkillAssetBytes)
	if err != nil {
		return nil, fmt.Errorf("read overlay %q repos/%s/repo.yaml: %w", ov.Name, slug, err)
	}
	parsed, err := formats.LoadRepoOverrideYAML(raw)
	if err != nil {
		return nil, fmt.Errorf("load overlay %q repos/%s/repo.yaml: %w", ov.Name, slug, err)
	}
	return &parsed, nil
}

func validateRepoSlug(repoSlug string) (string, error) {
	slug := strings.TrimSpace(repoSlug)
	if !repos.IsSafeSlug(slug) {
		return "", fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	return slug, nil
}

func checkOptionalOverlayDir(ovRoot, dir string) error {
	if err := rejectSymlinkDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return paths.RejectSymlinks(ovRoot, dir)
		}
		return err
	}
	return paths.RejectSymlinks(ovRoot, dir)
}

func dirExists(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func loadOverlayMarkdownRulesDir(ovName, ovRoot, dir, namePrefix string, byBase map[string]content.Rule) error {
	if err := rejectSymlinkDir(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return paths.RejectSymlinks(ovRoot, dir)
		}
		return err
	}
	if err := paths.RejectSymlinks(ovRoot, dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			return fmt.Errorf("stat %s: %w", full, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink (symlinks disallowed)", full)
		}
		if info.IsDir() {
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", full)
		}
		if err := paths.RejectSymlinks(ovRoot, full); err != nil {
			return err
		}
		raw, _, err := content.ReadBoundedOSFile(full, content.MaxSkillAssetBytes)
		if err != nil {
			return fmt.Errorf("read %s: %w", full, err)
		}
		byBase[name] = content.Rule{
			Name:    namePrefix + name,
			Content: string(raw),
		}
	}
	return nil
}

func sortedRulesMap(byBase map[string]content.Rule) []content.Rule {
	if len(byBase) == 0 {
		return nil
	}
	bases := make([]string, 0, len(byBase))
	for b := range byBase {
		bases = append(bases, b)
	}
	sort.Strings(bases)
	out := make([]content.Rule, 0, len(bases))
	for _, b := range bases {
		out = append(out, byBase[b])
	}
	return out
}

func sortedSkillsMap(byName map[string]content.Skill) []content.Skill {
	if len(byName) == 0 {
		return nil
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]content.Skill, 0, len(names))
	for _, n := range names {
		out = append(out, byName[n])
	}
	return out
}

func sortedAgentsMap(byName map[string]content.Agent) []content.Agent {
	if len(byName) == 0 {
		return nil
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]content.Agent, 0, len(names))
	for _, n := range names {
		out = append(out, byName[n])
	}
	return out
}

func mergeRepoOverrideConfig(dst, src *formats.RepoOverrideConfig) *formats.RepoOverrideConfig {
	if src == nil {
		return dst
	}
	if dst == nil {
		dst = &formats.RepoOverrideConfig{Version: 1}
	}
	if p := strings.TrimSpace(src.Projection); p != "" {
		dst.Projection = p
	}
	if src.TrackLocalAuthored != nil {
		v := *src.TrackLocalAuthored
		dst.TrackLocalAuthored = &v
	}
	dst.Packs = MergeUniqueStrings(dst.Packs, src.Packs)
	dst.PreservePaths = MergeUniqueStrings(dst.PreservePaths, src.PreservePaths)
	dst.IncludeInstructions = MergeUniqueStrings(dst.IncludeInstructions, src.IncludeInstructions)
	if len(src.MCPs) > 0 {
		if dst.MCPs == nil {
			dst.MCPs = make(map[string]formats.MCPServerSpec, len(src.MCPs))
		}
		for k, v := range src.MCPs {
			dst.MCPs[k] = v
		}
	}
	if src.LifecycleHooks != nil {
		dst.LifecycleHooks = MergeLifecycleHooks(dst.LifecycleHooks, src.LifecycleHooks)
	}
	return dst
}

// MergeRepoOverrideIntoOpskit merges overlay repo.yaml overrides onto a base OpskitConfig
// without mutating base's slices or maps.
func MergeRepoOverrideIntoOpskit(base formats.OpskitConfig, ov formats.RepoOverrideConfig) formats.OpskitConfig {
	if p := strings.TrimSpace(ov.Projection); p != "" {
		base.Projection = p
	}
	if ov.TrackLocalAuthored != nil {
		base.TrackLocalAuthored = *ov.TrackLocalAuthored
	}
	base.Packs = MergeUniqueStrings(base.Packs, ov.Packs)
	base.PreservePaths = MergeUniqueStrings(base.PreservePaths, ov.PreservePaths)
	base.IncludeInstructions = MergeUniqueStrings(base.IncludeInstructions, ov.IncludeInstructions)
	if len(base.MCPs) > 0 || len(ov.MCPs) > 0 {
		mergedMCPs := make(map[string]formats.MCPServerSpec, len(base.MCPs)+len(ov.MCPs))
		for k, v := range base.MCPs {
			mergedMCPs[k] = v
		}
		for k, v := range ov.MCPs {
			mergedMCPs[k] = v
		}
		base.MCPs = mergedMCPs
	}
	if ov.LifecycleHooks != nil {
		base.LifecycleHooks = MergeLifecycleHooks(base.LifecycleHooks, ov.LifecycleHooks)
	}
	return base
}

// MergeUniqueStrings merges base and extra, trimming whitespace and deduplicating while preserving order.
func MergeUniqueStrings(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, item := range list {
			t := strings.TrimSpace(item)
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// MergeLifecycleHooks merges ov hook definitions onto base without mutating base or ov.
func MergeLifecycleHooks(base, ov *formats.LifecycleHooksConfig) *formats.LifecycleHooksConfig {
	if ov == nil {
		return base
	}
	out := &formats.LifecycleHooksConfig{}
	if base != nil {
		out.SessionStart = append([]formats.LifecycleHookSpec(nil), base.SessionStart...)
		out.PreToolUse = append([]formats.LifecycleHookSpec(nil), base.PreToolUse...)
		out.PostToolUse = append([]formats.LifecycleHookSpec(nil), base.PostToolUse...)
		out.Stop = append([]formats.LifecycleHookSpec(nil), base.Stop...)
	}
	out.SessionStart = mergeLifecycleHookList(out.SessionStart, ov.SessionStart)
	out.PreToolUse = mergeLifecycleHookList(out.PreToolUse, ov.PreToolUse)
	out.PostToolUse = mergeLifecycleHookList(out.PostToolUse, ov.PostToolUse)
	out.Stop = mergeLifecycleHookList(out.Stop, ov.Stop)
	return out
}

func mergeLifecycleHookList(dst, src []formats.LifecycleHookSpec) []formats.LifecycleHookSpec {
	if len(src) == 0 {
		return dst
	}
	out := append([]formats.LifecycleHookSpec(nil), dst...)
	idxByName := make(map[string]int, len(out))
	for i, h := range out {
		idxByName[h.Name] = i
	}
	for _, h := range src {
		cp := h
		cp.Argv = append([]string(nil), h.Argv...)
		if idx, exists := idxByName[h.Name]; exists {
			out[idx] = cp
			continue
		}
		idxByName[h.Name] = len(out)
		out = append(out, cp)
	}
	return out
}

// LoadSkills loads <overlay>/skills/*/SKILL.md across all overlays in order (rejecting symlinks),
// parsing frontmatter cleanly and letting later overlays override duplicate skill names.
func LoadSkills(overlays []Overlay) ([]content.Skill, error) {
	if len(overlays) == 0 {
		return nil, nil
	}
	byName := make(map[string]content.Skill)
	for _, ov := range overlays {
		loaded, err := content.LoadSkillTreeOS(ov.Root, filepath.Join(ov.Root, "skills"))
		if err != nil {
			return nil, fmt.Errorf("overlay %q skills: %w", ov.Name, err)
		}
		for _, sk := range loaded {
			byName[sk.Name] = sk
		}
	}
	if len(byName) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]content.Skill, 0, len(names))
	for _, n := range names {
		out = append(out, byName[n])
	}
	return out, nil
}

// LoadAgents loads <overlay>/agents/*.md across all overlays in declaration order (rejecting symlinks),
// validating strict canonical frontmatter and letting later overlays override duplicate agent names.
func LoadAgents(overlays []Overlay) ([]content.Agent, error) {
	if len(overlays) == 0 {
		return nil, nil
	}
	byName := make(map[string]content.Agent)
	for _, ov := range overlays {
		loaded, err := content.LoadAgentTreeOS(ov.Root, filepath.Join(ov.Root, "agents"))
		if err != nil {
			return nil, fmt.Errorf("overlay %q agents: %w", ov.Name, err)
		}
		for _, ag := range loaded {
			ag.Source = "overlay:" + ov.Name
			byName[ag.Name] = ag
		}
	}
	return sortedAgentsMap(byName), nil
}

// PackResolution describes the winning source and any shadowed lower-precedence sources for a pack.
type PackResolution struct {
	Name            string
	Source          string   // "local", "overlay:<name>", or "embedded"
	Dir             string   // on-disk pack directory, or "" when embedded
	ShadowedSources []string // lower-precedence sources overridden by Source, in descending precedence order
}

// Load loads the winning pack content from disk (local/overlay) or the embedded catalog.
func (r PackResolution) Load() (content.Pack, error) {
	if r.Dir != "" {
		return content.LoadPackDir(r.Name, r.Dir)
	}
	return content.LoadPack(r.Name)
}

// DiscoverPacks enumerates all available packs across machine-local (<cfgDir>/packs/),
// configured overlays (<overlay>/packs/), and embedded official packs, returning them
// sorted deterministically by name with winning source and shadowed lower-precedence sources.
func DiscoverPacks(overlays []Overlay, cfgDir string) ([]PackResolution, error) {
	byName := make(map[string]*PackResolution)
	record := func(name, source, dir string) {
		if existing, ok := byName[name]; ok {
			existing.ShadowedSources = append(existing.ShadowedSources, source)
			return
		}
		byName[name] = &PackResolution{
			Name:   name,
			Source: source,
			Dir:    dir,
		}
	}

	if strings.TrimSpace(cfgDir) != "" {
		localPacks, err := listPackDirsInRoot(filepath.Join(cfgDir, "packs"))
		if err != nil {
			return nil, err
		}
		for _, name := range sortedMapKeys(localPacks) {
			record(name, "local", localPacks[name])
		}
	}

	for i := len(overlays) - 1; i >= 0; i-- {
		ov := overlays[i]
		ovPacks, err := listPackDirsInRoot(filepath.Join(ov.Root, "packs"))
		if err != nil {
			return nil, fmt.Errorf("overlay %q: %w", ov.Name, err)
		}
		for _, name := range sortedMapKeys(ovPacks) {
			record(name, "overlay:"+ov.Name, ovPacks[name])
		}
	}

	embeddedNames, err := content.ListPacks()
	if err != nil {
		return nil, err
	}
	for _, name := range embeddedNames {
		record(name, "embedded", "")
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]PackResolution, 0, len(names))
	for _, name := range names {
		out = append(out, *byName[name])
	}
	return out, nil
}

// ResolvePackAll resolves one pack name across machine-local (<cfgDir>/packs/),
// configured overlays (<overlay>/packs/), and embedded official packs, returning
// the winning source and any shadowed lower-precedence sources.
func ResolvePackAll(overlays []Overlay, cfgDir, packName string) (PackResolution, bool, error) {
	clean := strings.TrimSpace(packName)
	if err := formats.ValidateSafeKebabID("pack", clean); err != nil {
		return PackResolution{}, false, err
	}

	var (
		res   PackResolution
		found bool
	)
	record := func(source, dir string) {
		if found {
			res.ShadowedSources = append(res.ShadowedSources, source)
			return
		}
		res = PackResolution{
			Name:   clean,
			Source: source,
			Dir:    dir,
		}
		found = true
	}

	if strings.TrimSpace(cfgDir) != "" {
		dir, err := checkPackDirCandidate(filepath.Join(cfgDir, "packs"), clean)
		if err != nil {
			return PackResolution{}, false, err
		}
		if dir != "" {
			record("local", dir)
		}
	}
	for i := len(overlays) - 1; i >= 0; i-- {
		ov := overlays[i]
		dir, err := checkPackDirCandidate(filepath.Join(ov.Root, "packs"), clean)
		if err != nil {
			return PackResolution{}, false, fmt.Errorf("overlay %q: %w", ov.Name, err)
		}
		if dir != "" {
			record("overlay:"+ov.Name, dir)
		}
	}
	embeddedNames, err := content.ListPacks()
	if err != nil {
		return PackResolution{}, false, err
	}
	for _, name := range embeddedNames {
		if name == clean {
			record("embedded", "")
			break
		}
	}
	return res, found, nil
}

// ResolvePackDir resolves packName with precedence:
//  1. <cfgDir>/packs/<packName>/
//  2. <overlay>/packs/<packName>/ (reverse order: later overlay wins)
//  3. false (caller falls back to embedded official pack)
//
// Rejects invalid pack names and any symlinks in packs/ parent or pack directories.
func ResolvePackDir(overlays []Overlay, cfgDir, packName string) (dir string, source string, ok bool, err error) {
	res, found, err := ResolvePackAll(overlays, cfgDir, packName)
	if err != nil {
		return "", "", false, err
	}
	if !found || res.Source == "embedded" || res.Dir == "" {
		return "", "", false, nil
	}
	source = res.Source
	if source == "local" {
		source = "local:" + res.Dir
	}
	return res.Dir, source, true, nil
}

func listPackDirsInRoot(packsRoot string) (map[string]string, error) {
	if err := rejectSymlinkDir(packsRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
			return nil, nil
		}
		return nil, fmt.Errorf("packs dir %s: %w", packsRoot, err)
	}
	entries, err := os.ReadDir(packsRoot)
	if err != nil {
		return nil, fmt.Errorf("read packs dir %s: %w", packsRoot, err)
	}
	out := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		candidate := filepath.Join(packsRoot, name)
		info, err := os.Lstat(candidate)
		if err != nil {
			return nil, fmt.Errorf("stat pack %q (%s): %w", name, candidate, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("pack %q at %s is a symlink (symlinks disallowed)", name, candidate)
		}
		if !info.IsDir() || strings.HasPrefix(name, ".") || !formats.IsSafeKebabID(name) {
			continue
		}
		out[name] = candidate
	}
	return out, nil
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func checkPackDirCandidate(packsRoot, packName string) (string, error) {
	if err := rejectSymlinkDir(packsRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
			return "", nil
		}
		return "", fmt.Errorf("packs dir %s: %w", packsRoot, err)
	}
	candidate := filepath.Join(packsRoot, packName)
	info, err := os.Lstat(candidate)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("stat pack %q (%s): %w", packName, candidate, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("pack %q at %s is a symlink (symlinks disallowed)", packName, candidate)
	}
	if !info.IsDir() {
		return "", nil
	}
	return candidate, nil
}

// FleetIndexPaths returns existing fleet-index.yaml (or .json) paths across overlays in order.
func FleetIndexPaths(overlays []Overlay) []string {
	return collectOverlayFiles(overlays, "fleet-index.yaml", "fleet-index.json")
}

// ProvidersPaths returns existing providers.yaml (or .json) paths across overlays in order.
func ProvidersPaths(overlays []Overlay) []string {
	return collectOverlayFiles(overlays, "providers.yaml", "providers.json")
}

// DispatchTargetsPaths returns existing dispatch-targets.yaml (or .json) paths across overlays in order.
func DispatchTargetsPaths(overlays []Overlay) []string {
	return collectOverlayFiles(overlays, "dispatch-targets.yaml", "dispatch-targets.json")
}

func collectOverlayFiles(overlays []Overlay, yamlName, jsonName string) []string {
	var out []string
	for _, ov := range overlays {
		picked := ""
		for _, candidate := range []string{yamlName, jsonName} {
			p := filepath.Join(ov.Root, candidate)
			info, err := os.Lstat(p)
			if err != nil {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
				continue
			}
			picked = p
			break
		}
		if picked != "" {
			out = append(out, picked)
		}
	}
	return out
}

func rejectSymlinkDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink (symlinks disallowed)", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory: %w", dir, fs.ErrInvalid)
	}
	return nil
}
