package harness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// ExtractedMCP describes one MCP server entry parsed from a harness config surface,
// strictly carrying redacted metadata (env key names only, never raw secret values).
type ExtractedMCP struct {
	Name         string
	ProjectPath  string   // non-empty for Claude per-project ~/.claude.json projects[path].mcpServers
	SectionPath  []string // config section path where the entry was found (e.g. ["mcp","servers"] or ["mcp"])
	Command      string
	Args         []string
	URL          string
	PlainEnvKeys []string // non-empty when plaintext `env` keys are present in config
}

// ExtractedHook describes one hook command entry parsed from a harness hook config surface.
type ExtractedHook struct {
	Group   string // non-empty for Antigravity named hook groups
	Event   string
	Matcher string
	Command string
	// Fields is the hook object as written in the config (JSON surfaces only); nil for TOML surfaces.
	Fields map[string]any `json:"-"`
}

// RepoSkillLockPrefixes collects unique, sorted repo-scoped writable SkillSurface.LockPrefix
// values declared by adapters (e.g. ".agents/skills/", ".claude/skills/").
func RepoSkillLockPrefixes(adapters []HarnessAdapter) []string {
	seen := make(map[string]struct{})
	var out []string
	target := Target{RepoRoot: "repo", ScopeFilter: ScopeRepo}
	for _, ad := range adapters {
		if ad == nil {
			continue
		}
		for _, sk := range ad.Surfaces(target).Skills {
			if sk.Scope != ScopeRepo || sk.InspectOnly {
				continue
			}
			norm := paths.NormalizeLockKey(sk.LockPrefix)
			if norm == "" || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "~") || strings.HasPrefix(norm, "..") {
				continue
			}
			if !strings.HasSuffix(norm, "/") {
				norm += "/"
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

// MatchesChange reports whether s declares a surface matching ch's Path, Scope, and LockKey
// (or skill directory + LockPrefix for ModeFile skills).
func (s HarnessSurfaces) MatchesChange(ch PlannedChange) bool {
	clean := filepath.Clean(strings.TrimSpace(ch.Path))
	normKey := filepath.ToSlash(strings.TrimSpace(ch.LockKey))
	if clean == "" {
		return false
	}
	for _, ins := range s.Instructions {
		if filepath.Clean(ins.Path) == clean && ins.Scope == ch.Scope && filepath.ToSlash(ins.LockKey) == normKey {
			return true
		}
	}
	for _, h := range s.Hooks {
		if h.InspectOnly {
			continue
		}
		if filepath.Clean(h.Path) == clean && h.Scope == ch.Scope && filepath.ToSlash(h.LockKey) == normKey {
			return true
		}
	}
	for _, m := range s.MCPs {
		if m.InspectOnly {
			continue
		}
		if filepath.Clean(m.Path) == clean && m.Scope == ch.Scope && filepath.ToSlash(m.LockKey) == normKey {
			return true
		}
	}
	for _, sk := range s.Skills {
		if sk.InspectOnly {
			continue
		}
		dir := filepath.Clean(sk.Dir)
		if dir == "" || sk.Scope != ch.Scope {
			continue
		}
		if rel, err := filepath.Rel(dir, clean); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if sk.LockPrefix == "" || strings.HasPrefix(normKey, filepath.ToSlash(sk.LockPrefix)) {
				return true
			}
		}
	}
	for _, ag := range s.Agents {
		if ag.InspectOnly || ag.Scope != ch.Scope {
			continue
		}
		if ag.ManifestPath != "" && filepath.Clean(ag.ManifestPath) == clean && filepath.ToSlash(ag.ManifestLockKey) == normKey {
			return true
		}
		dir := filepath.Clean(ag.Dir)
		if dir == "" {
			continue
		}
		if rel, err := filepath.Rel(dir, clean); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if ag.Ext != "" && !strings.HasSuffix(clean, ag.Ext) {
				continue
			}
			if ag.LockPrefix == "" || strings.HasPrefix(normKey, filepath.ToSlash(ag.LockPrefix)) {
				return true
			}
		}
	}
	return false
}

// CoversPath reports whether s declares the given planned/pruned physical file path.
// Unlike MatchesChange, it intentionally includes InspectOnly surfaces so callers can
// verify full surface coverage across both managed and inspect-only locations.
func (s HarnessSurfaces) CoversPath(filePath string) bool {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if clean == "" {
		return false
	}
	for _, ins := range s.Instructions {
		if filepath.Clean(ins.Path) == clean {
			return true
		}
	}
	for _, h := range s.Hooks {
		if filepath.Clean(h.Path) == clean {
			return true
		}
	}
	for _, m := range s.MCPs {
		if filepath.Clean(m.Path) == clean {
			return true
		}
	}
	for _, sk := range s.Skills {
		dir := filepath.Clean(sk.Dir)
		if dir == "" {
			continue
		}
		if rel, err := filepath.Rel(dir, clean); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, ag := range s.Agents {
		if ag.ManifestPath != "" && filepath.Clean(ag.ManifestPath) == clean {
			return true
		}
		dir := filepath.Clean(ag.Dir)
		if dir == "" {
			continue
		}
		if rel, err := filepath.Rel(dir, clean); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func parseMCPRoot(raw []byte, surf MCPSurface) (map[string]any, error) {
	var root map[string]any
	switch surf.Format {
	case "json":
		if err := json.Unmarshal(raw, &root); err != nil {
			return nil, fmt.Errorf("parse %s JSON: %w", surf.LockKey, err)
		}
	case "jsonc":
		// hujson.Standardize mutates its slice in place; copy first so callers retain raw bytes.
		buf := append([]byte(nil), raw...)
		std, err := hujson.Standardize(buf)
		if err != nil {
			return nil, fmt.Errorf("parse %s JSONC: %w", surf.LockKey, err)
		}
		if err := json.Unmarshal(std, &root); err != nil {
			return nil, fmt.Errorf("decode %s JSONC: %w", surf.LockKey, err)
		}
	case "toml":
		if err := toml.Unmarshal(raw, &root); err != nil {
			return nil, fmt.Errorf("parse %s TOML: %w", surf.LockKey, err)
		}
	case "yaml":
		if err := yaml.Unmarshal(raw, &root); err != nil {
			return nil, fmt.Errorf("parse %s YAML: %w", surf.LockKey, err)
		}
	default:
		return nil, fmt.Errorf("unsupported MCP surface format %q", surf.Format)
	}
	return root, nil
}

func makeSkipKeySet(keys []string) map[string]bool {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		set[k] = true
	}
	return set
}

// ExtractMCPSurface parses MCP server definitions from raw config bytes according to surf,
// inspecting SectionPath and any LegacySectionPaths (skipping SkipContainerKeys on fallback paths).
func ExtractMCPSurface(raw []byte, surf MCPSurface) ([]ExtractedMCP, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	root, err := parseMCPRoot(raw, surf)
	if err != nil {
		return nil, err
	}

	skipSet := makeSkipKeySet(surf.SkipContainerKeys)
	extractContainer := func(container map[string]any, projectPath string) []ExtractedMCP {
		var found []ExtractedMCP
		if section := lookupNestedMap(container, surf.SectionPath); section != nil {
			found = append(found, extractMCPMap(section, projectPath, surf.SectionPath, nil)...)
		}
		for _, legacyPath := range surf.LegacySectionPaths {
			if section := lookupNestedMap(container, legacyPath); section != nil {
				found = append(found, extractMCPMap(section, projectPath, legacyPath, skipSet)...)
			}
		}
		return found
	}

	out := extractContainer(root, "")
	if surf.ProjectMapKey != "" {
		if projMap, ok := root[surf.ProjectMapKey].(map[string]any); ok {
			projKeys := make([]string, 0, len(projMap))
			for pk := range projMap {
				projKeys = append(projKeys, pk)
			}
			sort.Strings(projKeys)
			for _, pk := range projKeys {
				entry, ok := projMap[pk].(map[string]any)
				if !ok {
					continue
				}
				out = append(out, extractContainer(entry, pk)...)
			}
		}
	}
	return out, nil
}

// StripMCPSurfaceKeys removes named MCP server entries from raw config bytes using the
// surgical patcher matching surf.Format (preserving foreign keys and comments) and resolving
// exact SectionPath vs LegacySectionPaths without clobbering SkipContainerKeys.
func StripMCPSurfaceKeys(raw []byte, surf MCPSurface, projectPath string, names []string) ([]byte, error) {
	if len(names) == 0 || len(bytes.TrimSpace(raw)) == 0 {
		return raw, nil
	}
	root, err := parseMCPRoot(raw, surf)
	if err != nil {
		return nil, err
	}

	container := root
	if strings.TrimSpace(projectPath) != "" && surf.ProjectMapKey != "" {
		if projMap, ok := root[surf.ProjectMapKey].(map[string]any); ok {
			container, _ = projMap[projectPath].(map[string]any)
		} else {
			container = nil
		}
	}
	if container == nil {
		return raw, nil
	}

	skipSet := makeSkipKeySet(surf.SkipContainerKeys)
	candidatePaths := make([][]string, 0, 1+len(surf.LegacySectionPaths))
	candidatePaths = append(candidatePaths, surf.SectionPath)
	candidatePaths = append(candidatePaths, surf.LegacySectionPaths...)

	buckets := make([][]string, len(candidatePaths))
	for _, name := range names {
		for idx, secPath := range candidatePaths {
			if idx > 0 && skipSet[name] {
				continue
			}
			sec := lookupNestedMap(container, secPath)
			if sec == nil {
				continue
			}
			if _, exists := sec[name]; exists {
				buckets[idx] = append(buckets[idx], name)
				break
			}
		}
	}

	cur := raw
	for idx, keys := range buckets {
		if len(keys) == 0 {
			continue
		}
		secPath := append([]string(nil), candidatePaths[idx]...)
		fullPath := secPath
		if strings.TrimSpace(projectPath) != "" && surf.ProjectMapKey != "" {
			fullPath = append([]string{surf.ProjectMapKey, projectPath}, secPath...)
		}
		switch surf.Format {
		case "json":
			cur, err = formats.PatchJSON(cur, fullPath, nil, keys)
		case "jsonc":
			cur, err = formats.PatchJSONC(cur, fullPath, nil, keys)
		case "yaml":
			cur, err = formats.PatchYAML(cur, fullPath, nil, keys)
		case "toml":
			prefix := "mcp_servers"
			if len(secPath) > 0 {
				prefix = strings.Join(secPath, ".")
			}
			tables := make([]string, 0, len(keys))
			for _, n := range keys {
				tables = append(tables, formats.TOMLMCPTableKey(prefix, n))
			}
			cur, err = formats.PatchTOML(cur, nil, tables)
		default:
			return nil, fmt.Errorf("unsupported MCP surface format %q", surf.Format)
		}
		if err != nil {
			return nil, err
		}
	}
	return cur, nil
}

// ExtractHookSurface parses hook command entries from raw config bytes according to surf.Kind.
func ExtractHookSurface(raw []byte, surf HookSurface) ([]ExtractedHook, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	switch surf.Kind {
	case "codex_toml", "kimi_toml":
		entries, err := formats.ExtractTOMLArrayHooks(raw, surf.Kind)
		if err != nil {
			return nil, fmt.Errorf("parse %s hooks TOML: %w", surf.LockKey, err)
		}
		out := make([]ExtractedHook, 0, len(entries))
		for _, e := range entries {
			out = append(out, ExtractedHook{
				Group:   e.Group,
				Event:   e.Event,
				Matcher: e.Matcher,
				Command: e.Command,
			})
		}
		return out, nil
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse %s hooks JSON: %w", surf.LockKey, err)
	}

	var out []ExtractedHook
	switch surf.Kind {
	case "claude_json", "gemini_json":
		hooksMap := lookupNestedMap(root, surf.SectionPath)
		if hooksMap == nil {
			return nil, nil
		}
		out = append(out, extractEventMapHooks("", hooksMap)...)
	case "antigravity_json":
		groups := make([]string, 0, len(root))
		for k := range root {
			groups = append(groups, k)
		}
		sort.Strings(groups)
		for _, grp := range groups {
			obj, ok := root[grp].(map[string]any)
			if !ok {
				continue
			}
			out = append(out, extractEventMapHooks(grp, obj)...)
		}
	default:
		return nil, fmt.Errorf("unsupported hook surface kind %q", surf.Kind)
	}
	return out, nil
}

// StripHookEntries surgically removes hook entries matching predicate shouldStrip from raw
// JSON or TOML hook config bytes without clobbering healthy sibling hooks or foreign config.
func StripHookEntries(raw []byte, surf HookSurface, shouldStrip func(group, event, command string) bool) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 || shouldStrip == nil {
		return raw, nil
	}
	switch surf.Kind {
	case "codex_toml", "kimi_toml":
		return formats.FilterTOMLArrayHooks(raw, surf.Kind, shouldStrip)
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse %s hooks JSON: %w", surf.LockKey, err)
	}

	makeFilter := func(group string) func(ev string, entry any) (any, bool) {
		return func(ev string, entry any) (any, bool) {
			return formats.FilterHookEntry(entry, func(cmd string) bool {
				return shouldStrip(group, ev, cmd)
			})
		}
	}

	switch surf.Kind {
	case "claude_json", "gemini_json":
		hooksMap := lookupNestedMap(root, surf.SectionPath)
		if hooksMap == nil {
			return raw, nil
		}
		events := sortedMapKeys(hooksMap)
		return formats.FilterHookEventsJSON(raw, surf.SectionPath, events, makeFilter(""), nil)

	case "antigravity_json":
		cur := raw
		for _, grp := range sortedMapKeys(root) {
			obj, ok := root[grp].(map[string]any)
			if !ok {
				continue
			}
			var events []string
			for _, k := range sortedMapKeys(obj) {
				if _, isArr := obj[k].([]any); isArr {
					events = append(events, k)
				}
			}
			if len(events) == 0 {
				continue
			}
			var err error
			cur, err = formats.PatchAntigravityHooksJSON(cur, grp, events, makeFilter(grp))
			if err != nil {
				return nil, err
			}
		}
		return cur, nil
	default:
		return nil, fmt.Errorf("unsupported hook surface kind %q", surf.Kind)
	}
}

func extractMCPMap(section map[string]any, projectPath string, sectionPath []string, skipKeys map[string]bool) []ExtractedMCP {
	names := sortedMapKeys(section)
	out := make([]ExtractedMCP, 0, len(names))
	for _, name := range names {
		if skipKeys[name] {
			continue
		}
		obj, ok := section[name].(map[string]any)
		if !ok {
			continue
		}
		item := ExtractedMCP{
			Name:        name,
			ProjectPath: projectPath,
			SectionPath: slices.Clone(sectionPath),
		}
		if s, ok := obj["command"].(string); ok {
			item.Command = strings.TrimSpace(s)
		} else if arr, ok := obj["command"].([]any); ok && len(arr) > 0 {
			// OpenCode uses command: ["bin", "arg1", ...]
			if s, ok := arr[0].(string); ok {
				item.Command = strings.TrimSpace(s)
			}
			for _, a := range arr[1:] {
				if s, ok := a.(string); ok {
					item.Args = append(item.Args, s)
				}
			}
		}
		if arr, ok := obj["args"].([]any); ok {
			for _, a := range arr {
				if s, ok := a.(string); ok {
					item.Args = append(item.Args, s)
				}
			}
		}
		if s, ok := obj["url"].(string); ok {
			item.URL = strings.TrimSpace(s)
		}
		if envMap, ok := obj["env"].(map[string]any); ok && len(envMap) > 0 {
			item.PlainEnvKeys = sortedMapKeys(envMap)
		}
		if envMap, ok := obj["environment"].(map[string]any); ok && len(envMap) > 0 {
			item.PlainEnvKeys = append(item.PlainEnvKeys, sortedMapKeys(envMap)...)
			sort.Strings(item.PlainEnvKeys)
		}
		out = append(out, item)
	}
	return out
}

func extractEventMapHooks(group string, m map[string]any) []ExtractedHook {
	var out []ExtractedHook
	for _, ev := range sortedMapKeys(m) {
		arr, ok := m[ev].([]any)
		if !ok {
			continue
		}
		for _, elem := range arr {
			obj, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			matcher, _ := obj["matcher"].(string)
			if cmd, ok := obj["command"].(string); ok && strings.TrimSpace(cmd) != "" {
				out = append(out, ExtractedHook{Group: group, Event: ev, Matcher: matcher, Command: strings.TrimSpace(cmd), Fields: obj})
			}
			if nested, ok := obj["hooks"].([]any); ok {
				for _, h := range nested {
					hObj, ok := h.(map[string]any)
					if !ok {
						continue
					}
					if cmd, ok := hObj["command"].(string); ok && strings.TrimSpace(cmd) != "" {
						out = append(out, ExtractedHook{Group: group, Event: ev, Matcher: matcher, Command: strings.TrimSpace(cmd), Fields: hObj})
					}
				}
			}
		}
	}
	return out
}

func lookupNestedMap(root map[string]any, path []string) map[string]any {
	cur := root
	for _, seg := range path {
		if cur == nil {
			return nil
		}
		next, ok := cur[seg].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
