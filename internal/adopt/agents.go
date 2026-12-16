package adopt

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
)

type adoptAgentSurface struct {
	adapter string
	surf    harness.AgentSurface
}

func scanRepoUnmanagedAgents(
	cache *scanCache,
	repoRoot string,
	preserved preserveMatcher,
	locked map[string]bool,
	agentSurfaces []adoptAgentSurface,
	pb *planBuilder,
) {
	repoAgentDirs := make([]adoptAgentSurface, 0, len(agentSurfaces)+1)
	seenDir := map[string]bool{}
	for _, ag := range agentSurfaces {
		if ag.surf.Scope != harness.ScopeRepo || strings.TrimSpace(ag.surf.Dir) == "" {
			continue
		}
		cleanDir := filepath.Clean(ag.surf.Dir)
		if seenDir[cleanDir] {
			continue
		}
		seenDir[cleanDir] = true
		repoAgentDirs = append(repoAgentDirs, ag)
	}
	defaultClaudeAgents := filepath.Clean(filepath.Join(repoRoot, ".claude", "agents"))
	if !seenDir[defaultClaudeAgents] {
		repoAgentDirs = append(repoAgentDirs, adoptAgentSurface{
			adapter: "claude",
			surf: harness.AgentSurface{
				Scope:      harness.ScopeRepo,
				Dir:        defaultClaudeAgents,
				LockPrefix: ".claude/agents/",
				Ext:        ".md",
			},
		})
	}

	for _, agSurf := range repoAgentDirs {
		if checkSurfaceSymlink(cache, pb, "repo", repoRoot, agSurf.surf.Dir, agSurf.adapter, "unlink legacy symlinked agent directory so opskit sync can project real copies") {
			continue
		}
		entries, err := os.ReadDir(agSurf.surf.Dir)
		if err != nil {
			continue
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		wantExt := agSurf.surf.Ext
		if wantExt == "" {
			wantExt = ".md"
		}
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			agentPath := filepath.Join(agSurf.surf.Dir, name)
			relAgentPath := strings.TrimSuffix(agSurf.surf.LockPrefix, "/") + "/" + name
			eInfo, lerr := os.Lstat(agentPath)
			if lerr != nil {
				continue
			}
			if eInfo.Mode()&os.ModeSymlink != 0 {
				addSymlinkItem(pb, "repo", repoRoot, agentPath, relAgentPath, agSurf.adapter, "conflict", "unlink", "unlink symlinked agent entry; migrate source into .opskit/local-agents/ if needed")
				continue
			}
			if !eInfo.Mode().IsRegular() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(name))
			if ext != strings.ToLower(wantExt) {
				continue
			}
			cleanTarget := filepath.Clean(agentPath)
			if locked[cleanTarget] || preserved.matches("repo", relAgentPath) {
				continue
			}
			cf := cache.readFile(cleanTarget)
			if !cf.Exists || cf.IsSymlink || cf.Err != nil {
				continue
			}
			est := budget.EstimateTokens(string(cf.Bytes))
			stem := strings.TrimSuffix(name, filepath.Ext(name))
			allowed := []string{"keep", "quarantine"}
			hint := ""
			if _, normName, nerr := normalizeAgentForLocalMigration(cf.Bytes, ext, stem); nerr == nil {
				allowed = []string{"keep", "migrate_local", "quarantine"}
				hint = fmt.Sprintf("migrate_local converts into .opskit/local-agents/%s.md or quarantine if replaced by an opskit pack", normName)
			} else {
				hint = fmt.Sprintf("agent lacks valid portable metadata (%v; cannot migrate_local); quarantine or fix frontmatter", nerr)
			}
			pb.addFileItem(Item{
				ID:                itemID("agent", "repo", relAgentPath, ""),
				Scope:             "repo",
				Category:          "agent",
				Harness:           agSurf.adapter,
				Target:            cleanTarget,
				SubKey:            name,
				Severity:          "redundant",
				Source:            "builtin",
				Evidence:          fmt.Sprintf("unmanaged repo agent %s (%d bytes, ~%d tokens)", relAgentPath, len(cf.Bytes), est),
				SHA256:            cf.SHA256,
				Bytes:             len(cf.Bytes),
				EstTokens:         est,
				RecommendedAction: "keep",
				AllowedActions:    allowed,
				SelectedAction:    "keep",
				ReplacementHint:   hint,
			})
		}
	}
}

type canonicalAgentFrontmatter struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Mode        string   `yaml:"mode,omitempty"`
	ReadOnly    bool     `yaml:"read_only,omitempty"`
	Tools       []string `yaml:"tools,omitempty"`
	ModelTier   string   `yaml:"model_tier,omitempty"`
	MaxTurns    int      `yaml:"max_turns,omitempty"`
	Skills      []string `yaml:"skills,omitempty"`
}

// normalizeAgentForLocalMigration validates a canonical agent file or converts a harness-native
// (.md or .toml) agent file into strict canonical ops-kit agent markdown for .opskit/local-agents/<name>.md.
func normalizeAgentForLocalMigration(raw []byte, ext, stem string) ([]byte, string, error) {
	switch strings.ToLower(ext) {
	case ".md":
		if ag, err := content.ParseAgentFrontmatter(string(raw)); err == nil && ag.Name == stem {
			return raw, ag.Name, nil
		}
		return normalizeLooseMarkdownAgent(string(raw), stem)
	case ".toml":
		return normalizeCodexTOMLAgent(raw, stem)
	default:
		return nil, "", fmt.Errorf("unsupported agent file extension %q", ext)
	}
}

func normalizeLooseMarkdownAgent(doc, stem string) ([]byte, string, error) {
	norm := strings.ReplaceAll(doc, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return nil, "", fmt.Errorf("missing YAML frontmatter")
	}
	rest := norm[4:]
	var fmBody, body string
	switch {
	case strings.Contains(rest, "\n---\n"):
		idx := strings.Index(rest, "\n---\n")
		fmBody = rest[:idx]
		body = rest[idx+5:]
	case strings.HasSuffix(rest, "\n---"):
		fmBody = strings.TrimSuffix(rest, "\n---")
		body = ""
	default:
		return nil, "", fmt.Errorf("missing closing YAML frontmatter delimiter")
	}

	var rawMap map[string]any
	if err := yaml.Unmarshal([]byte(fmBody), &rawMap); err != nil {
		return nil, "", fmt.Errorf("parse frontmatter: %w", err)
	}
	if len(rawMap) == 0 {
		return nil, "", fmt.Errorf("empty frontmatter")
	}

	name := strings.TrimSpace(anyString(rawMap["name"]))
	if name == "" {
		name = strings.TrimSpace(stem)
	}
	if !formats.IsSafeKebabID(name) {
		return nil, "", fmt.Errorf("invalid agent name %q", name)
	}
	if content.IsReservedAgentName(name) {
		return nil, "", fmt.Errorf("agent name %q collides with reserved built-in", name)
	}
	desc := strings.TrimSpace(anyString(rawMap["description"]))
	if desc == "" {
		return nil, "", fmt.Errorf("missing description")
	}

	mode := strings.TrimSpace(anyString(rawMap["mode"]))
	if mode != "all" && mode != "primary" {
		mode = "subagent"
	}

	readOnly := anyBool(rawMap["read_only"])
	if !readOnly {
		if disallowed := anyStringList(rawMap["disallowedTools"]); len(disallowed) > 0 {
			hasWrite, hasEdit, hasBash := false, false, false
			for _, d := range disallowed {
				switch strings.ToLower(strings.TrimSpace(d)) {
				case "write", "write_file":
					hasWrite = true
				case "edit", "replace", "edit_file":
					hasEdit = true
				case "bash", "run_shell_command", "run_command", "shell":
					hasBash = true
				}
			}
			if hasWrite && hasEdit && hasBash {
				readOnly = true
			}
		}
	}
	if !readOnly {
		if permMap, ok := rawMap["permission"].(map[string]any); ok {
			if strings.EqualFold(anyString(permMap["edit"]), "deny") && strings.EqualFold(anyString(permMap["bash"]), "deny") {
				readOnly = true
			}
		}
	}

	tools := mapVendorToolsToCanonical(anyStringList(rawMap["tools"]))
	if readOnly {
		var filtered []string
		for _, t := range tools {
			if t == "read" || t == "search" || t == "web" {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) == 0 {
			filtered = []string{"read", "search"}
		}
		tools = filtered
	} else if len(tools) > 0 {
		hasMut := false
		for _, t := range tools {
			if t == "edit" || t == "write" || t == "shell" {
				hasMut = true
				break
			}
		}
		if !hasMut {
			readOnly = true
		}
	}

	tier := mapVendorModelTier(anyString(rawMap["model_tier"]), anyString(rawMap["effort"]))
	maxTurns := anyInt(rawMap["max_turns"])
	if maxTurns == 0 {
		maxTurns = anyInt(rawMap["maxTurns"])
	}
	if maxTurns < 0 || maxTurns > content.MaxAgentMaxTurns {
		maxTurns = 0
	}

	var skills []string
	for _, sk := range anyStringList(rawMap["skills"]) {
		if formats.IsSafeKebabID(sk) {
			skills = append(skills, sk)
		}
	}

	fm := canonicalAgentFrontmatter{
		Name:        name,
		Description: desc,
		Mode:        mode,
		ReadOnly:    readOnly,
		Tools:       tools,
		ModelTier:   tier,
		MaxTurns:    maxTurns,
		Skills:      skills,
	}
	out, err := harness.RenderMarkdownFrontmatter(fm, body)
	if err != nil {
		return nil, "", err
	}
	if _, err := content.ParseAgentFrontmatter(string(out)); err != nil {
		return nil, "", err
	}
	return out, name, nil
}

func normalizeCodexTOMLAgent(raw []byte, stem string) ([]byte, string, error) {
	var doc struct {
		Name                  string `toml:"name"`
		Description           string `toml:"description"`
		SandboxMode           string `toml:"sandbox_mode"`
		ModelReasoningEffort  string `toml:"model_reasoning_effort"`
		DeveloperInstructions string `toml:"developer_instructions"`
	}
	if err := toml.Unmarshal(raw, &doc); err != nil {
		return nil, "", fmt.Errorf("parse codex agent TOML: %w", err)
	}
	name := strings.TrimSpace(doc.Name)
	if name == "" {
		name = strings.TrimSpace(stem)
	}
	if !formats.IsSafeKebabID(name) {
		return nil, "", fmt.Errorf("invalid agent name %q", name)
	}
	if content.IsReservedAgentName(name) {
		return nil, "", fmt.Errorf("agent name %q collides with reserved built-in", name)
	}
	desc := strings.TrimSpace(doc.Description)
	if desc == "" {
		return nil, "", fmt.Errorf("missing description")
	}
	readOnly := strings.EqualFold(strings.TrimSpace(doc.SandboxMode), "read-only")
	var tools []string
	if readOnly {
		tools = []string{"read", "search"}
	}
	fm := canonicalAgentFrontmatter{
		Name:        name,
		Description: desc,
		Mode:        "subagent",
		ReadOnly:    readOnly,
		Tools:       tools,
		ModelTier:   mapVendorModelTier("", doc.ModelReasoningEffort),
	}
	out, err := harness.RenderMarkdownFrontmatter(fm, doc.DeveloperInstructions)
	if err != nil {
		return nil, "", err
	}
	if _, err := content.ParseAgentFrontmatter(string(out)); err != nil {
		return nil, "", err
	}
	return out, name, nil
}

func mapVendorToolsToCanonical(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(tok string) {
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			switch strings.ToLower(strings.TrimSpace(part)) {
			case "read", "read_file":
				add("read")
			case "search", "grep", "glob", "grep_search", "list_directory", "search_code":
				add("search")
			case "edit", "multiedit", "replace", "edit_file":
				add("edit")
			case "write", "write_file":
				add("write")
			case "shell", "bash", "run_shell_command", "run_command":
				add("shell")
			case "web", "websearch", "webfetch", "google_web_search", "search_web", "web_search":
				add("web")
			}
		}
	}
	return out
}

func mapVendorModelTier(tier, effort string) string {
	for _, raw := range []string{tier, effort} {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "xhigh", "max":
			return "xhigh"
		case "high":
			return "high"
		case "medium":
			return "medium"
		case "low":
			return "low"
		case "inherit":
			return "inherit"
		}
	}
	return "inherit"
}

func anyString(v any) string {
	s, _ := v.(string)
	return s
}

func anyBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func anyInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

func anyStringList(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return x
	default:
		return nil
	}
}
