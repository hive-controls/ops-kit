package content

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// MaxAgentMaxTurns is the upper bound for canonical agent max_turns.
const MaxAgentMaxTurns = 200

var reservedAgentNames = map[string]bool{
	"self":     true,
	"browser":  true,
	"research": true,
	"explorer": true,
	"default":  true,
}

var validAgentModes = map[string]bool{
	"subagent": true,
	"all":      true,
	"primary":  true,
}

var validAgentTools = map[string]bool{
	"read":   true,
	"search": true,
	"edit":   true,
	"write":  true,
	"shell":  true,
	"web":    true,
}

var mutatingAgentTools = map[string]bool{
	"edit":  true,
	"write": true,
	"shell": true,
}

var validAgentModelTiers = map[string]bool{
	"inherit": true,
	"xhigh":   true,
	"high":    true,
	"medium":  true,
	"low":     true,
}

// Agent represents one portable canonical subagent definition authored as Markdown + strict YAML frontmatter.
type Agent struct {
	Name        string
	Description string
	Mode        string
	ReadOnly    bool
	Tools       []string
	ModelTier   string
	MaxTurns    int
	Skills      []string
	Body        string
	Raw         string
	Source      string
	RelPath     string
}

// Metadata returns the parent-context routing summary ("name: description") used for budget accounting.
func (a Agent) Metadata() string {
	return a.Name + ": " + a.Description
}

// IsReservedAgentName reports whether name collides with a reserved harness built-in agent identifier.
func IsReservedAgentName(name string) bool {
	return reservedAgentNames[strings.TrimSpace(name)]
}

type agentFrontmatter struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Mode        string   `yaml:"mode"`
	ReadOnly    bool     `yaml:"read_only"`
	Tools       []string `yaml:"tools"`
	ModelTier   string   `yaml:"model_tier"`
	MaxTurns    int      `yaml:"max_turns"`
	Skills      []string `yaml:"skills"`
}

// ParseAgentFrontmatter parses and strictly validates a canonical agent markdown document.
// Unknown YAML frontmatter keys are rejected fail-closed.
func ParseAgentFrontmatter(doc string) (Agent, error) {
	norm := strings.ReplaceAll(doc, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return Agent{}, fmt.Errorf("missing YAML frontmatter opening ---")
	}
	rest := norm[4:]
	var fmBody, body string
	switch {
	case strings.HasPrefix(rest, "---\n") || rest == "---":
		return Agent{}, fmt.Errorf("empty YAML frontmatter")
	case strings.Contains(rest, "\n---\n"):
		idx := strings.Index(rest, "\n---\n")
		fmBody = rest[:idx]
		body = rest[idx+5:]
	case strings.HasSuffix(rest, "\n---"):
		fmBody = strings.TrimSuffix(rest, "\n---")
		body = ""
	default:
		return Agent{}, fmt.Errorf("missing YAML frontmatter closing ---")
	}
	if strings.TrimSpace(fmBody) == "" {
		return Agent{}, fmt.Errorf("empty YAML frontmatter")
	}

	dec := yaml.NewDecoder(strings.NewReader(fmBody))
	dec.KnownFields(true)
	var fm agentFrontmatter
	if err := dec.Decode(&fm); err != nil {
		return Agent{}, fmt.Errorf("parse agent frontmatter: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Agent{}, fmt.Errorf("parse agent frontmatter: unexpected trailing YAML document")
		}
		return Agent{}, fmt.Errorf("parse agent frontmatter: %w", err)
	}

	name := strings.TrimSpace(fm.Name)
	if name == "" {
		return Agent{}, fmt.Errorf("agent frontmatter requires non-empty name")
	}
	if !formats.IsSafeKebabID(name) {
		return Agent{}, fmt.Errorf("invalid agent name %q (must match ^[a-z][a-z0-9-]*$)", name)
	}
	if IsReservedAgentName(name) {
		return Agent{}, fmt.Errorf("agent name %q collides with reserved built-in agent", name)
	}

	desc := strings.TrimSpace(fm.Description)
	if desc == "" {
		return Agent{}, fmt.Errorf("agent %q frontmatter requires non-empty description", name)
	}

	mode := strings.TrimSpace(fm.Mode)
	if mode == "" {
		mode = "subagent"
	}
	if !validAgentModes[mode] {
		return Agent{}, fmt.Errorf("agent %q has invalid mode %q (allowed: subagent, all, primary)", name, mode)
	}

	modelTier := strings.TrimSpace(fm.ModelTier)
	if modelTier == "" {
		modelTier = "inherit"
	}
	if !validAgentModelTiers[modelTier] {
		return Agent{}, fmt.Errorf("agent %q has invalid model_tier %q (allowed: inherit, xhigh, high, medium, low)", name, modelTier)
	}

	if fm.MaxTurns < 0 || fm.MaxTurns > MaxAgentMaxTurns {
		return Agent{}, fmt.Errorf("agent %q has invalid max_turns %d (must be 0 or 1..%d)", name, fm.MaxTurns, MaxAgentMaxTurns)
	}

	var tools []string
	if len(fm.Tools) > 0 {
		seenTools := make(map[string]bool, len(fm.Tools))
		tools = make([]string, 0, len(fm.Tools))
		for _, rawTool := range fm.Tools {
			t := strings.TrimSpace(rawTool)
			if !validAgentTools[t] {
				return Agent{}, fmt.Errorf("agent %q has invalid tool %q (allowed: read, search, edit, write, shell, web)", name, rawTool)
			}
			if fm.ReadOnly && mutatingAgentTools[t] {
				return Agent{}, fmt.Errorf("read_only agent %q cannot request mutating tool %q", name, t)
			}
			if seenTools[t] {
				continue
			}
			seenTools[t] = true
			tools = append(tools, t)
		}
	} else if fm.ReadOnly {
		tools = []string{"read", "search"}
	}

	var skills []string
	if len(fm.Skills) > 0 {
		seenSkills := make(map[string]bool, len(fm.Skills))
		skills = make([]string, 0, len(fm.Skills))
		for _, rawSkill := range fm.Skills {
			sk := strings.TrimSpace(rawSkill)
			if !formats.IsSafeKebabID(sk) {
				return Agent{}, fmt.Errorf("agent %q has invalid skill reference %q (must match ^[a-z][a-z0-9-]*$)", name, rawSkill)
			}
			if seenSkills[sk] {
				continue
			}
			seenSkills[sk] = true
			skills = append(skills, sk)
		}
	}

	cleanBody := strings.TrimLeft(body, "\n")
	if cleanBody != "" && !strings.HasSuffix(cleanBody, "\n") {
		cleanBody += "\n"
	}

	return Agent{
		Name:        name,
		Description: desc,
		Mode:        mode,
		ReadOnly:    fm.ReadOnly,
		Tools:       tools,
		ModelTier:   modelTier,
		MaxTurns:    fm.MaxTurns,
		Skills:      skills,
		Body:        cleanBody,
		Raw:         doc,
	}, nil
}

// LoadAgentTreeFS loads all canonical <name>.md agents directly under dir in fsys,
// rejecting symlinks, non-regular files, directories, >5 MiB files, non-.md files,
// filename/frontmatter mismatches, and duplicates.
func LoadAgentTreeFS(fsys fs.FS, dir string) ([]Agent, error) {
	cleanDir := path.Clean(strings.TrimSuffix(strings.ReplaceAll(dir, `\`, `/`), "/"))
	if cleanDir == "" {
		cleanDir = "."
	}
	info, err := fs.Stat(fsys, cleanDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat agents dir %s: %w", cleanDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("agents dir %s is a symlink (symlinks disallowed)", cleanDir)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("agents path %s is not a directory", cleanDir)
	}

	entries, err := fs.ReadDir(fsys, cleanDir)
	if err != nil {
		return nil, fmt.Errorf("read agents dir %s: %w", cleanDir, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var out []Agent
	seen := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		p := name
		if cleanDir != "." {
			p = path.Join(cleanDir, name)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("agent path %s is a symlink (symlinks disallowed)", p)
		}
		if strings.HasPrefix(name, ".") {
			if entry.IsDir() {
				continue
			}
			if !entry.Type().IsRegular() {
				return nil, fmt.Errorf("agent path %s is not a regular file", p)
			}
			continue
		}
		if entry.IsDir() {
			return nil, fmt.Errorf("agent path %s is a directory (expected flat <name>.md)", p)
		}
		if !strings.HasSuffix(name, ".md") {
			return nil, fmt.Errorf("agent path %s is not a .md file", p)
		}
		raw, _, err := ReadBoundedFSFile(fsys, p, MaxSkillAssetBytes)
		if err != nil {
			return nil, fmt.Errorf("read agent %s: %w", p, err)
		}
		ag, err := ParseAgentFrontmatter(string(raw))
		if err != nil {
			return nil, fmt.Errorf("agent %s: %w", p, err)
		}
		stem := strings.TrimSuffix(name, ".md")
		if stem != ag.Name {
			return nil, fmt.Errorf("agent %s frontmatter name %q must match filename stem %q", p, ag.Name, stem)
		}
		if seen[ag.Name] {
			return nil, fmt.Errorf("duplicate agent %q in %s", ag.Name, cleanDir)
		}
		seen[ag.Name] = true
		ag.RelPath = p
		out = append(out, ag)
	}
	return out, nil
}

// LoadAgentTreeOS loads all canonical <name>.md agents from agentsDir under root,
// rejecting symlinks on root->agentsDir and all entries, non-regular files, directories,
// >5 MiB files, non-.md files, filename/frontmatter mismatches, and duplicates.
func LoadAgentTreeOS(root, agentsDir string) ([]Agent, error) {
	if err := paths.RejectSymlinks(root, agentsDir); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(agentsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat agents dir %s: %w", agentsDir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("agents dir %s is a symlink (symlinks disallowed)", agentsDir)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("agents path %s is not a directory", agentsDir)
	}

	entries, err := os.ReadDir(agentsDir)
	if err != nil {
		return nil, fmt.Errorf("read agents dir %s: %w", agentsDir, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var out []Agent
	seen := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		full := filepath.Join(agentsDir, name)
		info, err := os.Lstat(full)
		if err != nil {
			return nil, fmt.Errorf("stat agent %s: %w", full, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("agent path %s is a symlink (symlinks disallowed)", full)
		}
		if strings.HasPrefix(name, ".") {
			if info.IsDir() {
				if err := verifyDirNoSymlinksOrSpecials("agent", full); err != nil {
					return nil, err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("agent path %s is not a regular file", full)
			}
			continue
		}
		if info.IsDir() {
			return nil, fmt.Errorf("agent path %s is a directory (expected flat <name>.md)", full)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("agent path %s is not a regular file", full)
		}
		if !strings.HasSuffix(name, ".md") {
			return nil, fmt.Errorf("agent path %s is not a .md file", full)
		}
		raw, _, err := ReadBoundedOSFile(full, MaxSkillAssetBytes)
		if err != nil {
			return nil, fmt.Errorf("read agent %s: %w", full, err)
		}
		ag, err := ParseAgentFrontmatter(string(raw))
		if err != nil {
			return nil, fmt.Errorf("agent %s: %w", full, err)
		}
		stem := strings.TrimSuffix(name, ".md")
		if stem != ag.Name {
			return nil, fmt.Errorf("agent %s frontmatter name %q must match filename stem %q", full, ag.Name, stem)
		}
		if seen[ag.Name] {
			return nil, fmt.Errorf("duplicate agent %q in %s", ag.Name, agentsDir)
		}
		seen[ag.Name] = true
		if rel, rerr := filepath.Rel(root, full); rerr == nil && !strings.HasPrefix(rel, "..") {
			ag.RelPath = filepath.ToSlash(rel)
		} else {
			ag.RelPath = name
		}
		out = append(out, ag)
	}
	return out, nil
}
