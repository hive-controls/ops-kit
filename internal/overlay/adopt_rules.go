package overlay

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// LoadedAdoptRules pairs a validated AdoptRulesManifest with its source overlay metadata.
type LoadedAdoptRules struct {
	OverlayName string
	FileName    string
	Trusted     bool
	Manifest    formats.AdoptRulesManifest
}

var allowedMachineHarnessRoots = []string{
	".claude",
	".agents",
	".codex",
	".gemini",
	".config/opencode",
	".grok",
	".kimi",
	".kimi-code",
	".hermes",
	".cursor",
}

var allowedRepoHarnessRoots = []string{
	".claude",
	".agents",
	".codex",
	".gemini",
	".kimi",
	".kimi-code",
	".opencode",
	".cursor",
	".githooks",
}

// Wildcards in adopt-rules are permitted ONLY inside safe leaf subdirectories (never at
// the top level of a harness directory where `*.json` or `pro*` could match settings/projects).
var allowedGlobSubdirs = map[string]bool{
	"skills":   true,
	"rules":    true,
	"commands": true,
	"agents":   true,
	"hooks":    true,
	"plugins":  true,
	"prompts":  true,
}

var protectedRepoRootFiles = map[string]bool{
	"agents.md":          true,
	"agents.override.md": true,
	"claude.md":          true,
	"claude.local.md":    true,
	"gemini.md":          true,
	"opencode.json":      true,
	"opencode.jsonc":     true,
	".mcp.json":          true,
	".gitignore":         true,
	".gitattributes":     true,
	".gitmodules":        true,
	"readme":             true,
	"readme.md":          true,
	"license":            true,
	"license.md":         true,
	"makefile":           true,
	"go.mod":             true,
	"go.sum":             true,
	"package.json":       true,
	"package-lock.json":  true,
	"cargo.toml":         true,
	"cargo.lock":         true,
	"pyproject.toml":     true,
	"requirements.txt":   true,
}

var protectedCodeExts = map[string]bool{
	".go": true, ".py": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true,
	".rs": true, ".swift": true, ".c": true, ".cc": true, ".cpp": true, ".h": true,
	".java": true, ".kt": true, ".rb": true, ".php": true, ".cs": true, ".lua": true,
	".luau": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true, ".bat": true,
	".cmd": true, ".sql": true, ".tf": true, ".hcl": true, ".dockerfile": true,
}

// LoadAdoptRules loads and structurally validates <overlay>/adopt-rules/*.yaml across all
// enabled overlays, enforcing symlink rejection and strict engine-vs-data security boundaries.
func LoadAdoptRules(overlays []Overlay) ([]LoadedAdoptRules, error) {
	if len(overlays) == 0 {
		return nil, nil
	}
	var out []LoadedAdoptRules
	for _, ov := range overlays {
		dir := filepath.Join(ov.Root, "adopt-rules")
		info, err := os.Lstat(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("overlay %q stat adopt-rules: %w", ov.Name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("overlay %q adopt-rules directory is a symlink (symlinks disallowed)", ov.Name)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("overlay %q adopt-rules is not a directory", ov.Name)
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("overlay %q read adopt-rules: %w", ov.Name, err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml") {
				names = append(names, n)
			}
		}
		sort.Strings(names)

		for _, n := range names {
			fp := filepath.Join(dir, n)
			fInfo, err := os.Lstat(fp)
			if err != nil {
				return nil, fmt.Errorf("overlay %q stat adopt-rules/%s: %w", ov.Name, n, err)
			}
			if fInfo.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("overlay %q adopt-rules/%s is a symlink (symlinks disallowed)", ov.Name, n)
			}
			raw, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("overlay %q read adopt-rules/%s: %w", ov.Name, n, err)
			}
			manifest, err := formats.LoadAdoptRulesYAML(raw)
			if err != nil {
				return nil, fmt.Errorf("overlay %q adopt-rules/%s: %w", ov.Name, n, err)
			}
			if err := ValidateAdoptRulesManifest(manifest, ov.TrustedAdoptRules); err != nil {
				return nil, fmt.Errorf("overlay %q adopt-rules/%s: %w", ov.Name, n, err)
			}
			out = append(out, LoadedAdoptRules{
				OverlayName: ov.Name,
				FileName:    n,
				Trusted:     ov.TrustedAdoptRules,
				Manifest:    manifest,
			})
		}
	}
	return out, nil
}

// ValidateAdoptRulesManifest enforces structural fail-closed security boundaries on
// overlay-contributed deprecation rules (zero hardcoded predecessor/private names).
func ValidateAdoptRulesManifest(m formats.AdoptRulesManifest, trustedOverlay bool) error {
	for i, mk := range m.PreserveMarkers {
		if strings.TrimSpace(mk) == "" {
			return fmt.Errorf("preserve_markers[%d]: empty marker", i)
		}
	}
	for i, pr := range m.Paths {
		if err := ValidateAdoptRulePath(pr.Path, pr.Scope, trustedOverlay); err != nil {
			return fmt.Errorf("paths[%d] (%q): %w", i, pr.Path, err)
		}
		for j, mk := range pr.PreserveMarkers {
			if strings.TrimSpace(mk) == "" {
				return fmt.Errorf("paths[%d].preserve_markers[%d]: empty marker", i, j)
			}
		}
		for j, mk := range pr.StockMarkers {
			if strings.TrimSpace(mk) == "" {
				return fmt.Errorf("paths[%d].stock_markers[%d]: empty marker", i, j)
			}
		}
	}
	for i, pl := range m.ClaudePlugins {
		if strings.ContainsAny(pl.ID, "*?[") {
			return fmt.Errorf("claude_plugins[%d] (%q): wildcards disallowed (exact literal ID required)", i, pl.ID)
		}
		if strings.ContainsAny(pl.Marketplace, "*?[") {
			return fmt.Errorf("claude_plugins[%d] marketplace %q: wildcards disallowed", i, pl.Marketplace)
		}
	}
	for i, ms := range m.MCPServers {
		if strings.ContainsAny(ms.Name, "*?[") {
			return fmt.Errorf("mcp_servers[%d] (%q): wildcards disallowed (exact literal name required)", i, ms.Name)
		}
		if strings.EqualFold(strings.TrimSpace(ms.Name), "opskit") {
			return fmt.Errorf("mcp_servers[%d]: cannot target opskit MCP server", i)
		}
	}
	for i, hs := range m.HookSubstrings {
		sub := strings.TrimSpace(hs.Substring)
		if len(sub) < 6 {
			return fmt.Errorf("hook_substrings[%d]: substring must be at least 6 characters", i)
		}
		lower := strings.ToLower(sub)
		if strings.Contains(lower, "opskit") || strings.Contains(lower, "git-gate") {
			return fmt.Errorf("hook_substrings[%d] (%q): cannot match opskit or git-gate hooks", i, sub)
		}
	}
	for i, gi := range m.GitignoreLines {
		line := strings.TrimSpace(gi.Line)
		if line == "" {
			return fmt.Errorf("gitignore_lines[%d]: empty line", i)
		}
		if isSecretProtectingGitignore(line) {
			return fmt.Errorf("gitignore_lines[%d] (%q): cannot prune secret-protecting gitignore entry", i, line)
		}
	}
	return nil
}

func isSecretProtectingGitignore(line string) bool {
	norm := strings.ToLower(strings.TrimSpace(line))
	norm = strings.TrimPrefix(norm, "!")
	norm = strings.TrimPrefix(norm, "/")
	for strings.HasPrefix(norm, "**/") {
		norm = strings.TrimPrefix(norm, "**/")
	}
	norm = strings.TrimSuffix(norm, "/")
	if paths.IsSecretPath(norm) {
		return true
	}
	if strings.Contains(norm, ".env") ||
		strings.Contains(norm, "secret") ||
		strings.Contains(norm, "cred") ||
		strings.Contains(norm, "token") ||
		strings.Contains(norm, "private") ||
		strings.Contains(norm, "local.json") ||
		strings.HasSuffix(norm, ".pem") ||
		strings.HasSuffix(norm, ".key") ||
		strings.HasSuffix(norm, ".p12") ||
		strings.HasSuffix(norm, ".pfx") ||
		strings.Contains(norm, "*key") ||
		strings.Contains(norm, "key*") {
		return true
	}
	return false
}

// ValidateAdoptRulePath validates either a rule pattern or a concrete expanded path
// against structural fail-closed containment and protected-file boundaries.
func ValidateAdoptRulePath(rawPath, scope string, trustedOverlay bool) error {
	p := strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/")
	if p == "" {
		return fmt.Errorf("empty path")
	}
	if strings.HasPrefix(p, "/") || strings.ContainsAny(p, "$%") {
		return fmt.Errorf("absolute paths and env variables are disallowed")
	}
	if strings.Contains(p, "~") && !strings.HasPrefix(p, "~/") {
		return fmt.Errorf("tilde only permitted as leading ~/")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("parent traversal (..) is disallowed")
		}
	}

	switch scope {
	case "machine":
		if !strings.HasPrefix(p, "~/") {
			return fmt.Errorf("machine scope path must begin with ~/")
		}
		rel := path.Clean(strings.TrimPrefix(p, "~/"))
		if rel == "." || rel == "*" || rel == "**" {
			return fmt.Errorf("root-level wildcard is disallowed")
		}
		return validateMachineHarnessPath(rel)
	case "repo":
		if strings.HasPrefix(p, "~/") {
			return fmt.Errorf("repo scope path must be repository-relative")
		}
		rel := path.Clean(p)
		if rel == "." || rel == "*" || rel == "**" {
			return fmt.Errorf("root-level wildcard is disallowed")
		}
		return validateRepoRulePath(rel, trustedOverlay)
	default:
		return fmt.Errorf("unsupported scope %q", scope)
	}
}

func validateHarnessSubpath(rel, matchedRoot string, isMachine bool) error {
	sub := strings.TrimPrefix(rel, matchedRoot+"/")
	if sub == "" || sub == "." {
		return fmt.Errorf("cannot target top-level harness directory %q directly (depth >= 2 required)", matchedRoot)
	}
	firstSeg, _, hasNested := strings.Cut(sub, "/")
	if strings.ContainsAny(firstSeg, "*?[") {
		return fmt.Errorf("wildcard in first segment %q under %q is disallowed (restrict globs to leaf subdirectories such as skills/* or rules/*)", firstSeg, matchedRoot)
	}
	if strings.ContainsAny(sub, "*?[") && (!hasNested || !allowedGlobSubdirs[strings.ToLower(firstSeg)]) {
		return fmt.Errorf("wildcards under %q are permitted only inside leaf subdirectories (skills/, rules/, commands/, agents/, hooks/, plugins/)", matchedRoot)
	}

	lowerSub := strings.ToLower(sub)
	base := strings.ToLower(path.Base(sub))
	if paths.IsSecretPath(rel) ||
		base == "settings.json" ||
		base == "settings.local.json" ||
		base == "config.toml" ||
		base == "config.yaml" ||
		base == "opencode.json" ||
		base == "opencode.jsonc" ||
		base == "mcp.json" ||
		base == "mcp_config.json" ||
		base == "hooks.json" ||
		strings.HasPrefix(base, "credentials") ||
		strings.HasSuffix(base, ".db") ||
		strings.HasSuffix(base, ".sqlite") ||
		strings.HasSuffix(base, ".sqlite3") ||
		lowerSub == "projects" ||
		strings.HasPrefix(lowerSub, "projects/") {
		return fmt.Errorf("path %q targets a protected config/state/secret file", rel)
	}
	if !isMachine && matchedRoot == ".githooks" {
		if base == "pre-commit" || base == "commit-msg" || base == "pre-push" {
			return fmt.Errorf("path %q targets a protected git-gate hook shim", rel)
		}
	}
	return nil
}

func validateMachineHarnessPath(rel string) error {
	matchedRoot := ""
	for _, root := range allowedMachineHarnessRoots {
		if rel == root {
			return fmt.Errorf("cannot target top-level harness directory %q directly (depth >= 2 required)", root)
		}
		if strings.HasPrefix(rel, root+"/") {
			matchedRoot = root
			break
		}
	}
	if matchedRoot == "" {
		return fmt.Errorf("machine path %q is outside allowed harness namespaces", rel)
	}
	return validateHarnessSubpath(rel, matchedRoot, true)
}

func validateRepoRulePath(rel string, trustedOverlay bool) error {
	lower := strings.ToLower(rel)
	if lower == ".git" || strings.HasPrefix(lower, ".git/") ||
		lower == ".opskit" || strings.HasPrefix(lower, ".opskit/") ||
		lower == ".opskit.yaml" ||
		paths.IsSecretPath(rel) {
		return fmt.Errorf("repo path %q targets a protected git/opskit/secret path", rel)
	}
	if rel == ".cursorrules" {
		return nil
	}
	for _, root := range allowedRepoHarnessRoots {
		if rel == root {
			return fmt.Errorf("cannot target top-level repo harness directory %q directly (depth >= 2 required)", root)
		}
		if strings.HasPrefix(rel, root+"/") {
			return validateHarnessSubpath(rel, root, false)
		}
	}
	// Paths outside harness metadata directories are permitted ONLY for trusted overlays,
	// restricted strictly to single-segment non-wildcard, non-code/non-manifest repo-root files.
	if !trustedOverlay {
		return fmt.Errorf("repo path %q is outside harness metadata namespaces (set trusted_adopt_rules: true on the overlay to permit repo-root legacy files)", rel)
	}
	if strings.Contains(rel, "/") || strings.ContainsAny(rel, "*?[") {
		return fmt.Errorf("trusted overlay repo path %q outside harness dirs must be a concrete repo-root filename (no subdirectories or globs)", rel)
	}
	if protectedRepoRootFiles[lower] || strings.HasPrefix(lower, ".env") || protectedCodeExts[strings.ToLower(path.Ext(lower))] {
		return fmt.Errorf("repo path %q targets a protected repository/code file", rel)
	}
	return nil
}
