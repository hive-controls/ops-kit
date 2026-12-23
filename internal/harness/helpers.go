package harness

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
	"mvdan.cc/sh/v3/syntax"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// EnvRefsPolicy documents how adapters project secret references:
//   - HTTP/URL MCPs MUST reject env_refs uniformly via ValidateURLMCPNoEnvRefs because opskit exec-env
//     cannot inject process environment variables into a remote URL endpoint.
//   - Codex passes same-name env.<KEY> references via native TOML env_vars without wrapping the command,
//     and wraps aliased env.<OTHER> or non-env schemes (bws:, keychain:, credman:) via opskit exec-env.
//   - All other stdio MCP adapters wrap non-empty env_refs via WrapExecEnv (opskit exec-env).
const EnvRefsPolicy = "url-reject;codex-native-same-env-vars;stdio-exec-env"

// ResolveHome returns target.HomeDir when non-empty, or resolves target.Paths.Home().
func ResolveHome(target Target) (string, error) {
	if strings.TrimSpace(target.HomeDir) != "" {
		return target.HomeDir, nil
	}
	return target.Paths.Home()
}

// ResolveScopes interprets ScopeFilter for an adapter that supports both repo and machine scopes.
func ResolveScopes(adapterName string, filter Scope) (wantRepo, wantMachine bool, err error) {
	switch filter {
	case "":
		return true, true, nil
	case ScopeRepo:
		return true, false, nil
	case ScopeMachine:
		return false, true, nil
	default:
		return false, false, fmt.Errorf("%s: unsupported scope filter %q", adapterName, filter)
	}
}

// RenderRules deterministically sorts RuleDocs by Name (tie-breaking on Content),
// normalizes CRLF to LF, trims trailing whitespace per rule, and joins with blank lines.
func RenderRules(rules []RuleDoc) string {
	if len(rules) == 0 {
		return ""
	}
	sorted := make([]RuleDoc, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Content < sorted[j].Content
	})

	parts := make([]string, 0, len(sorted))
	for _, r := range sorted {
		norm := strings.ReplaceAll(r.Content, "\r\n", "\n")
		trimmed := strings.TrimRightFunc(norm, unicode.IsSpace)
		if trimmed == "" {
			continue
		}
		parts = append(parts, trimmed)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n\n") + "\n"
}

// RenderRulesBytes returns RenderRules as UTF-8 bytes, or nil when empty.
func RenderRulesBytes(rules []RuleDoc) []byte {
	s := RenderRules(rules)
	if s == "" {
		return nil
	}
	return []byte(s)
}

// RenderSkillMD normalizes skill content line endings to LF with a trailing newline when non-empty.
func RenderSkillMD(skill SkillDoc) []byte {
	norm := strings.ReplaceAll(skill.Content, "\r\n", "\n")
	if norm != "" && !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	return []byte(norm)
}

func validateCanonicalSkillDir(dir string) error {
	if dir == "" || strings.TrimSpace(dir) != dir {
		return fmt.Errorf("invalid canonical skill dir %q", dir)
	}
	if strings.HasPrefix(dir, "/") || strings.Contains(dir, `\`) {
		return fmt.Errorf("invalid canonical skill dir %q", dir)
	}
	for _, r := range dir {
		if r == '`' || r == '\n' || r == '\r' || unicode.IsControl(r) {
			return fmt.Errorf("invalid canonical skill dir %q", dir)
		}
	}
	if len(dir) >= 2 && dir[1] == ':' {
		return fmt.Errorf("invalid canonical skill dir %q", dir)
	}
	clean := path.Clean(dir)
	if clean != dir || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("invalid canonical skill dir %q", dir)
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid canonical skill dir %q", dir)
		}
	}
	return nil
}

func extractRawYAMLFrontmatter(doc string) (string, bool) {
	norm := strings.ReplaceAll(doc, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return "", false
	}
	rest := norm[4:]
	var fmBody string
	switch {
	case strings.HasPrefix(rest, "---\n") || rest == "---":
		return "", false
	case strings.Contains(rest, "\n---\n"):
		idx := strings.Index(rest, "\n---\n")
		fmBody = rest[:idx]
	case strings.HasSuffix(rest, "\n---"):
		fmBody = strings.TrimSuffix(rest, "\n---")
	default:
		return "", false
	}
	if strings.TrimSpace(fmBody) == "" {
		return "", false
	}
	return fmBody, true
}

// RenderSkillStubMD renders a thin repo-local pointer-stub SKILL.md preserving YAML
// frontmatter verbatim (falling back to yaml.Marshal of {name, description} when absent)
// and pointing agents to sk.CanonicalDir/SKILL.md instead of duplicating bodies or assets.
func RenderSkillStubMD(sk SkillDoc) ([]byte, error) {
	if err := ValidateSkillName(sk.Name); err != nil {
		return nil, err
	}
	if err := validateCanonicalSkillDir(sk.CanonicalDir); err != nil {
		return nil, err
	}
	fmBody, ok := extractRawYAMLFrontmatter(sk.Content)
	if !ok {
		fallback := struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
		}{
			Name:        sk.Name,
			Description: sk.Description,
		}
		rawFM, err := yaml.Marshal(fallback)
		if err != nil {
			return nil, fmt.Errorf("marshal fallback frontmatter for %q: %w", sk.Name, err)
		}
		fmBody = strings.TrimRight(strings.ReplaceAll(string(rawFM), "\r\n", "\n"), "\n")
	}

	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString(fmBody)
	b.WriteString("\n---\n\n# ")
	b.WriteString(sk.Name)
	b.WriteString("\n\nCanonical skill definition: `")
	b.WriteString(sk.CanonicalDir)
	b.WriteString("/SKILL.md`.\nRead `")
	b.WriteString(sk.CanonicalDir)
	b.WriteString("/SKILL.md` for full instructions and resolve relative `references/`, `scripts/`, and `assets/` paths under `")
	b.WriteString(sk.CanonicalDir)
	b.WriteString("/`.\n")
	return []byte(b.String()), nil
}

// SortedSkills returns a shallow copy of skills ordered lexicographically by Name.
func SortedSkills(skills []SkillDoc) []SkillDoc {
	out := make([]SkillDoc, len(skills))
	copy(out, skills)
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// IsSafeSkillName reports whether name is a safe single path segment (no separators or traversal).
func IsSafeSkillName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, `/\`)
}

// ValidateSkillName returns a descriptive error if name is not a safe skill identifier.
func ValidateSkillName(name string) error {
	if !IsSafeSkillName(name) {
		return fmt.Errorf("invalid skill name %q", name)
	}
	return nil
}

// IsSafeSkillRelPath reports whether rel is a clean, non-traversal relative asset path
// inside a skill directory (excluding SKILL.md and hidden dot-segments).
func IsSafeSkillRelPath(rel string) bool {
	return content.IsSafeSkillRelPath(rel)
}

// SkillPathFromLockKey extracts skillName and relative file path (either "SKILL.md" or
// a safe nested asset path) from a normalized skill lockKey matching lockPrefix.
func SkillPathFromLockKey(normKey, lockPrefix string) (skillName, relPath string, ok bool) {
	if !strings.HasPrefix(normKey, lockPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(normKey, lockPrefix)
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", false
	}
	skillName = rest[:slash]
	relPath = rest[slash+1:]
	if !IsSafeSkillName(skillName) {
		return "", "", false
	}
	if relPath != "SKILL.md" && !IsSafeSkillRelPath(relPath) {
		return "", "", false
	}
	return skillName, relPath, true
}

// PlanSkillTree emits idempotent, CAS-protected ModeFile PlannedChanges for every skill's
// SKILL.md and sorted auxiliary Assets under baseDir with lockPrefix.
// When a skill sets CanonicalDir (repo-local canonical skills), PlanSkillTree requires
// ScopeRepo and emits only a thin pointer-stub SKILL.md without duplicating assets.
func PlanSkillTree(adapter string, scope Scope, baseDir, lockPrefix string, skills []SkillDoc) ([]PlannedChange, error) {
	sorted := SortedSkills(skills)
	changes := make([]PlannedChange, 0, len(sorted))
	for _, sk := range sorted {
		if err := ValidateSkillName(sk.Name); err != nil {
			return nil, fmt.Errorf("%s plan: %w", adapter, err)
		}
		if sk.CanonicalDir != "" {
			if scope != ScopeRepo {
				return nil, fmt.Errorf("%s plan: skill %q canonical pointer stub requires repo scope, got %q", adapter, sk.Name, scope)
			}
			if err := validateCanonicalSkillDir(sk.CanonicalDir); err != nil {
				return nil, fmt.Errorf("%s plan: skill %q: %w", adapter, sk.Name, err)
			}
			stub, err := RenderSkillStubMD(sk)
			if err != nil {
				return nil, fmt.Errorf("%s plan: skill %q: %w", adapter, sk.Name, err)
			}
			ch, err := PlanFile(
				adapter,
				scope,
				filepath.Join(baseDir, sk.Name, "SKILL.md"),
				lockPrefix+sk.Name+"/SKILL.md",
				stub,
				0o644,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
			continue
		}
		ch, err := PlanFile(
			adapter,
			scope,
			filepath.Join(baseDir, sk.Name, "SKILL.md"),
			lockPrefix+sk.Name+"/SKILL.md",
			RenderSkillMD(sk),
			0o644,
		)
		if err != nil {
			return nil, err
		}
		changes = append(changes, ch)

		if len(sk.Assets) == 0 {
			continue
		}
		assets := append([]SkillAsset(nil), sk.Assets...)
		sort.Slice(assets, func(i, j int) bool {
			return assets[i].RelPath < assets[j].RelPath
		})
		for _, asset := range assets {
			if !IsSafeSkillRelPath(asset.RelPath) {
				return nil, fmt.Errorf("%s plan: skill %q invalid asset path %q", adapter, sk.Name, asset.RelPath)
			}
			perm := os.FileMode(0o644)
			if asset.Mode&0o111 != 0 {
				perm = 0o755
			}
			ach, err := PlanFile(
				adapter,
				scope,
				filepath.Join(baseDir, sk.Name, filepath.FromSlash(asset.RelPath)),
				lockPrefix+sk.Name+"/"+asset.RelPath,
				asset.Content,
				perm,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ach)
		}
	}
	return changes, nil
}

// PlanPruneSkillFile plans ModeFile removal for a skill's SKILL.md or nested asset file
// matching lockPrefix under baseDir within scope.
func PlanPruneSkillFile(adapter string, scope Scope, pt PruneTarget, baseDir, lockPrefix string) (PlannedChange, bool, error) {
	if pt.Scope != "" && pt.Scope != scope {
		return PlannedChange{}, false, nil
	}
	if pt.Mode != "" && pt.Mode != ModeFile {
		return PlannedChange{}, false, nil
	}
	normKey := paths.NormalizeLockKey(pt.LockKey)
	skillName, relPath, ok := SkillPathFromLockKey(normKey, lockPrefix)
	if !ok {
		return PlannedChange{}, false, nil
	}
	dst := filepath.Join(baseDir, skillName, filepath.FromSlash(relPath))
	ch, found, err := PlanPruneFile(adapter, scope, dst, normKey)
	if err != nil || !found {
		return ch, found, err
	}
	ch.PruneDirRoot = baseDir
	return ch, true, nil
}

// SortedAgents returns a shallow copy of agents ordered lexicographically by Name.
func SortedAgents(agents []AgentDoc) []AgentDoc {
	out := make([]AgentDoc, len(agents))
	copy(out, agents)
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// ValidateAgentName enforces canonical safe kebab-case naming and non-collision with reserved built-ins.
func ValidateAgentName(name string) error {
	if err := formats.ValidateSafeKebabID("agent", name); err != nil {
		return err
	}
	if content.IsReservedAgentName(name) {
		return fmt.Errorf("agent name %q collides with reserved built-in agent", name)
	}
	return nil
}

// AgentNameFromLockKey extracts and validates the agent stem from normKey matching lockPrefix and ext.
func AgentNameFromLockKey(normKey, lockPrefix, ext string) (string, bool) {
	if !strings.HasPrefix(normKey, lockPrefix) || ext == "" || !strings.HasSuffix(normKey, ext) {
		return "", false
	}
	rest := strings.TrimPrefix(normKey, lockPrefix)
	if strings.ContainsAny(rest, `/\`) {
		return "", false
	}
	stem := strings.TrimSuffix(rest, ext)
	if !formats.IsSafeKebabID(stem) {
		return "", false
	}
	return stem, true
}

// RenderMarkdownFrontmatter marshals frontmatter as YAML between `---` delimiters and appends LF-normalized body.
func RenderMarkdownFrontmatter(frontmatter any, body string) ([]byte, error) {
	rawFM, err := yaml.Marshal(frontmatter)
	if err != nil {
		return nil, fmt.Errorf("marshal frontmatter: %w", err)
	}
	fmStr := strings.TrimRight(strings.ReplaceAll(string(rawFM), "\r\n", "\n"), "\n")
	normBody := strings.TrimLeft(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	if normBody != "" && !strings.HasSuffix(normBody, "\n") {
		normBody += "\n"
	}
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString(fmStr)
	b.WriteString("\n---\n")
	if normBody != "" {
		b.WriteString("\n")
		b.WriteString(normBody)
	}
	return []byte(b.String()), nil
}

// PlanAgentTree emits idempotent, CAS-protected ModeFile PlannedChanges for every agent under baseDir
// using renderFn to compile each AgentDoc into the harness's native format.
func PlanAgentTree(
	adapter string,
	scope Scope,
	baseDir, lockPrefix, ext string,
	agents []AgentDoc,
	renderFn func(AgentDoc) ([]byte, error),
) ([]PlannedChange, error) {
	if renderFn == nil {
		return nil, fmt.Errorf("%s plan: nil agent render function", adapter)
	}
	sorted := SortedAgents(agents)
	changes := make([]PlannedChange, 0, len(sorted))
	for _, ag := range sorted {
		if err := ValidateAgentName(ag.Name); err != nil {
			return nil, fmt.Errorf("%s plan: %w", adapter, err)
		}
		if ag.ReadOnly {
			if len(ag.Tools) == 0 {
				ag.Tools = []string{"read", "search"}
			}
			for _, t := range ag.Tools {
				if t == "edit" || t == "write" || t == "shell" {
					return nil, fmt.Errorf("%s plan: read_only agent %q cannot request mutating tool %q", adapter, ag.Name, t)
				}
			}
		}
		rendered, err := renderFn(ag)
		if err != nil {
			return nil, fmt.Errorf("%s plan: render agent %q: %w", adapter, ag.Name, err)
		}
		ch, err := PlanFile(
			adapter,
			scope,
			filepath.Join(baseDir, ag.Name+ext),
			lockPrefix+ag.Name+ext,
			rendered,
			0o644,
		)
		if err != nil {
			return nil, err
		}
		changes = append(changes, ch)
	}
	return changes, nil
}

// PlanPruneAgentFile plans ModeFile removal for a kit-owned agent file matching lockPrefix and ext
// under baseDir, setting PruneDirRoot to filepath.Dir(baseDir) so an empty agents/ dir is removed
// while preserving non-empty dirs (foreign agent files) and the parent harness directory.
func PlanPruneAgentFile(adapter string, scope Scope, pt PruneTarget, baseDir, lockPrefix, ext string) (PlannedChange, bool, error) {
	if pt.Scope != "" && pt.Scope != scope {
		return PlannedChange{}, false, nil
	}
	if pt.Mode != "" && pt.Mode != ModeFile {
		return PlannedChange{}, false, nil
	}
	normKey := paths.NormalizeLockKey(pt.LockKey)
	agentName, ok := AgentNameFromLockKey(normKey, lockPrefix, ext)
	if !ok {
		return PlannedChange{}, false, nil
	}
	dst := filepath.Join(baseDir, agentName+ext)
	ch, found, err := PlanPruneFile(adapter, scope, dst, normKey)
	if err != nil || !found {
		return ch, found, err
	}
	ch.PruneDirRoot = filepath.Dir(baseDir)
	return ch, true, nil
}

// AgentFallbackSkillDoc compiles an AgentDoc into a progressive-disclosure SKILL.md wrapper
// (`agent-<name>/SKILL.md`) for harnesses without native agent files, adding zero bytes to AGENTS.md/SOUL.md.
func AgentFallbackSkillDoc(ag AgentDoc) (SkillDoc, error) {
	if err := ValidateAgentName(ag.Name); err != nil {
		return SkillDoc{}, err
	}
	skillName := "agent-" + ag.Name
	desc := "Subagent persona: " + strings.TrimSpace(ag.Description)
	fm := struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}{
		Name:        skillName,
		Description: desc,
	}
	body := strings.TrimLeft(strings.ReplaceAll(ag.Body, "\r\n", "\n"), "\n")
	if ag.ReadOnly {
		note := "> Read-only persona (prose-only on this harness): inspect files and report findings only; do not edit files or run mutating commands.\n"
		if body != "" {
			body = note + "\n" + body
		} else {
			body = note
		}
	}
	rendered, err := RenderMarkdownFrontmatter(fm, body)
	if err != nil {
		return SkillDoc{}, err
	}
	return SkillDoc{
		Name:        skillName,
		Description: desc,
		Content:     string(rendered),
	}, nil
}

// MergeAgentFallbackSkills appends progressive-disclosure agent-<name> wrapper skills onto skills,
// failing closed if any generated wrapper name collides with an existing skill.
func MergeAgentFallbackSkills(adapter string, skills []SkillDoc, agents []AgentDoc) ([]SkillDoc, error) {
	if len(agents) == 0 {
		return skills, nil
	}
	existing := make(map[string]bool, len(skills))
	for _, sk := range skills {
		existing[sk.Name] = true
	}
	out := make([]SkillDoc, 0, len(skills)+len(agents))
	out = append(out, skills...)
	for _, ag := range SortedAgents(agents) {
		wrapper, err := AgentFallbackSkillDoc(ag)
		if err != nil {
			return nil, fmt.Errorf("%s plan: fallback agent %q: %w", adapter, ag.Name, err)
		}
		if existing[wrapper.Name] {
			return nil, fmt.Errorf("%s plan: fallback agent skill %q collides with existing skill", adapter, wrapper.Name)
		}
		existing[wrapper.Name] = true
		out = append(out, wrapper)
	}
	return out, nil
}

// ValidateRelativeSubpath ensures rel stays strictly inside requiredPrefix without traversal.
func ValidateRelativeSubpath(rel, requiredPrefix string) error {
	cleaned := filepath.ToSlash(filepath.Clean(rel))
	if cleaned == "." || strings.HasPrefix(cleaned, "..") || !strings.HasPrefix(cleaned, requiredPrefix+"/") {
		return fmt.Errorf("invalid prune path %q", rel)
	}
	return nil
}

// ActiveMCPs returns only non-empty, enabled (Enabled == nil || *Enabled) MCP entries.
func ActiveMCPs(m map[string]formats.MCPServerSpec) map[string]formats.MCPServerSpec {
	out := make(map[string]formats.MCPServerSpec, len(m))
	for k, v := range m {
		if strings.TrimSpace(k) == "" {
			continue
		}
		if v.Enabled != nil && !*v.Enabled {
			continue
		}
		out[k] = v
	}
	return out
}

// ValidateURLMCPNoEnvRefs rejects env_refs on remote URL MCPs uniformly across adapters.
func ValidateURLMCPNoEnvRefs(adapter, name string, spec formats.MCPServerSpec) error {
	if strings.TrimSpace(spec.URL) != "" && len(spec.EnvRefs) > 0 {
		return fmt.Errorf("%s: mcp %q with env_refs requires stdio command", adapter, name)
	}
	return nil
}

// WrapExecEnv wraps a stdio MCP command in `opskit exec-env --secret <KEY>... -- <cmd> <args...>`
// when envRefs is non-empty, sorting keys deterministically.
func WrapExecEnv(command string, args []string, envRefs map[string]string) (string, []string) {
	if len(envRefs) == 0 {
		return command, append([]string(nil), args...)
	}
	keys := make([]string, 0, len(envRefs))
	for k := range envRefs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	wrapped := make([]string, 0, 2+2*len(keys)+len(args))
	wrapped = append(wrapped, "exec-env")
	for _, k := range keys {
		wrapped = append(wrapped, "--secret", k)
	}
	wrapped = append(wrapped, "--", command)
	wrapped = append(wrapped, args...)
	return "opskit", wrapped
}

// PlanFile creates an idempotent ModeFile PlannedChange comparing content SHA-256 against disk.
func PlanFile(adapter string, scope Scope, path, lockKey string, content []byte, perm os.FileMode) (PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return PlannedChange{}, err
	}
	newDigest := atomicfile.SHA256Hex(content)
	currentDigest := ""
	if snap.Exists {
		currentDigest = snap.SHA256
	}
	noOp := snap.Exists && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		newContent = content
	}
	return PlannedChange{
		Scope:          scope,
		Mode:           ModeFile,
		Path:           path,
		LockKey:        lockKey,
		Adapter:        adapter,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     newContent,
		NewDigest:      newDigest,
		Perm:           perm,
		Backup:         true,
		NoOp:           noOp,
	}, nil
}

// PlanPruneFile returns a ModeFile delete PlannedChange when path exists on disk.
func PlanPruneFile(adapter string, scope Scope, path, lockKey string) (PlannedChange, bool, error) {
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return PlannedChange{}, false, err
	}
	if !snap.Exists {
		return PlannedChange{}, false, nil
	}
	return PlannedChange{
		Scope:          scope,
		Mode:           ModeFile,
		Path:           path,
		LockKey:        lockKey,
		Adapter:        adapter,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  snap.SHA256,
		Backup:         true,
		Delete:         true,
	}, true, nil
}

// ApplyChange commits one PlannedChange atomically with CAS enforcement and centralized backup retention.
func ApplyChange(ctx context.Context, change PlannedChange) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if change.NoOp {
		return nil
	}
	maxBackups := 0
	if change.BackupDir != "" {
		maxBackups = atomicfile.DefaultMaxBackups
	}
	opts := atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: change.ExpectedSHA256,
		Backup:         change.Backup,
		BackupDir:      change.BackupDir,
		MaxBackups:     maxBackups,
	}
	if change.Delete {
		if err := atomicfile.RemoveAtomic(change.Path, opts); err != nil {
			return err
		}
		if strings.TrimSpace(change.PruneDirRoot) != "" {
			pruneEmptyParentDirs(change.Path, change.PruneDirRoot)
		}
		return nil
	}
	return atomicfile.WriteAtomic(change.Path, change.NewContent, change.Perm, opts)
}

// pruneEmptyParentDirs removes empty parent directories of filePath strictly inside rootDir,
// enforcing symlink rejection and path containment, stopping on the first non-empty directory
// and never removing rootDir itself.
func pruneEmptyParentDirs(filePath, rootDir string) {
	absRoot, err := filepath.Abs(strings.TrimSpace(rootDir))
	if err != nil {
		return
	}
	absFile, err := filepath.Abs(strings.TrimSpace(filePath))
	if err != nil {
		return
	}
	cur := filepath.Dir(absFile)
	for {
		rel, err := filepath.Rel(absRoot, cur)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return
		}
		if err := paths.RejectSymlinks(absRoot, cur); err != nil {
			return
		}
		info, err := os.Lstat(cur)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return
		}
		if err := os.Remove(cur); err != nil {
			return
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return
		}
		cur = parent
	}
}

// DecodeJSONObject delegates to formats.DecodeJSONObject.
func DecodeJSONObject(raw []byte) (map[string]any, error) {
	return formats.DecodeJSONObject(raw)
}

// JSONSubtreeDigest decodes standardized JSON bytes with UseNumber(), descends sectionPath,
// extracts keys present in that object, and returns their canonical SHA-256 digest (or "").
func JSONSubtreeDigest(raw []byte, sectionPath []string, keys []string) string {
	if len(bytes.TrimSpace(raw)) == 0 || len(keys) == 0 {
		return ""
	}
	doc, err := DecodeJSONObject(raw)
	if err != nil {
		return ""
	}
	cur := doc
	for _, seg := range sectionPath {
		next, ok := cur[seg].(map[string]any)
		if !ok {
			return ""
		}
		cur = next
	}
	sub := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, exists := cur[k]; exists {
			sub[k] = v
		}
	}
	if len(sub) == 0 {
		return ""
	}
	h, err := formats.CanonicalHash(sub)
	if err != nil {
		return ""
	}
	return h
}

// HooksEnabled returns true when bundle enables harness hook projection.
func HooksEnabled(bundle IRBundle) bool {
	if bundle.Profile.Hooks == nil {
		return false
	}
	if bundle.Profile.Hooks.Enabled != nil && !*bundle.Profile.Hooks.Enabled {
		return false
	}
	return true
}

// HookTimeoutSeconds returns the configured hook command timeout in seconds
// (formats.DefaultHookTimeoutSeconds when unset).
func HookTimeoutSeconds(bundle IRBundle) int {
	return bundle.Profile.Hooks.EffectiveTimeoutSeconds()
}

// IsOpskitExe reports whether exe resolves to an opskit or opskit.exe binary name.
func IsOpskitExe(exe string) bool {
	base := exe
	if idx := strings.LastIndexAny(base, "/\\"); idx >= 0 {
		base = base[idx+1:]
	}
	return strings.EqualFold(base, "opskit") || strings.EqualFold(base, "opskit.exe")
}

// StaticShellWord extracts a static literal string from a POSIX shell word,
// returning false when variable expansion, command substitution, or globbing is present.
func StaticShellWord(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// IsOpskitHookCommand reports whether cmd is a single simple shell command invoking
// opskit's native hook runtime (`opskit hook <harness> [event]`) with purely static literal arguments.
func IsOpskitHookCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangPOSIX))
	file, err := parser.Parse(strings.NewReader(trimmed), "")
	if err != nil || file == nil || len(file.Stmts) != 1 {
		return false
	}
	stmt := file.Stmts[0]
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || len(stmt.Redirs) > 0 {
		return false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) < 3 {
		return false
	}
	exe, ok := StaticShellWord(call.Args[0])
	if !ok || !IsOpskitExe(exe) {
		return false
	}
	sub, ok := StaticShellWord(call.Args[1])
	if !ok || sub != "hook" {
		return false
	}
	for _, arg := range call.Args[2:] {
		val, ok := StaticShellWord(arg)
		if !ok || strings.ContainsAny(val, "*?[") {
			return false
		}
	}
	return true
}

// IsOpskitHookEntry reports whether a hook event JSON entry belongs to opskit,
// inspecting explicit command fields (or nested hooks arrays when passed a matcher block).
func IsOpskitHookEntry(entry any) bool {
	obj, ok := entry.(map[string]any)
	if !ok || obj == nil {
		return false
	}
	if cmd, ok := obj["command"].(string); ok {
		return IsOpskitHookCommand(cmd)
	}
	if nested, ok := obj["hooks"].([]any); ok && len(nested) > 0 {
		for _, h := range nested {
			if !IsOpskitHookEntry(h) {
				return false
			}
		}
		return true
	}
	return false
}

// HookEventsDigest computes the canonical SHA-256 hex digest of opskit-owned hook entries
// under rootPath inside raw JSON, or "" when no owned entries are present.
func HookEventsDigest(raw []byte, rootPath, events []string) string {
	owned, ok, err := formats.ExtractOwnedHookEvents(raw, rootPath, events, IsOpskitHookEntry)
	if err != nil || !ok {
		return ""
	}
	h, err := formats.CanonicalHash(owned)
	if err != nil {
		return ""
	}
	return h
}

// PlanHookEventsSubtree plans a CAS-protected ModeSubtree write or removal for hook event arrays.
func PlanHookEventsSubtree(adapter string, scope Scope, path, lockKey string, ownedEvents map[string][]any, allEvents []string, perm os.FileMode) (PlannedChange, bool, error) {
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return PlannedChange{}, false, err
	}
	currentDigest := HookEventsDigest(snap.Bytes, []string{"hooks"}, allEvents)
	if len(ownedEvents) == 0 {
		if currentDigest == "" {
			return PlannedChange{}, false, nil
		}
		updated, err := formats.PatchHookEventsJSON(snap.Bytes, []string{"hooks"}, nil, allEvents, IsOpskitHookEntry)
		if err != nil {
			return PlannedChange{}, false, fmt.Errorf("prune hooks %s: %w", path, err)
		}
		return PlannedChange{
			Scope:          scope,
			Mode:           ModeSubtree,
			Path:           path,
			LockKey:        lockKey,
			Adapter:        adapter,
			ExpectedSHA256: snap.SHA256,
			CurrentDigest:  currentDigest,
			NewContent:     updated,
			Perm:           perm,
			Backup:         true,
		}, true, nil
	}

	newDigest, err := formats.CanonicalHash(ownedEvents)
	if err != nil {
		return PlannedChange{}, false, err
	}
	noOp := snap.Exists && currentDigest == newDigest
	var updated []byte
	if !noOp {
		updated, err = formats.PatchHookEventsJSON(snap.Bytes, []string{"hooks"}, ownedEvents, allEvents, IsOpskitHookEntry)
		if err != nil {
			return PlannedChange{}, false, fmt.Errorf("patch hooks %s: %w", path, err)
		}
	}
	keys := make([]string, 0, len(ownedEvents))
	for k := range ownedEvents {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return PlannedChange{
		Scope:          scope,
		Mode:           ModeSubtree,
		Path:           path,
		LockKey:        lockKey,
		Adapter:        adapter,
		ManagedKeys:    keys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		NewDigest:      newDigest,
		Perm:           perm,
		Backup:         true,
		NoOp:           noOp,
	}, true, nil
}

const (
	// RuleBeginMarker and RuleEndMarker delimit ops-kit-owned rules spliced into shared markdown files.
	RuleBeginMarker = "<!-- opskit:begin -->"
	RuleEndMarker   = "<!-- opskit:end -->"
	// ClaudeMDPointer is the whole CLAUDE.md opskit writes beside a spliced AGENTS.md: a fixed
	// pointer that carries no rule text.
	ClaudeMDPointer = "@AGENTS.md\n"
	// RuleManagedKey is recorded in kit.lock ManagedKeys for marker-spliced rule files.
	RuleManagedKey = "opskit-rules"
)

// FormatRuleBlock wraps LF-normalized rendered rules inside opskit marker comments.
func FormatRuleBlock(renderedRules string) string {
	body := strings.TrimRight(strings.ReplaceAll(renderedRules, "\r\n", "\n"), "\n")
	return RuleBeginMarker + "\n" + body + "\n" + RuleEndMarker
}

// ExtractRuleBlock extracts the opskit marker block (inclusive of markers) from raw markdown.
func ExtractRuleBlock(raw []byte) (string, bool) {
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	beginIdx := strings.Index(norm, RuleBeginMarker)
	if beginIdx < 0 {
		return "", false
	}
	endRel := strings.Index(norm[beginIdx:], RuleEndMarker)
	if endRel < 0 {
		return "", false
	}
	endAbs := beginIdx + endRel + len(RuleEndMarker)
	return norm[beginIdx:endAbs], true
}

// SpliceRuleBlock inserts or updates block inside existing markdown, preserving all
// hand-authored content outside the <!-- opskit:begin -->...<!-- opskit:end --> span.
func SpliceRuleBlock(existing []byte, block string) ([]byte, error) {
	norm := strings.ReplaceAll(string(existing), "\r\n", "\n")
	beginIdx := strings.Index(norm, RuleBeginMarker)
	endIdx := strings.Index(norm, RuleEndMarker)

	if beginIdx < 0 && endIdx < 0 {
		trimmed := strings.TrimRight(norm, "\n")
		if trimmed == "" {
			return []byte(block + "\n"), nil
		}
		return []byte(trimmed + "\n\n" + block + "\n"), nil
	}
	if beginIdx < 0 || endIdx < 0 || endIdx < beginIdx {
		return nil, fmt.Errorf("malformed opskit rule markers")
	}

	prefix := norm[:beginIdx]
	suffix := norm[endIdx+len(RuleEndMarker):]
	out := prefix + block + suffix
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return []byte(out), nil
}

// RemoveRuleBlock removes the opskit marker block from existing markdown.
// If no non-whitespace content remains outside the markers, deleteFile is true.
func RemoveRuleBlock(existing []byte) (updated []byte, found bool, deleteFile bool, err error) {
	norm := strings.ReplaceAll(string(existing), "\r\n", "\n")
	beginIdx := strings.Index(norm, RuleBeginMarker)
	endIdx := strings.Index(norm, RuleEndMarker)

	if beginIdx < 0 && endIdx < 0 {
		return nil, false, false, nil
	}
	if beginIdx < 0 || endIdx < 0 || endIdx < beginIdx {
		return nil, false, false, fmt.Errorf("malformed opskit rule markers")
	}

	before := strings.TrimRight(norm[:beginIdx], "\n")
	after := strings.TrimLeft(norm[endIdx+len(RuleEndMarker):], "\n")

	switch {
	case strings.TrimSpace(before) == "" && strings.TrimSpace(after) == "":
		return nil, true, true, nil
	case strings.TrimSpace(before) == "":
		return []byte(strings.TrimRight(after, "\n") + "\n"), true, false, nil
	case strings.TrimSpace(after) == "":
		return []byte(before + "\n"), true, false, nil
	default:
		return []byte(before + "\n\n" + strings.TrimRight(after, "\n") + "\n"), true, false, nil
	}
}

// PlanMarkerFile creates a ModeSubtree PlannedChange that splices renderedRules into
// path inside <!-- opskit:begin -->...<!-- opskit:end --> markers, digesting only the
// marker block so hand-authored edits outside the markers remain untouched and NoOp.
func PlanMarkerFile(adapter string, scope Scope, filePath, lockKey, renderedRules string, perm os.FileMode) (PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(filePath)
	if err != nil {
		return PlannedChange{}, err
	}
	block := FormatRuleBlock(renderedRules)
	newDigest := atomicfile.SHA256Hex([]byte(block))

	existingBlock, hasBlock := ExtractRuleBlock(snap.Bytes)
	currentDigest := ""
	if hasBlock {
		currentDigest = atomicfile.SHA256Hex([]byte(existingBlock))
	}

	noOp := snap.Exists && hasBlock && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		updated, err := SpliceRuleBlock(snap.Bytes, block)
		if err != nil {
			return PlannedChange{}, fmt.Errorf("splice %s: %w", filePath, err)
		}
		newContent = updated
	}

	return PlannedChange{
		Scope:          scope,
		Mode:           ModeSubtree,
		Path:           filePath,
		LockKey:        lockKey,
		Adapter:        adapter,
		ManagedKeys:    []string{RuleManagedKey},
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     newContent,
		NewDigest:      newDigest,
		Perm:           perm,
		Backup:         true,
		NoOp:           noOp,
	}, nil
}

// PlanPruneMarkerFile plans surgical removal of the opskit marker block from filePath.
// If the file contained only the marker block, Delete is set to true; otherwise user
// content outside the markers is preserved.
func PlanPruneMarkerFile(adapter string, scope Scope, filePath, lockKey string, perm os.FileMode) (PlannedChange, bool, error) {
	snap, err := atomicfile.ReadSnapshot(filePath)
	if err != nil {
		return PlannedChange{}, false, err
	}
	if !snap.Exists {
		return PlannedChange{}, false, nil
	}
	updated, found, deleteFile, err := RemoveRuleBlock(snap.Bytes)
	if err != nil {
		return PlannedChange{}, false, fmt.Errorf("prune %s: %w", filePath, err)
	}
	if !found {
		return PlannedChange{}, false, nil
	}
	existingBlock, _ := ExtractRuleBlock(snap.Bytes)
	currentDigest := atomicfile.SHA256Hex([]byte(existingBlock))
	return PlannedChange{
		Scope:          scope,
		Mode:           ModeSubtree,
		Path:           filePath,
		LockKey:        lockKey,
		Adapter:        adapter,
		ManagedKeys:    []string{RuleManagedKey},
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		Perm:           perm,
		Backup:         true,
		Delete:         deleteFile,
	}, true, nil
}

// MatchesRepoPreservePath reports whether a repo-relative lockKey matches any pattern in preserve_paths.
func MatchesRepoPreservePath(lockKey string, patterns []string) bool {
	if lockKey == "" || len(patterns) == 0 {
		return false
	}
	for _, pat := range patterns {
		clean := strings.TrimSpace(strings.ReplaceAll(pat, `\`, `/`))
		clean = strings.TrimPrefix(path.Clean(clean), "./")
		if clean == "" || clean == "." {
			continue
		}
		if clean == lockKey {
			return true
		}
		if ok, _ := path.Match(clean, lockKey); ok {
			return true
		}
	}
	return false
}

// EffectiveProjection returns the normalized explicit projection mode ("local" or "committed")
// when configured, or "" when unset so callers can apply legacy public_repo fallback.
func EffectiveProjection(cfg formats.OpskitConfig) string {
	switch strings.ToLower(strings.TrimSpace(cfg.Projection)) {
	case "local":
		return "local"
	case "committed":
		return "committed"
	default:
		return ""
	}
}

// UsePublicOverrideRules reports whether repo sync should keep tracked AGENTS.md
// contributor-facing and project compiled rules into untracked .git/info/exclude-d
// harness override files (e.g. CLAUDE.local.md, AGENTS.override.md, .agents/rules/opskit.md).
func UsePublicOverrideRules(bundle IRBundle) bool {
	switch EffectiveProjection(bundle.Opskit) {
	case "local":
		return true
	case "committed":
		return false
	default:
		return bundle.Opskit.PublicRepo && MatchesRepoPreservePath("AGENTS.md", bundle.Opskit.PreservePaths)
	}
}

func targetNativelyLoadsInstruction(targetLockKey, normRelPath string) bool {
	norm := strings.ToLower(paths.NormalizeLockKey(normRelPath))
	target := strings.ToLower(paths.NormalizeLockKey(targetLockKey))
	if target != "" && norm == target {
		return true
	}
	switch target {
	case "claude.local.md":
		return norm == "claude.md" || norm == ".claude/claude.md"
	case "agents.override.md", "agents.md", ".agents/rules/opskit.md":
		return norm == "agents.md"
	default:
		return false
	}
}

func renderRepoRulesForAdapter(_ string, bundle IRBundle, useOverride bool, overrideLockKey string) string {
	rulesMD := RenderRules(bundle.Rules)
	if len(bundle.IncludeInstructions) == 0 {
		return rulesMD
	}

	targetLockKey := "AGENTS.md"
	if useOverride {
		targetLockKey = paths.NormalizeLockKey(overrideLockKey)
	}

	type normalizedInc struct {
		rel  string
		body string
	}
	seen := make(map[string]bool, len(bundle.IncludeInstructions))
	includes := make([]normalizedInc, 0, len(bundle.IncludeInstructions))
	for _, inc := range bundle.IncludeInstructions {
		rel := paths.NormalizeLockKey(inc.RelPath)
		if rel == "" || seen[rel] || targetNativelyLoadsInstruction(targetLockKey, rel) {
			continue
		}
		norm := strings.ReplaceAll(inc.Content, "\r\n", "\n")
		body := strings.TrimRightFunc(norm, unicode.IsSpace)
		if body == "" {
			continue
		}
		seen[rel] = true
		includes = append(includes, normalizedInc{rel: rel, body: body})
	}
	if len(includes) == 0 {
		return rulesMD
	}
	sort.Slice(includes, func(i, j int) bool {
		return includes[i].rel < includes[j].rel
	})

	var sections []string
	if trimmed := strings.TrimRight(rulesMD, "\n"); trimmed != "" {
		sections = append(sections, trimmed)
	}

	if useOverride {
		for _, inc := range includes {
			sections = append(sections, "<!-- opskit:include "+inc.rel+" -->\n"+inc.body)
		}
	} else {
		var lines []string
		lines = append(lines, "## Project Instructions", "", "Read and follow these repository instruction files:")
		for _, inc := range includes {
			lines = append(lines, "- `"+inc.rel+"`")
		}
		sections = append(sections, strings.Join(lines, "\n"))
	}

	if len(sections) == 0 {
		return ""
	}
	return strings.Join(sections, "\n\n") + "\n"
}

// PlanRepoRules plans repo-scope rule projection for adapter:
//   - When UsePublicOverrideRules(bundle) is true and overrideLockKey is non-empty, emits
//     overrideLockKey as ModeFile (automatically added to .git/info/exclude by syncer),
//     appending non-native IncludeInstructions with <!-- opskit:include <relPath> --> headers.
//   - Otherwise splices compiled rules into AGENTS.md using <!-- opskit:begin -->...<!-- opskit:end -->
//     markers (ModeSubtree) so hand-authored repo guidance coexists cleanly.
func PlanRepoRules(adapter string, bundle IRBundle, repoRoot, overrideLockKey string) (PlannedChange, bool, error) {
	useOverride := UsePublicOverrideRules(bundle) && strings.TrimSpace(overrideLockKey) != ""
	rendered := renderRepoRulesForAdapter(adapter, bundle, useOverride, overrideLockKey)
	if rendered == "" {
		return PlannedChange{}, false, nil
	}
	if useOverride {
		ch, err := PlanFile(
			adapter,
			ScopeRepo,
			filepath.Join(repoRoot, filepath.FromSlash(overrideLockKey)),
			overrideLockKey,
			[]byte(rendered),
			0o644,
		)
		if err != nil {
			return PlannedChange{}, false, err
		}
		return ch, true, nil
	}
	ch, err := PlanMarkerFile(
		adapter,
		ScopeRepo,
		filepath.Join(repoRoot, "AGENTS.md"),
		"AGENTS.md",
		rendered,
		0o644,
	)
	if err != nil {
		return PlannedChange{}, false, err
	}
	return ch, true, nil
}

// PlanPruneRepoRules handles pruning for either AGENTS.md (marker-spliced ModeSubtree
// or legacy whole-file ModeFile) or the adapter's public-repo override file.
func PlanPruneRepoRules(adapter string, pt PruneTarget, repoRoot, overrideLockKey string) (PlannedChange, bool, error) {
	key := pt.LockKey
	if key == "AGENTS.md" {
		dst := filepath.Join(repoRoot, "AGENTS.md")
		if pt.Mode == ModeSubtree {
			return PlanPruneMarkerFile(adapter, pt.Scope, dst, pt.LockKey, 0o644)
		}
		return PlanPruneFile(adapter, pt.Scope, dst, pt.LockKey)
	}
	if overrideLockKey != "" && key == overrideLockKey && pt.Mode == ModeFile {
		dst := filepath.Join(repoRoot, filepath.FromSlash(overrideLockKey))
		return PlanPruneFile(adapter, pt.Scope, dst, pt.LockKey)
	}
	return PlannedChange{}, false, nil
}

// RenderTOMLTable marshals entry as a `[tableKey]` TOML block.
func RenderTOMLTable(tableKey string, entry any) (string, error) {
	body, err := toml.Marshal(entry)
	if err != nil {
		return "", err
	}
	return "[" + tableKey + "]\n" + strings.TrimRight(string(body), "\n") + "\n", nil
}

// YAMLSubtreeDigest computes the canonical SHA-256 digest of ONLY the named keys under
// sectionPath inside YAML bytes, preserving foreign keys untouched.
func YAMLSubtreeDigest(raw []byte, sectionPath []string, keys []string) string {
	if len(bytes.TrimSpace(raw)) == 0 || len(keys) == 0 {
		return ""
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	cur := doc
	for _, seg := range sectionPath {
		next, ok := cur[seg].(map[string]any)
		if !ok {
			return ""
		}
		cur = next
	}
	sub := make(map[string]any, len(keys))
	for _, k := range keys {
		if val, exists := cur[k]; exists {
			sub[k] = val
		}
	}
	if len(sub) == 0 {
		return ""
	}
	h, err := formats.CanonicalHash(sub)
	if err != nil {
		return ""
	}
	return h
}

// TOMLSubtreeDigest computes the canonical SHA-256 digest of ONLY the named keys under
// top-level TOML table `section` (e.g., "mcp_servers"), preserving foreign tables untouched.
func TOMLSubtreeDigest(raw []byte, section string, keys []string) string {
	if len(bytes.TrimSpace(raw)) == 0 || len(keys) == 0 {
		return ""
	}
	var doc map[string]any
	if err := toml.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	tbl, ok := doc[section].(map[string]any)
	if !ok {
		return ""
	}
	sub := make(map[string]any, len(keys))
	for _, name := range keys {
		if val, exists := tbl[name]; exists {
			sub[name] = val
		}
	}
	if len(sub) == 0 {
		return ""
	}
	h, err := formats.CanonicalHash(sub)
	if err != nil {
		return ""
	}
	return h
}
