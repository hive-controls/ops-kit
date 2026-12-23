// Package harness defines the HarnessAdapter contract, capability metadata,
// WakeAdapter contract, and the shared golden-file conformance test suite.
package harness

import (
	"context"
	"os"
	"slices"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// Scope identifies whether a target artifact belongs to the repo or machine ledger.
type Scope string

const (
	ScopeRepo    Scope = "repo"
	ScopeMachine Scope = "machine"
)

// ChangeMode distinguishes whole-file ownership from shared-config subtree ownership.
type ChangeMode string

const (
	ModeFile    ChangeMode = "file"
	ModeSubtree ChangeMode = "subtree"
)

// ReadOnlyLevel honestly stamps whether read-only enforcement is tool-verified or prose-only.
type ReadOnlyLevel string

const (
	ReadOnlyVerified  ReadOnlyLevel = "verified"
	ReadOnlyProseOnly ReadOnlyLevel = "prose-only"
)

// Capabilities declares what mechanisms a harness natively supports.
type Capabilities struct {
	Rules    bool          `json:"rules"`
	Skills   bool          `json:"skills"`
	Agents   bool          `json:"agents"`
	MCP      bool          `json:"mcp"`
	Hooks    bool          `json:"hooks"`
	ReadOnly ReadOnlyLevel `json:"read_only"`
}

// DetectResult reports whether a harness binary/config is installed on the host.
type DetectResult struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Origin names where an IR document came from, so sync can tell public text from private text.
// Only OriginKit is public by nature: it ships inside the opskit binary. Every other origin, and
// an empty one (a source that did not say), is private.
const (
	OriginKit        = "kit"         // embedded core content and official packs
	OriginOverlay    = "overlay"     // an overlay: its rules, skills, agents, packs and repos/<slug>/
	OriginConfigPack = "config-pack" // a pack in the machine's config folder (<config-dir>/packs/)
	OriginLocal      = "local"       // the repository's .opskit/local-rules, local-skills, local-agents
	OriginExternal   = "external"    // a profile.yaml external_skills entry
	OriginRepoConfig = "repo-config" // the repository's own .opskit.yaml (public only while git tracks it)
)

// RuleDoc represents a compiled baseline rule document in the IR bundle.
type RuleDoc struct {
	Name    string
	Content string
	Origin  string
	// SourcePath is the repo-relative file a repository's own rule came from (OriginLocal); the
	// public-repo guard counts it public exactly when git tracks that file.
	SourcePath string
}

// SkillAsset represents an auxiliary file bundled inside a skill directory (e.g., references/, scripts/).
type SkillAsset struct {
	RelPath string
	Content []byte
	Mode    os.FileMode
}

// SkillDoc represents one SKILL.md bundle and any bundled auxiliary assets in the IR bundle.
// When CanonicalDir is non-empty (e.g. ".opskit/local-skills/<dir>"), repo-scoped projection
// emits a thin pointer-stub SKILL.md instead of duplicating the full skill body and assets.
type SkillDoc struct {
	Name         string
	Description  string
	Content      string
	Assets       []SkillAsset
	CanonicalDir string
	Origin       string
	SourcePath   string // repo-relative folder of a repository's own skill (OriginLocal)
}

// AgentDoc represents one canonical portable subagent definition in the IR bundle.
type AgentDoc struct {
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
	Origin      string
	SourcePath  string // repo-relative file of a repository's own agent (OriginLocal)
}

// IncludedInstruction represents a read-only repository instruction file included at sync time.
type IncludedInstruction struct {
	RelPath string
	Content string
}

// IRBundle is the compiled vendor-neutral intermediate representation projected by adapters.
// UserMCPs and RepoMCPs MUST exclude disabled (Enabled: false) MCPs so adapters and syncer
// prune disabled servers uniformly. Skills/Agents are machine-global; RepoSkills/RepoAgents are repo-scoped.
type IRBundle struct {
	Opskit              formats.OpskitConfig
	Profile             formats.ProfileConfig
	MachineRules        []RuleDoc
	Rules               []RuleDoc
	IncludeInstructions []IncludedInstruction
	Skills              []SkillDoc
	RepoSkills          []SkillDoc
	Agents              []AgentDoc
	RepoAgents          []AgentDoc
	UserMCPs            map[string]formats.MCPServerSpec
	RepoMCPs            map[string]formats.MCPServerSpec
	// RepoMCPOrigins maps each RepoMCPs name to its Origin; a name absent here is private.
	RepoMCPOrigins map[string]string
}

// Target describes the repo and machine roots an adapter operates against.
type Target struct {
	RepoRoot            string
	HomeDir             string
	Paths               paths.Resolver
	ScopeFilter         Scope               // optional: empty means both repo and machine
	PreviousManagedKeys map[string][]string // optional: "scope|lockKey" -> previously synced managed keys
}

// PreviousKeysLockKey returns the canonical lookup key used in Target.PreviousManagedKeys.
func PreviousKeysLockKey(scope Scope, lockKey string) string {
	return string(scope) + "|" + paths.NormalizeLockKey(lockKey)
}

// PreviousKeys returns a copy of any previously synced managed keys recorded for scope and lockKey.
func (t Target) PreviousKeys(scope Scope, lockKey string) []string {
	if len(t.PreviousManagedKeys) == 0 {
		return nil
	}
	raw := t.PreviousManagedKeys[PreviousKeysLockKey(scope, lockKey)]
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, len(raw))
	copy(out, raw)
	return out
}

// StaleKeys returns sorted keys previously recorded for scope and lockKey that are absent from desired.
func (t Target) StaleKeys(scope Scope, lockKey string, desired []string) []string {
	prev := t.PreviousKeys(scope, lockKey)
	if len(prev) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(desired))
	for _, k := range desired {
		want[k] = struct{}{}
	}
	seen := make(map[string]struct{}, len(prev))
	var stale []string
	for _, k := range prev {
		if _, ok := want[k]; ok {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		stale = append(stale, k)
	}
	slices.Sort(stale)
	return stale
}

// PlannedChange represents one idempotent, CAS-protected atomic write, no-op check, or prune operation.
type PlannedChange struct {
	Scope          Scope
	Mode           ChangeMode
	Path           string
	LockKey        string
	Adapter        string
	ManagedKeys    []string
	ExpectedSHA256 string // current on-disk whole-file LF SHA-256 at Plan time for CAS check
	CurrentDigest  string // current on-disk kit-owned digest ("" if missing; file SHA-256 for ModeFile, canonical subtree SHA-256 for ModeSubtree)
	NewContent     []byte // nil when Delete==true or NoOp==true
	NewDigest      string // desired canonical SHA-256 stored in kit.lock (subtree or file LF digest)
	Perm           os.FileMode
	Backup         bool
	BackupDir      string // optional centralized backup directory (<data-dir>/backups)
	Delete         bool
	PruneDirRoot   string // optional: after Delete, remove empty parent directories strictly inside this root
	NoOp           bool   // true when CurrentDigest == NewDigest and disk bytes need no rewrite
}

// PruneTarget identifies one previously synced lock entry to remove from disk or shared config.
type PruneTarget struct {
	Scope       Scope
	LockKey     string
	Mode        ChangeMode
	ManagedKeys []string
}

// MCPSurface describes one config file holding MCP server entries for a harness.
type MCPSurface struct {
	Scope              Scope
	Path               string
	LockKey            string
	Format             string     // "json" | "jsonc" | "toml" | "yaml"
	SectionPath        []string   // e.g. ["mcpServers"], ["mcp","servers"], ["mcp_servers"]
	LegacySectionPaths [][]string // optional fallback section paths inspected/stripped (e.g. OpenCode ["mcp"])
	SkipContainerKeys  []string   // optional keys skipped on fallback paths (e.g. ["servers"] on OpenCode ["mcp"])
	ProjectMapKey      string     // optional: e.g. "projects" on ~/.claude.json for per-project mcpServers
	InspectOnly        bool       // true for inspect/adopt-only surfaces never written by Plan/Prune
	Perm               os.FileMode
}

// HookSurface describes one config file holding lifecycle hook registrations for a harness.
type HookSurface struct {
	Scope       Scope
	Path        string
	LockKey     string
	Kind        string   // "claude_json" | "gemini_json" | "antigravity_json" | "codex_toml" | "kimi_toml"
	SectionPath []string // e.g. ["hooks"] or ["opskit-guardrails"]
	Events      []string
	InspectOnly bool // true for inspect/adopt-only surfaces never written by Plan/Prune or HooksWiringCheck
	Perm        os.FileMode
}

// SkillSurface describes one directory holding SKILL.md subdirectories for a harness.
type SkillSurface struct {
	Scope       Scope
	Dir         string
	LockPrefix  string
	InspectOnly bool // true for inspect/adopt-only surfaces never written by Plan/Prune
}

// AgentSurface describes one directory holding projected subagent files for a harness
// (and an optional plugin manifest file for plugin-bundle harnesses such as Antigravity).
type AgentSurface struct {
	Scope           Scope
	Dir             string
	LockPrefix      string
	Ext             string // e.g. ".md" or ".toml"
	ManifestPath    string // optional plugin manifest path (e.g. ".agents/plugins/opskit-agents/plugin.json")
	ManifestLockKey string // optional lock key corresponding to ManifestPath
	InspectOnly     bool   // true for inspect/adopt-only surfaces never written by Plan/Prune
}

// InstructionSurface describes one rule/instruction markdown file projected by a harness.
type InstructionSurface struct {
	Scope       Scope
	Path        string
	LockKey     string
	MarkerStyle string // "html" (<!-- opskit:begin -->) or "file"
}

// HarnessSurfaces declares all canonical on-disk surfaces managed or inspected for a harness.
type HarnessSurfaces struct {
	Instructions []InstructionSurface
	Hooks        []HookSurface
	MCPs         []MCPSurface
	Skills       []SkillSurface
	Agents       []AgentSurface
}

// HarnessAdapter projects the neutral IRBundle onto one concrete coding harness.
type HarnessAdapter interface {
	Name() string
	Detect(ctx context.Context, target Target) DetectResult
	Capabilities() Capabilities
	Surfaces(target Target) HarnessSurfaces
	Plan(ctx context.Context, bundle IRBundle, target Target) ([]PlannedChange, error)
	Apply(ctx context.Context, change PlannedChange) error
	Prune(ctx context.Context, targets []PruneTarget, target Target) ([]PlannedChange, error)
}
