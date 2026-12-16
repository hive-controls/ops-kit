// Package adopt implements the generic, vendor-neutral adoption, consolidation,
// and reversible quarantine engine shared by `opskit adopt` CLI and Cockpit UI.
package adopt

import (
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// Scope restricts discovery and mutation strictly to repo, machine, or both.
type Scope string

const (
	ScopeRepo    Scope = "repo"
	ScopeMachine Scope = "machine"
	ScopeAll     Scope = "all"
)

// Plan matches schema/adopt-plan.schema.json (version 1).
type Plan struct {
	Schema             string               `json:"$schema,omitempty"`
	Version            int                  `json:"version"`
	Scope              string               `json:"scope"`
	RepoRoot           string               `json:"repo_root,omitempty"`
	HomeDir            string               `json:"home_dir,omitempty"`
	GeneratedAt        string               `json:"generated_at"`
	PlanSHA256         string               `json:"plan_sha256,omitempty"`
	RecommendedProfile string               `json:"recommended_profile,omitempty"`
	PublicRepo         bool                 `json:"public_repo,omitempty"`
	RecommendedPacks   []PackRecommendation `json:"recommended_packs,omitempty"`
	Items              []Item               `json:"items"`
	Warnings           []string             `json:"warnings,omitempty"`
}

// PackRecommendation pairs a suggested built-in pack with the repo files that triggered it.
type PackRecommendation struct {
	Pack     string   `json:"pack"`
	Evidence []string `json:"evidence"`
	Selected bool     `json:"selected"`
}

// Item describes one discovered file, hook, MCP server, plugin, git hook, symlink, or gitignore line.
type Item struct {
	ID                string                        `json:"id"`
	Scope             string                        `json:"scope"`    // "repo" | "machine"
	Category          string                        `json:"category"` // "hook" | "mcp" | "plugin" | "instruction" | "rule" | "skill" | "agent" | "symlink" | "git_hook" | "gitignore" | "legacy_path"
	Harness           string                        `json:"harness,omitempty"`
	Target            string                        `json:"target"`
	SubKey            string                        `json:"sub_key,omitempty"`
	MCPName           string                        `json:"mcp_name,omitempty"`
	ProjectPath       string                        `json:"project_path,omitempty"`
	HookGroup         string                        `json:"hook_group,omitempty"`
	HookEvent         string                        `json:"hook_event,omitempty"`
	HookCommand       string                        `json:"hook_command,omitempty"`
	PluginID          string                        `json:"plugin_id,omitempty"`
	Marketplace       string                        `json:"marketplace,omitempty"`
	GitignoreLine     string                        `json:"gitignore_line,omitempty"`
	SkillName         string                        `json:"skill_name,omitempty"`
	SymlinkTarget     string                        `json:"symlink_target,omitempty"`
	Severity          string                        `json:"severity"` // "conflict" | "broken" | "security" | "redundant" | "preserve" | "info"
	Source            string                        `json:"source"`   // "builtin" | "overlay:<name>"
	Evidence          string                        `json:"evidence,omitempty"`
	SHA256            string                        `json:"sha256,omitempty"`
	Bytes             int                           `json:"bytes,omitempty"`
	EstTokens         int                           `json:"est_tokens,omitempty"`
	RecommendedAction string                        `json:"recommended_action"`
	AllowedActions    []string                      `json:"allowed_actions"`
	SelectedAction    string                        `json:"selected_action"`
	ReplacementHint   string                        `json:"replacement_hint,omitempty"`
	DuplicatePaths    []string                      `json:"duplicate_paths,omitempty"`
	ReferencedBy      []string                      `json:"referenced_by,omitempty"`
	FileCount         int                           `json:"file_count,omitempty"`
	MCPSectionPath    []string                      `json:"mcp_section_path,omitempty"`
	PreCommitCommand  *formats.PreCommitCommandSpec `json:"pre_commit_command,omitempty"`
	PrePushCommand    *formats.PreCommitCommandSpec `json:"pre_push_command,omitempty"`
	IsCoreCollision   bool                          `json:"is_core_collision,omitempty"`
}

// ScanOptions configures read-only adoption discovery.
type ScanOptions struct {
	RepoRoot      string
	HomeDir       string
	Scope         Scope
	Resolver      paths.Resolver
	Adapters      []harness.HarnessAdapter
	TrustOverlays []string // optional CLI --trust-overlay overrides
}

// ApplyOptions configures transactional Stage 1 consolidation + optional Stage 2 finalization.
type ApplyOptions struct {
	ScanOptions
	DataDir            string
	DryRun             bool
	ApprovedPlan       *Plan    // optional untrusted plan JSON to re-validate against fresh local scan
	OnlyCategories     []string // optional post-scan category filter (keeps non-matching items at "keep")
	ExpectedPlanSHA256 string   // optional explicit plan_sha256 checked inside Apply (single-scan, no TOCTOU)
	RunSync            bool     // Stage 2: run syncer.Apply after Stage 1 commits
	RunGitGate         bool     // Stage 2: run gitgate.InstallWithOptions after Stage 1 commits
	TrustHooks         bool     // Record trusted-hooks.json digest when chaining pre_commit_commands
}

// ApplyReport summarizes Stage 1 and optional Stage 2 results.
type ApplyReport struct {
	DryRun       bool     `json:"dry_run"`
	PlanSHA256   string   `json:"plan_sha256,omitempty"`
	QuarantineID string   `json:"quarantine_id,omitempty"`
	ManifestPath string   `json:"manifest_path,omitempty"`
	AppliedCount int      `json:"applied_count"`
	SkippedCount int      `json:"skipped_count"`
	ActionsTaken []string `json:"actions_taken,omitempty"`
	Stage2Ran    bool     `json:"stage2_ran,omitempty"`
	Stage2Error  string   `json:"stage2_error,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
}

// QuarantineManifest records all Stage 1 reversible operations under <data-dir>/quarantine/<id>/manifest.json.
type QuarantineManifest struct {
	Version      int               `json:"version"`
	ID           string            `json:"id"`
	CreatedAt    string            `json:"created_at"`
	Status       string            `json:"status"` // "in_progress" | "committed" | "rolled_back" | "partial_failure" | "restored"
	Scope        string            `json:"scope"`
	RepoRoot     string            `json:"repo_root,omitempty"`
	HomeDir      string            `json:"home_dir,omitempty"`
	ArchiveDir   string            `json:"archive_dir"`
	ManifestPath string            `json:"manifest_path"`
	Entries      []QuarantineEntry `json:"entries"`
}

// QuarantineEntry tracks one reversible Stage 1 filesystem or config mutation.
type QuarantineEntry struct {
	ItemID          string            `json:"item_id"`
	Kind            string            `json:"kind"` // "move_file" | "move_dir" | "patch_file" | "create_file" | "unlink_symlink"
	OriginalPath    string            `json:"original_path"`
	BackupPath      string            `json:"backup_path,omitempty"`
	SymlinkTarget   string            `json:"symlink_target,omitempty"`
	PreSHA256       string            `json:"pre_sha256,omitempty"`
	PostSHA256      string            `json:"post_sha256,omitempty"`
	Mode            uint32            `json:"mode,omitempty"`
	IsDir           bool              `json:"is_dir,omitempty"`
	FileModes       map[string]uint32 `json:"file_modes,omitempty"`
	State           string            `json:"state"` // "pending" | "applied" | "rolled_back" | "rollback_failed" | "failed" | "restored"
	Error           string            `json:"error,omitempty"`
	PreserveMarkers []string          `json:"preserve_markers,omitempty"`
}

// RestoreOptions controls rollback via `opskit adopt --restore <id>`.
type RestoreOptions struct {
	DryRun bool
	Force  bool
	Paths  []string
}

// RestoreConflict records a collision or CAS/validation conflict preventing restore of an entry.
type RestoreConflict struct {
	OriginalPath string `json:"original_path"`
	Kind         string `json:"kind"`
	ItemID       string `json:"item_id,omitempty"`
	Reason       string `json:"reason"`
}

// RestoreReport summarizes what RestoreQuarantine restored or skipped.
type RestoreReport struct {
	ID            string            `json:"id"`
	DryRun        bool              `json:"dry_run"`
	RestoredCount int               `json:"restored_count"`
	RestoredPaths []string          `json:"restored_paths,omitempty"`
	Conflicts     []RestoreConflict `json:"conflicts,omitempty"`
}
