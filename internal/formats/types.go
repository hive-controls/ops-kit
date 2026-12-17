// Package formats defines Go types, embedded JSON Schema validators, canonical hashing,
// and comment-preserving surgical config patchers for JSON, JSONC, YAML, and TOML.
package formats

// OpskitConfig represents repository-level .opskit.yaml.
type OpskitConfig struct {
	Schema              string                   `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version             int                      `json:"version" yaml:"version"`
	Profile             string                   `json:"profile" yaml:"profile"`
	PublicRepo          bool                     `json:"public_repo,omitempty" yaml:"public_repo,omitempty"`
	Projection          string                   `json:"projection,omitempty" yaml:"projection,omitempty"`
	TrackLocalAuthored  bool                     `json:"track_local_authored,omitempty" yaml:"track_local_authored,omitempty"`
	PreservePaths       []string                 `json:"preserve_paths,omitempty" yaml:"preserve_paths,omitempty"`
	IncludeInstructions []string                 `json:"include_instructions,omitempty" yaml:"include_instructions,omitempty"`
	Packs               []string                 `json:"packs,omitempty" yaml:"packs,omitempty"`
	Policy              *PolicyConfig            `json:"policy,omitempty" yaml:"policy,omitempty"`
	Docs                *DocsConfig              `json:"docs,omitempty" yaml:"docs,omitempty"`
	MCPs                map[string]MCPServerSpec `json:"mcps,omitempty" yaml:"mcps,omitempty"`
	LifecycleHooks      *LifecycleHooksConfig    `json:"lifecycle_hooks,omitempty" yaml:"lifecycle_hooks,omitempty"`
}

// LifecycleHooksConfig declares repo-level lifecycle hooks projected through opskit hook.
type LifecycleHooksConfig struct {
	SessionStart []LifecycleHookSpec `json:"session_start,omitempty" yaml:"session_start,omitempty"`
	PreToolUse   []LifecycleHookSpec `json:"pre_tool_use,omitempty" yaml:"pre_tool_use,omitempty"`
	PostToolUse  []LifecycleHookSpec `json:"post_tool_use,omitempty" yaml:"post_tool_use,omitempty"`
	Stop         []LifecycleHookSpec `json:"stop,omitempty" yaml:"stop,omitempty"`
}

// LifecycleHookSpec declares one argv-only lifecycle hook with bounded timeout and failure mode.
type LifecycleHookSpec struct {
	Name           string   `json:"name" yaml:"name"`
	Argv           []string `json:"argv" yaml:"argv"`
	Matcher        string   `json:"matcher,omitempty" yaml:"matcher,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
	OnFailure      string   `json:"on_failure,omitempty" yaml:"on_failure,omitempty"`
}

// DocsConfig configures optional repository documentation linting and llms.txt generation.
type DocsConfig struct {
	Layout       string   `json:"layout,omitempty" yaml:"layout,omitempty"`
	WikiLint     *bool    `json:"wiki_lint,omitempty" yaml:"wiki_lint,omitempty"`
	LLMsTxt      *bool    `json:"llms_txt,omitempty" yaml:"llms_txt,omitempty"`
	Roots        []string `json:"roots,omitempty" yaml:"roots,omitempty"`
	BaselineFile string   `json:"baseline_file,omitempty" yaml:"baseline_file,omitempty"`
}

// PreCommitCommandSpec declares one strict argv command executed by git-gate hooks.
type PreCommitCommandSpec struct {
	Name           string   `json:"name" yaml:"name"`
	Argv           []string `json:"argv" yaml:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
}

// PolicyConfig holds optional repository policy overrides in .opskit.yaml.
type PolicyConfig struct {
	ProtectedBranches      []string               `json:"protected_branches,omitempty" yaml:"protected_branches,omitempty"`
	AllowDirectMain        bool                   `json:"allow_direct_main,omitempty" yaml:"allow_direct_main,omitempty"`
	BlockCommitOnProtected bool                   `json:"block_commit_on_protected,omitempty" yaml:"block_commit_on_protected,omitempty"`
	StrictDoctor           bool                   `json:"strict_doctor,omitempty" yaml:"strict_doctor,omitempty"`
	RTKRewrite             *bool                  `json:"rtk_rewrite,omitempty" yaml:"rtk_rewrite,omitempty"`
	GitGate                *bool                  `json:"git_gate,omitempty" yaml:"git_gate,omitempty"`
	PreCommitCommands      []PreCommitCommandSpec `json:"pre_commit_commands,omitempty" yaml:"pre_commit_commands,omitempty"`
	PrePushCommands        []PreCommitCommandSpec `json:"pre_push_commands,omitempty" yaml:"pre_push_commands,omitempty"`
	ExtraSecretPaths       []string               `json:"extra_secret_paths,omitempty" yaml:"extra_secret_paths,omitempty"`
	DenylistIgnore         []string               `json:"denylist_ignore,omitempty" yaml:"denylist_ignore,omitempty"`
	AllowAIAttribution     bool                   `json:"allow_ai_attribution,omitempty" yaml:"allow_ai_attribution,omitempty"`
	DisabledRules          []string               `json:"disabled_rules,omitempty" yaml:"disabled_rules,omitempty"`
}

// MCPServerSpec describes one MCP server entry using secret references only (never plaintext).
type MCPServerSpec struct {
	Command string            `json:"command,omitempty" yaml:"command,omitempty"`
	Args    []string          `json:"args,omitempty" yaml:"args,omitempty"`
	EnvRefs map[string]string `json:"env_refs,omitempty" yaml:"env_refs,omitempty"`
	URL     string            `json:"url,omitempty" yaml:"url,omitempty"`
	Enabled *bool             `json:"enabled,omitempty" yaml:"enabled,omitempty"`
}

// EquipConfig represents machine-global equip.yaml (secret references and provider bindings).
type EquipConfig struct {
	Schema    string            `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version   int               `json:"version" yaml:"version"`
	Secrets   map[string]string `json:"secrets,omitempty" yaml:"secrets,omitempty"`
	Providers map[string]string `json:"providers,omitempty" yaml:"providers,omitempty"`
}

// ProfileConfig represents machine-global profile.yaml.
type ProfileConfig struct {
	Schema             string                   `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version            int                      `json:"version" yaml:"version"`
	DefaultProfile     string                   `json:"default_profile,omitempty" yaml:"default_profile,omitempty"`
	CockpitURL         string                   `json:"cockpit_url,omitempty" yaml:"cockpit_url,omitempty"`
	Cockpit            *CockpitConfig           `json:"cockpit,omitempty" yaml:"cockpit,omitempty"`
	Daemon             *DaemonConfig            `json:"daemon,omitempty" yaml:"daemon,omitempty"`
	Hooks              *HooksConfig             `json:"hooks,omitempty" yaml:"hooks,omitempty"`
	PrivateTermsFile   string                   `json:"private_terms_file,omitempty" yaml:"private_terms_file,omitempty"`
	Packs              []string                 `json:"packs,omitempty" yaml:"packs,omitempty"`
	Overlays           []OverlaySpec            `json:"overlays,omitempty" yaml:"overlays,omitempty"`
	DisabledCoreRules  []string                 `json:"disabled_core_rules,omitempty" yaml:"disabled_core_rules,omitempty"`
	DisabledCoreSkills []string                 `json:"disabled_core_skills,omitempty" yaml:"disabled_core_skills,omitempty"`
	PreservePaths      []string                 `json:"preserve_paths,omitempty" yaml:"preserve_paths,omitempty"`
	ExternalSkills     []ExternalSkillSpec      `json:"external_skills,omitempty" yaml:"external_skills,omitempty"`
	Harnesses          map[string]HarnessPref   `json:"harnesses,omitempty" yaml:"harnesses,omitempty"`
	MCPs               map[string]MCPServerSpec `json:"mcps,omitempty" yaml:"mcps,omitempty"`
}

// OverlaySpec declares a private or shared local overlay directory/repo merged into ops-kit compilation.
type OverlaySpec struct {
	Name              string `json:"name" yaml:"name"`
	Path              string `json:"path" yaml:"path"`
	Enabled           *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	TrustedAdoptRules bool   `json:"trusted_adopt_rules,omitempty" yaml:"trusted_adopt_rules,omitempty"`
}

// AdoptRulesManifest describes declarative cleanup/deprecation hints from <overlay>/adopt-rules/*.yaml.
type AdoptRulesManifest struct {
	Schema          string                  `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version         int                     `json:"version" yaml:"version"`
	Name            string                  `json:"name,omitempty" yaml:"name,omitempty"`
	Description     string                  `json:"description,omitempty" yaml:"description,omitempty"`
	PreserveMarkers []string                `json:"preserve_markers,omitempty" yaml:"preserve_markers,omitempty"`
	Paths           []AdoptRulePath         `json:"paths,omitempty" yaml:"paths,omitempty"`
	ClaudePlugins   []AdoptRuleClaudePlugin `json:"claude_plugins,omitempty" yaml:"claude_plugins,omitempty"`
	MCPServers      []AdoptRuleMCPServer    `json:"mcp_servers,omitempty" yaml:"mcp_servers,omitempty"`
	HookSubstrings  []AdoptRuleHookSubstr   `json:"hook_substrings,omitempty" yaml:"hook_substrings,omitempty"`
	GitignoreLines  []AdoptRuleGitignore    `json:"gitignore_lines,omitempty" yaml:"gitignore_lines,omitempty"`
}

type AdoptRulePath struct {
	Path            string   `json:"path" yaml:"path"`
	Scope           string   `json:"scope" yaml:"scope"`
	Reason          string   `json:"reason" yaml:"reason"`
	ReplacementPack string   `json:"replacement_pack,omitempty" yaml:"replacement_pack,omitempty"`
	ReplacementHint string   `json:"replacement_hint,omitempty" yaml:"replacement_hint,omitempty"`
	DefaultAction   string   `json:"default_action,omitempty" yaml:"default_action,omitempty"`
	PreserveMarkers []string `json:"preserve_markers,omitempty" yaml:"preserve_markers,omitempty"`
	StockMarkers    []string `json:"stock_markers,omitempty" yaml:"stock_markers,omitempty"`
	StockSHA256     []string `json:"stock_sha256,omitempty" yaml:"stock_sha256,omitempty"`
}

type AdoptRuleClaudePlugin struct {
	ID              string `json:"id" yaml:"id"`
	Marketplace     string `json:"marketplace,omitempty" yaml:"marketplace,omitempty"`
	Reason          string `json:"reason" yaml:"reason"`
	ReplacementHint string `json:"replacement_hint,omitempty" yaml:"replacement_hint,omitempty"`
	DefaultAction   string `json:"default_action,omitempty" yaml:"default_action,omitempty"`
}

type AdoptRuleMCPServer struct {
	Name            string `json:"name" yaml:"name"`
	Reason          string `json:"reason" yaml:"reason"`
	ReplacementHint string `json:"replacement_hint,omitempty" yaml:"replacement_hint,omitempty"`
	DefaultAction   string `json:"default_action,omitempty" yaml:"default_action,omitempty"`
}

type AdoptRuleHookSubstr struct {
	Substring       string `json:"substring" yaml:"substring"`
	Scope           string `json:"scope,omitempty" yaml:"scope,omitempty"`
	Reason          string `json:"reason" yaml:"reason"`
	ReplacementHint string `json:"replacement_hint,omitempty" yaml:"replacement_hint,omitempty"`
	DefaultAction   string `json:"default_action,omitempty" yaml:"default_action,omitempty"`
}

type AdoptRuleGitignore struct {
	Line          string `json:"line" yaml:"line"`
	Reason        string `json:"reason" yaml:"reason"`
	DefaultAction string `json:"default_action,omitempty" yaml:"default_action,omitempty"`
}

// ProvidersConfig represents an overlay or machine-local providers.yaml catalog.
type ProvidersConfig struct {
	Schema    string         `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version   int            `json:"version" yaml:"version"`
	Providers []ProviderSpec `json:"providers,omitempty" yaml:"providers,omitempty"`
}

// ProviderSpec configures one LLM, media, decision, or API provider using secret references only.
type ProviderSpec struct {
	Name           string              `json:"name" yaml:"name"`
	Kind           string              `json:"kind,omitempty" yaml:"kind,omitempty"`
	Protocol       string              `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	BaseURL        string              `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	EnvVar         string              `json:"env_var,omitempty" yaml:"env_var,omitempty"`
	SecretRef      string              `json:"secret_ref,omitempty" yaml:"secret_ref,omitempty"`
	AuthHeader     string              `json:"auth_header,omitempty" yaml:"auth_header,omitempty"`
	Capabilities   []string            `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	TimeoutSeconds int                 `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
	Notes          string              `json:"notes,omitempty" yaml:"notes,omitempty"`
	Enabled        *bool               `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Models         []ProviderModelSpec `json:"models,omitempty" yaml:"models,omitempty"`
}

// ProviderModelSpec describes one model entry exposed by a ProviderSpec.
type ProviderModelSpec struct {
	ID              string   `json:"id" yaml:"id"`
	Alias           string   `json:"alias,omitempty" yaml:"alias,omitempty"`
	Tier            string   `json:"tier,omitempty" yaml:"tier,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	ContextWindow   int      `json:"context_window,omitempty" yaml:"context_window,omitempty"`
	MaxOutput       int      `json:"max_output,omitempty" yaml:"max_output,omitempty"`
	InputPricePerM  *float64 `json:"input_price_per_m,omitempty" yaml:"input_price_per_m,omitempty"`
	OutputPricePerM *float64 `json:"output_price_per_m,omitempty" yaml:"output_price_per_m,omitempty"`
	Notes           string   `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// ExternalSkillSpec declares a machine-local user-owned skill directory synced across harnesses.
type ExternalSkillSpec struct {
	Name    string `json:"name" yaml:"name"`
	Path    string `json:"path" yaml:"path"`
	Enabled *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
}

// HooksConfig configures optional opskit hook and RTK compaction behavior in profile.yaml.
type HooksConfig struct {
	Enabled        *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	RTKRewrite     *bool `json:"rtk_rewrite,omitempty" yaml:"rtk_rewrite,omitempty"`
	TimeoutSeconds int   `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
}

const (
	// DefaultHookTimeoutSeconds is the harness-side timeout written onto every projected hook when
	// profile.yaml sets no hooks.timeout_seconds.
	DefaultHookTimeoutSeconds = 10
	// MinHookTimeoutSeconds is the shortest effective hook timeout. A shorter configured value
	// (the schema allows 1 and 2) is raised to it: a hook that must answer inside a very short
	// timeout is answered too late to matter, and on harnesses where a timeout lets the call run
	// that is a silent allow.
	MinHookTimeoutSeconds = 3
)

// EffectiveTimeoutSeconds is the one accessor for the harness-side hook timeout: projection writes
// it onto every hook and the hook process derives its lifecycle budget from it. It is the
// configured value, raised to MinHookTimeoutSeconds, or DefaultHookTimeoutSeconds when unset. It is
// safe on a nil receiver.
func (h *HooksConfig) EffectiveTimeoutSeconds() int {
	if h == nil || h.TimeoutSeconds <= 0 {
		return DefaultHookTimeoutSeconds
	}
	if h.TimeoutSeconds < MinHookTimeoutSeconds {
		return MinHookTimeoutSeconds
	}
	return h.TimeoutSeconds
}

// CockpitConfig holds Cockpit fleet endpoints, identity, and secret-ref bindings.
type CockpitConfig struct {
	APIURL             string            `json:"api_url,omitempty" yaml:"api_url,omitempty"`
	IngestURL          string            `json:"ingest_url,omitempty" yaml:"ingest_url,omitempty"`
	StreamURL          string            `json:"stream_url,omitempty" yaml:"stream_url,omitempty"`
	MachineID          string            `json:"machine_id,omitempty" yaml:"machine_id,omitempty"`
	Label              string            `json:"label,omitempty" yaml:"label,omitempty"`
	FleetSearchDefault bool              `json:"fleet_search_default,omitempty" yaml:"fleet_search_default,omitempty"`
	ReadTokenRef       string            `json:"read_token_ref,omitempty" yaml:"read_token_ref,omitempty"`
	IngestTokenRef     string            `json:"ingest_token_ref,omitempty" yaml:"ingest_token_ref,omitempty"`
	AdminTokenRef      string            `json:"admin_token_ref,omitempty" yaml:"admin_token_ref,omitempty"`
	Repos              map[string]string `json:"repos,omitempty" yaml:"repos,omitempty"`
}

// DaemonConfig configures optional opskit daemon tuning in profile.yaml.
type DaemonConfig struct {
	PollSeconds          int   `json:"poll_seconds,omitempty" yaml:"poll_seconds,omitempty"`
	MaxParallelTurns     int   `json:"max_parallel_turns,omitempty" yaml:"max_parallel_turns,omitempty"`
	TurnTimeoutSeconds   int   `json:"turn_timeout_seconds,omitempty" yaml:"turn_timeout_seconds,omitempty"`
	LaunchIfDown         *bool `json:"launch_if_down,omitempty" yaml:"launch_if_down,omitempty"`
	StartSessions        *bool `json:"start_sessions,omitempty" yaml:"start_sessions,omitempty"`
	BriefingSweepMinutes int   `json:"briefing_sweep_minutes,omitempty" yaml:"briefing_sweep_minutes,omitempty"`
	UpdateCheck          *bool `json:"update_check,omitempty" yaml:"update_check,omitempty"`
}

// FleetConfig represents <overlay>/fleet.yaml separating join-time seed defaults
// from overlay-managed live contributions.
type FleetConfig struct {
	Schema      string           `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version     int              `json:"version" yaml:"version"`
	Name        string           `json:"name,omitempty" yaml:"name,omitempty"`
	Description string           `json:"description,omitempty" yaml:"description,omitempty"`
	Seed        *FleetSeedConfig `json:"seed,omitempty" yaml:"seed,omitempty"`
	Live        *FleetLiveConfig `json:"live,omitempty" yaml:"live,omitempty"`
}

// FleetSeedConfig declares non-destructive join-time defaults applied by opskit fleet join.
type FleetSeedConfig struct {
	MinOpskitVersion string                  `json:"min_opskit_version,omitempty" yaml:"min_opskit_version,omitempty"`
	Profile          string                  `json:"profile,omitempty" yaml:"profile,omitempty"`
	Cockpit          *FleetSeedCockpitConfig `json:"cockpit,omitempty" yaml:"cockpit,omitempty"`
	Daemon           *FleetSeedDaemonConfig  `json:"daemon,omitempty" yaml:"daemon,omitempty"`
	RequiredSecrets  []FleetRequiredSecret   `json:"required_secrets,omitempty" yaml:"required_secrets,omitempty"`
}

// FleetSeedCockpitConfig declares join-time Cockpit endpoint and secret-ref defaults in fleet.yaml.
type FleetSeedCockpitConfig struct {
	APIURL             string `json:"api_url,omitempty" yaml:"api_url,omitempty"`
	IngestURL          string `json:"ingest_url,omitempty" yaml:"ingest_url,omitempty"`
	StreamURL          string `json:"stream_url,omitempty" yaml:"stream_url,omitempty"`
	FleetSearchDefault *bool  `json:"fleet_search_default,omitempty" yaml:"fleet_search_default,omitempty"`
	ReadTokenRef       string `json:"read_token_ref,omitempty" yaml:"read_token_ref,omitempty"`
	IngestTokenRef     string `json:"ingest_token_ref,omitempty" yaml:"ingest_token_ref,omitempty"`
	AdminTokenRef      string `json:"admin_token_ref,omitempty" yaml:"admin_token_ref,omitempty"`
}

// FleetSeedDaemonConfig declares join-time daemon defaults in fleet.yaml.
type FleetSeedDaemonConfig struct {
	Enabled     *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	UpdateCheck *bool `json:"update_check,omitempty" yaml:"update_check,omitempty"`
}

// FleetRequiredSecret documents a secret key expected by a fleet overlay without storing secret values.
type FleetRequiredSecret struct {
	Key        string `json:"key" yaml:"key"`
	Hint       string `json:"hint" yaml:"hint"`
	RefExample string `json:"ref_example,omitempty" yaml:"ref_example,omitempty"`
}

// FleetLiveConfig declares overlay-managed packs and MCP servers synced on fleet join/update.
type FleetLiveConfig struct {
	Packs []string                 `json:"packs,omitempty" yaml:"packs,omitempty"`
	MCPs  map[string]MCPServerSpec `json:"mcps,omitempty" yaml:"mcps,omitempty"`
}

// RepoOverrideConfig represents <overlay>/repos/<slug>/repo.yaml for overlay-side per-repo overrides.
type RepoOverrideConfig struct {
	Schema              string                   `json:"$schema,omitempty" yaml:"$schema,omitempty"`
	Version             int                      `json:"version" yaml:"version"`
	Projection          string                   `json:"projection,omitempty" yaml:"projection,omitempty"`
	TrackLocalAuthored  *bool                    `json:"track_local_authored,omitempty" yaml:"track_local_authored,omitempty"`
	Packs               []string                 `json:"packs,omitempty" yaml:"packs,omitempty"`
	PreservePaths       []string                 `json:"preserve_paths,omitempty" yaml:"preserve_paths,omitempty"`
	IncludeInstructions []string                 `json:"include_instructions,omitempty" yaml:"include_instructions,omitempty"`
	MCPs                map[string]MCPServerSpec `json:"mcps,omitempty" yaml:"mcps,omitempty"`
	LifecycleHooks      *LifecycleHooksConfig    `json:"lifecycle_hooks,omitempty" yaml:"lifecycle_hooks,omitempty"`
}

// HarnessPref configures a single harness on the machine.
type HarnessPref struct {
	Enabled    bool   `json:"enabled" yaml:"enabled"`
	ConfigPath string `json:"config_path,omitempty" yaml:"config_path,omitempty"`
}

// KitLock represents either a repo-scope or machine-scope sync ledger.
type KitLock struct {
	Schema  string                  `json:"$schema,omitempty"`
	Version int                     `json:"version"`
	Scope   string                  `json:"scope"`
	Entries map[string]KitLockEntry `json:"entries"`
}

// KitLockEntry records the last-synced canonical digest of a file or shared-config subtree.
type KitLockEntry struct {
	SHA256      string   `json:"sha256"`
	Mode        string   `json:"mode"`
	Adapter     string   `json:"adapter,omitempty"`
	ManagedKeys []string `json:"managed_keys,omitempty"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
}
