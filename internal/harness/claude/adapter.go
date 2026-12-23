// Package claude implements the HarnessAdapter for Claude Code.
package claude

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	adapterName     = "claude"
	claudePtr       = harness.ClaudeMDPointer
	overrideLockKey = "CLAUDE.local.md"
)

var _ harness.HarnessAdapter = (*Adapter)(nil)

// Adapter projects vendor-neutral rules, skills, and MCP configs onto Claude Code.
type Adapter struct {
	LookPath func(string) (string, error)
}

// New constructs a Claude Code HarnessAdapter with default binary lookup.
func New() *Adapter {
	return &Adapter{LookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares native mechanisms supported by Claude Code.
func (a *Adapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{
		Rules:    true,
		Skills:   true,
		Agents:   true,
		MCP:      true,
		Hooks:    true,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
}

// Surfaces declares all canonical repo and machine paths owned or inspected for Claude Code.
func (a *Adapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		s.Instructions = append(s.Instructions,
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, "AGENTS.md"), LockKey: "AGENTS.md", MarkerStyle: "html"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, "CLAUDE.md"), LockKey: "CLAUDE.md", MarkerStyle: "file"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, overrideLockKey), LockKey: overrideLockKey, MarkerStyle: "file"},
		)
		s.MCPs = append(s.MCPs, harness.MCPSurface{
			Scope:       harness.ScopeRepo,
			Path:        filepath.Join(target.RepoRoot, ".mcp.json"),
			LockKey:     ".mcp.json",
			Format:      "json",
			SectionPath: []string{"mcpServers"},
			Perm:        0o644,
		})
		s.Hooks = append(s.Hooks,
			harness.HookSurface{
				Scope:       harness.ScopeRepo,
				Path:        filepath.Join(target.RepoRoot, ".claude", "settings.json"),
				LockKey:     ".claude/settings.json",
				Kind:        "claude_json",
				SectionPath: []string{"hooks"},
				Events:      []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"},
				Perm:        0o644,
			},
			harness.HookSurface{
				Scope:       harness.ScopeRepo,
				Path:        filepath.Join(target.RepoRoot, ".claude", "settings.local.json"),
				LockKey:     ".claude/settings.local.json",
				Kind:        "claude_json",
				SectionPath: []string{"hooks"},
				Events:      []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"},
				InspectOnly: true,
				Perm:        0o600,
			},
		)
		s.Skills = append(s.Skills, harness.SkillSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".claude", "skills"),
			LockPrefix: ".claude/skills/",
		})
		s.Agents = append(s.Agents, harness.AgentSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".claude", "agents"),
			LockPrefix: ".claude/agents/",
			Ext:        ".md",
		})
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:         harness.ScopeMachine,
				Path:          filepath.Join(home, ".claude.json"),
				LockKey:       "~/.claude.json",
				Format:        "json",
				SectionPath:   []string{"mcpServers"},
				ProjectMapKey: "projects",
				Perm:          0o600,
			})
			s.Hooks = append(s.Hooks, harness.HookSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".claude", "settings.json"),
				LockKey:     "~/.claude/settings.json",
				Kind:        "claude_json",
				SectionPath: []string{"hooks"},
				Events:      []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"},
				Perm:        0o600,
			})
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".claude", "skills"),
				LockPrefix: "~/.claude/skills/",
			})
			s.Agents = append(s.Agents, harness.AgentSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".claude", "agents"),
				LockPrefix: "~/.claude/agents/",
				Ext:        ".md",
			})
		}
	}
	return s
}

// Detect probes for the claude binary, ~/.claude directory, or ~/.claude.json config.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	var res harness.DetectResult

	lookPath := a.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if bin, err := lookPath("claude"); err == nil && strings.TrimSpace(bin) != "" {
		res.BinaryPath = bin
		res.Installed = true
	}

	home, err := harness.ResolveHome(target)
	if err == nil {
		claudeJSON := filepath.Join(home, ".claude.json")
		claudeDir := filepath.Join(home, ".claude")
		if isRegularFile(claudeJSON) {
			res.ConfigPath = claudeJSON
			res.Installed = true
		} else if isDir(claudeDir) {
			res.ConfigPath = claudeDir
			res.Installed = true
		}
	}

	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "detected claude binary and config"
	case res.BinaryPath != "":
		res.Reason = "detected claude binary on PATH"
	case res.ConfigPath != "":
		res.Reason = "detected existing Claude Code config"
	default:
		res.Reason = "claude binary and ~/.claude config not found"
	}
	return res
}

// Plan computes idempotent, CAS-protected changes for repo and machine targets.
func (a *Adapter) Plan(ctx context.Context, bundle harness.IRBundle, target harness.Target) ([]harness.PlannedChange, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	includeRepo, includeMachine, err := harness.ResolveScopes(adapterName, target.ScopeFilter)
	if err != nil {
		return nil, err
	}

	var changes []harness.PlannedChange

	if includeRepo {
		if strings.TrimSpace(target.RepoRoot) == "" {
			if target.ScopeFilter == harness.ScopeRepo {
				return nil, fmt.Errorf("claude plan: repo root is required for repo scope")
			}
		} else {
			if ch, ok, err := harness.PlanRepoRules(adapterName, bundle, target.RepoRoot, overrideLockKey); err != nil {
				return nil, err
			} else if ok {
				changes = append(changes, ch)

				if !harness.UsePublicOverrideRules(bundle) {
					ptrCh, err := harness.PlanFile(
						adapterName,
						harness.ScopeRepo,
						filepath.Join(target.RepoRoot, "CLAUDE.md"),
						"CLAUDE.md",
						[]byte(claudePtr),
						0o644,
					)
					if err != nil {
						return nil, err
					}
					changes = append(changes, ptrCh)
				}
			}

			repoOwned, repoKeys, err := projectMCPs(bundle.RepoMCPs)
			if err != nil {
				return nil, err
			}
			if len(repoOwned) > 0 {
				ch, err := planMCPSubtree(
					harness.ScopeRepo,
					filepath.Join(target.RepoRoot, ".mcp.json"),
					".mcp.json",
					repoOwned,
					repoKeys,
					target.StaleKeys(harness.ScopeRepo, ".mcp.json", repoKeys),
					0o644,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, ch)
			}

			if len(bundle.RepoSkills) > 0 {
				skillChanges, err := harness.PlanSkillTree(
					adapterName,
					harness.ScopeRepo,
					filepath.Join(target.RepoRoot, ".claude", "skills"),
					".claude/skills/",
					bundle.RepoSkills,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, skillChanges...)
			}

			if len(bundle.RepoAgents) > 0 {
				agentChanges, err := harness.PlanAgentTree(
					adapterName,
					harness.ScopeRepo,
					filepath.Join(target.RepoRoot, ".claude", "agents"),
					".claude/agents/",
					".md",
					bundle.RepoAgents,
					renderClaudeAgent,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, agentChanges...)
			}
		}
	}

	if includeMachine {
		home, err := harness.ResolveHome(target)
		if err != nil {
			return nil, err
		}

		userOwned, userKeys, err := projectMCPs(bundle.UserMCPs)
		if err != nil {
			return nil, err
		}
		if len(userOwned) > 0 {
			ch, err := planMCPSubtree(
				harness.ScopeMachine,
				filepath.Join(home, ".claude.json"),
				"~/.claude.json",
				userOwned,
				userKeys,
				target.StaleKeys(harness.ScopeMachine, "~/.claude.json", userKeys),
				0o600,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}

		// With hooks disabled nothing is planned for settings.json: its ledger entry is then no longer
		// emitted, and the engine prunes opskit's entries through Prune like any other stale target.
		if hookOwned := projectClaudeHooks(bundle); hookOwned != nil {
			if hookCh, ok, err := harness.PlanHookEventsSubtree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".claude", "settings.json"),
				"~/.claude/settings.json",
				hookOwned,
				claudeHookEvents,
				0o600,
			); err != nil {
				return nil, err
			} else if ok {
				changes = append(changes, hookCh)
			}
		}

		if len(bundle.Skills) > 0 {
			skillChanges, err := harness.PlanSkillTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".claude", "skills"),
				"~/.claude/skills/",
				bundle.Skills,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, skillChanges...)
		}

		if len(bundle.Agents) > 0 {
			agentChanges, err := harness.PlanAgentTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".claude", "agents"),
				"~/.claude/agents/",
				".md",
				bundle.Agents,
				renderClaudeAgent,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, agentChanges...)
		}
	}

	return changes, nil
}

// Apply executes a single PlannedChange atomically with CAS enforcement.
func (a *Adapter) Apply(ctx context.Context, change harness.PlannedChange) error {
	return harness.ApplyChange(ctx, change)
}

// Prune plans removal of previously synced files or kit-owned MCP subtrees.
func (a *Adapter) Prune(ctx context.Context, targets []harness.PruneTarget, target harness.Target) ([]harness.PlannedChange, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if _, _, err := harness.ResolveScopes(adapterName, target.ScopeFilter); err != nil {
		return nil, err
	}

	var home string
	var homeErr error
	homeLoaded := false
	getHome := func() (string, error) {
		if !homeLoaded {
			home, homeErr = harness.ResolveHome(target)
			homeLoaded = true
		}
		return home, homeErr
	}

	var changes []harness.PlannedChange
	for _, pt := range targets {
		if target.ScopeFilter != "" && pt.Scope != target.ScopeFilter {
			continue
		}
		key := paths.NormalizeLockKey(pt.LockKey)

		switch pt.Scope {
		case harness.ScopeRepo:
			if strings.TrimSpace(target.RepoRoot) == "" {
				continue
			}
			switch key {
			case "AGENTS.md", overrideLockKey:
				ptNorm := pt
				ptNorm.LockKey = key
				ch, ok, err := harness.PlanPruneRepoRules(adapterName, ptNorm, target.RepoRoot, overrideLockKey)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
			case "CLAUDE.md":
				if pt.Mode != harness.ModeFile {
					continue
				}
				ch, ok, err := harness.PlanPruneFile(adapterName, pt.Scope, filepath.Join(target.RepoRoot, key), pt.LockKey)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
			case ".mcp.json":
				if pt.Mode != harness.ModeSubtree {
					continue
				}
				ch, ok, err := planPruneMCPSubtree(pt.Scope, filepath.Join(target.RepoRoot, ".mcp.json"), pt.LockKey, pt.ManagedKeys, 0o644)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
			default:
				if ch, found, err := harness.PlanPruneAgentFile(
					adapterName,
					pt.Scope,
					pt,
					filepath.Join(target.RepoRoot, ".claude", "agents"),
					".claude/agents/",
					".md",
				); err != nil {
					return nil, err
				} else if found {
					changes = append(changes, ch)
					continue
				}
				ch, found, err := harness.PlanPruneSkillFile(
					adapterName,
					pt.Scope,
					pt,
					filepath.Join(target.RepoRoot, ".claude", "skills"),
					".claude/skills/",
				)
				if err != nil {
					return nil, err
				}
				if found {
					changes = append(changes, ch)
				}
			}

		case harness.ScopeMachine:
			h, err := getHome()
			if err != nil {
				return nil, err
			}
			if key == "~/.claude.json" {
				if pt.Mode != harness.ModeSubtree {
					continue
				}
				ch, ok, err := planPruneMCPSubtree(pt.Scope, filepath.Join(h, ".claude.json"), pt.LockKey, pt.ManagedKeys, 0o600)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
				continue
			}
			if key == "~/.claude/settings.json" {
				if pt.Mode != harness.ModeSubtree {
					continue
				}
				ch, ok, err := harness.PlanHookEventsSubtree(
					adapterName,
					pt.Scope,
					filepath.Join(h, ".claude", "settings.json"),
					pt.LockKey,
					nil,
					claudeHookEvents,
					0o600,
				)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
				continue
			}
			if ch, found, err := harness.PlanPruneAgentFile(
				adapterName,
				pt.Scope,
				pt,
				filepath.Join(h, ".claude", "agents"),
				"~/.claude/agents/",
				".md",
			); err != nil {
				return nil, err
			} else if found {
				changes = append(changes, ch)
				continue
			}
			ch, found, err := harness.PlanPruneSkillFile(
				adapterName,
				pt.Scope,
				pt,
				filepath.Join(h, ".claude", "skills"),
				"~/.claude/skills/",
			)
			if err != nil {
				return nil, err
			}
			if found {
				changes = append(changes, ch)
			}
		}
	}
	return changes, nil
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func projectMCPs(specs map[string]formats.MCPServerSpec) (map[string]any, []string, error) {
	active := harness.ActiveMCPs(specs)
	if len(active) == 0 {
		return nil, nil, nil
	}
	names := make([]string, 0, len(active))
	for name := range active {
		names = append(names, name)
	}
	sort.Strings(names)

	owned := make(map[string]any, len(names))
	for _, name := range names {
		entry, err := projectMCPEntry(name, active[name])
		if err != nil {
			return nil, nil, err
		}
		owned[name] = entry
	}
	return owned, names, nil
}

func projectMCPEntry(name string, spec formats.MCPServerSpec) (map[string]any, error) {
	if err := harness.ValidateURLMCPNoEnvRefs(adapterName, name, spec); err != nil {
		return nil, err
	}
	if spec.Command != "" {
		cmd, args := harness.WrapExecEnv(spec.Command, spec.Args, spec.EnvRefs)
		entry := map[string]any{"command": cmd}
		if len(args) > 0 {
			entry["args"] = args
		}
		return entry, nil
	}

	if spec.URL != "" {
		return map[string]any{"url": spec.URL}, nil
	}

	return nil, fmt.Errorf("claude: mcp %q must declare command or url", name)
}

func planMCPSubtree(scope harness.Scope, path, lockKey string, owned map[string]any, managedKeys, staleKeys []string, perm os.FileMode) (harness.PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	digestKeys := make([]string, 0, len(managedKeys)+len(staleKeys))
	digestKeys = append(digestKeys, managedKeys...)
	digestKeys = append(digestKeys, staleKeys...)
	currentDigest := harness.JSONSubtreeDigest(snap.Bytes, []string{"mcpServers"}, digestKeys)
	newDigest, err := formats.CanonicalHash(owned)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	noOp := snap.Exists && currentDigest == newDigest

	var updated []byte
	if !noOp {
		updated, err = formats.PatchJSON(snap.Bytes, []string{"mcpServers"}, owned, staleKeys)
		if err != nil {
			return harness.PlannedChange{}, fmt.Errorf("patch %s: %w", path, err)
		}
	}

	return harness.PlannedChange{
		Scope:          scope,
		Mode:           harness.ModeSubtree,
		Path:           path,
		LockKey:        lockKey,
		Adapter:        adapterName,
		ManagedKeys:    managedKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		NewDigest:      newDigest,
		Perm:           perm,
		Backup:         true,
		NoOp:           noOp,
	}, nil
}

func planPruneMCPSubtree(scope harness.Scope, path, lockKey string, managedKeys []string, perm os.FileMode) (harness.PlannedChange, bool, error) {
	if len(managedKeys) == 0 {
		return harness.PlannedChange{}, false, nil
	}
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return harness.PlannedChange{}, false, err
	}
	if !snap.Exists || len(strings.TrimSpace(string(snap.Bytes))) == 0 {
		return harness.PlannedChange{}, false, nil
	}

	doc, err := harness.DecodeJSONObject(snap.Bytes)
	if err != nil {
		return harness.PlannedChange{}, false, fmt.Errorf("parse %s: %w", path, err)
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok {
		return harness.PlannedChange{}, false, nil
	}
	hasAny := false
	for _, k := range managedKeys {
		if _, exists := servers[k]; exists {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return harness.PlannedChange{}, false, nil
	}

	keysCopy := make([]string, len(managedKeys))
	copy(keysCopy, managedKeys)
	sort.Strings(keysCopy)

	currentDigest := harness.JSONSubtreeDigest(snap.Bytes, []string{"mcpServers"}, keysCopy)
	updated, err := formats.PatchJSON(snap.Bytes, []string{"mcpServers"}, nil, keysCopy)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return harness.PlannedChange{}, false, err
		}
		return harness.PlannedChange{}, false, fmt.Errorf("prune %s: %w", path, err)
	}

	return harness.PlannedChange{
		Scope:          scope,
		Mode:           harness.ModeSubtree,
		Path:           path,
		LockKey:        lockKey,
		Adapter:        adapterName,
		ManagedKeys:    keysCopy,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		Perm:           perm,
		Backup:         true,
	}, true, nil
}

var claudeHookEvents = []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"}

// claudeHookFloor is the one description of Claude Code's policy floor: the projected matcher and
// `opskit doctor` both read it. Claude Code runs a PreToolUse command hook that times out, crashes
// or cannot start as "continue" unless the hook carries "onFailure": "block" (vendor hooks
// reference, ADR-0009 C15), so the projection writes it on opskit's PreToolUse hook only.
// Its PowerShell tool is hooked and its text read as PowerShell (internal/hookrt's dialect table).
var claudeHookFloor = harness.HookFloor{
	Tools: []harness.ToolFloor{
		{Tool: "Bash", Hooked: true},
		{Tool: "PowerShell", Hooked: true},
		{Tool: "Read", Hooked: true},
		{Tool: "Edit", Hooked: true},
		{Tool: "Write", Hooked: true},
		{Tool: "MultiEdit", Hooked: true},
		{Tool: harness.AnyOtherTool, Hooked: false},
	},
	OnCrash:         harness.FailureBlocks,
	OnTimeout:       harness.FailureBlocks,
	FailClosedKey:   "onFailure",
	FailClosedValue: "block",
}

// HookFloor reports which Claude Code tools reach opskit's PreToolUse hook and what a failed hook does.
func (a *Adapter) HookFloor() harness.HookFloor { return claudeHookFloor }

var _ harness.HookFloorProvider = (*Adapter)(nil)

func projectClaudeHooks(bundle harness.IRBundle) map[string][]any {
	if !harness.HooksEnabled(bundle) {
		return nil
	}
	timeout := harness.HookTimeoutSeconds(bundle)
	matcher := claudeHookFloor.Matcher()
	command := func(event string) map[string]any {
		return map[string]any{
			"type":    "command",
			"command": "opskit hook claude " + event,
			"timeout": timeout,
		}
	}
	policyHook := command("PreToolUse")
	claudeHookFloor.MarkFailClosed(policyHook)
	return map[string][]any{
		"SessionStart": {
			map[string]any{"hooks": []any{command("SessionStart")}},
		},
		"PreToolUse": {
			map[string]any{"matcher": matcher, "hooks": []any{policyHook}},
		},
		"PostToolUse": {
			map[string]any{"matcher": matcher, "hooks": []any{command("PostToolUse")}},
		},
		"Stop": {
			map[string]any{"hooks": []any{command("Stop")}},
		},
	}
}

type claudeAgentFrontmatter struct {
	Name            string   `yaml:"name"`
	Description     string   `yaml:"description"`
	Tools           []string `yaml:"tools,omitempty"`
	DisallowedTools []string `yaml:"disallowedTools,omitempty"`
	Effort          string   `yaml:"effort,omitempty"`
	MaxTurns        int      `yaml:"maxTurns,omitempty"`
	Skills          []string `yaml:"skills,omitempty"`
}

func renderClaudeAgent(ag harness.AgentDoc) ([]byte, error) {
	fm := claudeAgentFrontmatter{
		Name:        ag.Name,
		Description: ag.Description,
		MaxTurns:    ag.MaxTurns,
		Skills:      ag.Skills,
	}
	if len(ag.Tools) > 0 {
		seen := make(map[string]bool)
		addTool := func(name string) {
			if !seen[name] {
				seen[name] = true
				fm.Tools = append(fm.Tools, name)
			}
		}
		for _, tok := range ag.Tools {
			switch tok {
			case "read":
				addTool("Read")
			case "search":
				addTool("Grep")
				addTool("Glob")
			case "edit":
				addTool("Edit")
			case "write":
				addTool("Write")
			case "shell":
				addTool("Bash")
			case "web":
				addTool("WebSearch")
				addTool("WebFetch")
			}
		}
	}
	if ag.ReadOnly {
		fm.DisallowedTools = []string{"Write", "Edit", "Bash"}
	}
	switch ag.ModelTier {
	case "low", "medium", "high":
		fm.Effort = ag.ModelTier
	case "xhigh":
		fm.Effort = "max"
	}
	return harness.RenderMarkdownFrontmatter(fm, ag.Body)
}
