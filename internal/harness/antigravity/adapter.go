// Package antigravity implements the HarnessAdapter for Antigravity.
package antigravity

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	adapterName                 = "antigravity"
	overrideLockKey             = ".agents/rules/opskit.md"
	agentsPluginDirName         = "opskit-agents"
	repoAgentManifestLockKey    = ".agents/plugins/opskit-agents/plugin.json"
	repoAgentsLockPref          = ".agents/plugins/opskit-agents/agents/"
	machineAgentManifestLockKey = "~/.gemini/config/plugins/opskit-agents/plugin.json"
	machineAgentsLockPref       = "~/.gemini/config/plugins/opskit-agents/agents/"
)

var _ harness.HarnessAdapter = (*Adapter)(nil)

// Adapter projects vendor-neutral rules, skills, and MCP configs onto Antigravity.
type Adapter struct{}

// New constructs an Antigravity HarnessAdapter.
func New() *Adapter {
	return &Adapter{}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares native mechanisms supported by Antigravity.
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

// Surfaces declares all canonical repo and machine paths owned or inspected for Antigravity.
func (a *Adapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		s.Instructions = append(s.Instructions,
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, "AGENTS.md"), LockKey: "AGENTS.md", MarkerStyle: "html"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, ".agents", "rules", "opskit.md"), LockKey: overrideLockKey, MarkerStyle: "file"},
		)
		s.Hooks = append(s.Hooks, harness.HookSurface{
			Scope:       harness.ScopeRepo,
			Path:        filepath.Join(target.RepoRoot, ".agents", "hooks.json"),
			LockKey:     ".agents/hooks.json",
			Kind:        "antigravity_json",
			SectionPath: []string{antigravityHookKey},
			Events:      []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"},
			Perm:        0o644,
		})
		s.Skills = append(s.Skills, harness.SkillSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".agents", "skills"),
			LockPrefix: ".agents/skills/",
		})
		repoPluginRoot := filepath.Join(target.RepoRoot, ".agents", "plugins", agentsPluginDirName)
		s.Agents = append(s.Agents, harness.AgentSurface{
			Scope:           harness.ScopeRepo,
			Dir:             filepath.Join(repoPluginRoot, "agents"),
			LockPrefix:      repoAgentsLockPref,
			Ext:             ".md",
			ManifestPath:    filepath.Join(repoPluginRoot, "plugin.json"),
			ManifestLockKey: repoAgentManifestLockKey,
		})
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".gemini", "config", "mcp_config.json"),
				LockKey:     "~/.gemini/config/mcp_config.json",
				Format:      "json",
				SectionPath: []string{"mcpServers"},
				Perm:        0o600,
			})
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".agents", "skills"),
				LockPrefix: "~/.agents/skills/",
			})
			machinePluginRoot := filepath.Join(home, ".gemini", "config", "plugins", agentsPluginDirName)
			s.Agents = append(s.Agents, harness.AgentSurface{
				Scope:           harness.ScopeMachine,
				Dir:             filepath.Join(machinePluginRoot, "agents"),
				LockPrefix:      machineAgentsLockPref,
				Ext:             ".md",
				ManifestPath:    filepath.Join(machinePluginRoot, "plugin.json"),
				ManifestLockKey: machineAgentManifestLockKey,
			})
		}
	}
	return s
}

// Detect probes for ~/.gemini/config or ~/.gemini/antigravity directories.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	home, err := harness.ResolveHome(target)
	if err != nil {
		return harness.DetectResult{Installed: false, Reason: err.Error()}
	}

	cfgDir := filepath.Join(home, ".gemini", "config")
	agyDir := filepath.Join(home, ".gemini", "antigravity")
	mcpCfg := filepath.Join(cfgDir, "mcp_config.json")

	hasCfgDir := isDir(cfgDir)
	hasAgyDir := isDir(agyDir)
	if !hasCfgDir && !hasAgyDir {
		return harness.DetectResult{
			Installed: false,
			Reason:    "~/.gemini/config and ~/.gemini/antigravity directories not found",
		}
	}

	cfgPath := agyDir
	if hasCfgDir {
		if isRegularFile(mcpCfg) {
			cfgPath = mcpCfg
		} else {
			cfgPath = cfgDir
		}
	}
	return harness.DetectResult{
		Installed:  true,
		ConfigPath: cfgPath,
		Reason:     "detected Antigravity configuration directory",
	}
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

	skills := harness.SortedSkills(bundle.Skills)
	for _, sk := range skills {
		if !harness.IsSafeSkillName(sk.Name) {
			return nil, fmt.Errorf("antigravity plan: invalid skill name %q", sk.Name)
		}
	}
	repoSkills := harness.SortedSkills(bundle.RepoSkills)
	for _, sk := range repoSkills {
		if !harness.IsSafeSkillName(sk.Name) {
			return nil, fmt.Errorf("antigravity plan: invalid repo skill name %q", sk.Name)
		}
	}

	var changes []harness.PlannedChange

	if includeRepo {
		if strings.TrimSpace(target.RepoRoot) == "" {
			if target.ScopeFilter == harness.ScopeRepo {
				return nil, fmt.Errorf("antigravity plan: repo root is required for repo scope")
			}
		} else {
			if ch, ok, err := harness.PlanRepoRules(adapterName, bundle, target.RepoRoot, overrideLockKey); err != nil {
				return nil, err
			} else if ok {
				changes = append(changes, ch)
			}

			if len(repoSkills) > 0 {
				skillChanges, err := harness.PlanSkillTree(
					adapterName,
					harness.ScopeRepo,
					filepath.Join(target.RepoRoot, ".agents", "skills"),
					".agents/skills/",
					repoSkills,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, skillChanges...)
			}

			if len(bundle.RepoAgents) > 0 {
				repoPluginRoot := filepath.Join(target.RepoRoot, ".agents", "plugins", agentsPluginDirName)
				manifestBytes, err := renderAgentsPluginManifest("opskit-repo-agents", "ops-kit Repo Agents", "Repository-scoped subagents projected by ops-kit.")
				if err != nil {
					return nil, err
				}
				mCh, err := harness.PlanFile(
					adapterName,
					harness.ScopeRepo,
					filepath.Join(repoPluginRoot, "plugin.json"),
					repoAgentManifestLockKey,
					manifestBytes,
					0o644,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, mCh)
				agentChanges, err := harness.PlanAgentTree(
					adapterName,
					harness.ScopeRepo,
					filepath.Join(repoPluginRoot, "agents"),
					repoAgentsLockPref,
					".md",
					bundle.RepoAgents,
					renderAntigravityAgent,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, agentChanges...)
			}

			if harness.HooksEnabled(bundle) {
				hookCh, err := planHooksSubtree(
					harness.ScopeRepo,
					filepath.Join(target.RepoRoot, ".agents", "hooks.json"),
					".agents/hooks.json",
					projectAntigravityHooks(bundle),
					target.StaleKeys(harness.ScopeRepo, ".agents/hooks.json", []string{antigravityHookKey}),
					0o644,
				)
				if err != nil {
					return nil, err
				}
				changes = append(changes, hookCh)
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
				filepath.Join(home, ".gemini", "config", "mcp_config.json"),
				"~/.gemini/config/mcp_config.json",
				userOwned,
				userKeys,
				target.StaleKeys(harness.ScopeMachine, "~/.gemini/config/mcp_config.json", userKeys),
				0o600,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}

		if len(skills) > 0 {
			skillChanges, err := harness.PlanSkillTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".agents", "skills"),
				"~/.agents/skills/",
				skills,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, skillChanges...)
		}

		if len(bundle.Agents) > 0 {
			machinePluginRoot := filepath.Join(home, ".gemini", "config", "plugins", agentsPluginDirName)
			manifestBytes, err := renderAgentsPluginManifest("opskit-agents", "ops-kit Agents", "Machine-scoped subagents projected by ops-kit.")
			if err != nil {
				return nil, err
			}
			mCh, err := harness.PlanFile(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(machinePluginRoot, "plugin.json"),
				machineAgentManifestLockKey,
				manifestBytes,
				0o644,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, mCh)
			agentChanges, err := harness.PlanAgentTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(machinePluginRoot, "agents"),
				machineAgentsLockPref,
				".md",
				bundle.Agents,
				renderAntigravityAgent,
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
			if key == ".agents/hooks.json" && pt.Mode == harness.ModeSubtree {
				p := filepath.Join(target.RepoRoot, ".agents", "hooks.json")
				ch, ok, err := planPruneHooksSubtree(pt.Scope, p, pt.LockKey, pt.ManagedKeys, 0o644)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
				continue
			}
			if key == "AGENTS.md" || key == overrideLockKey {
				ptNorm := pt
				ptNorm.LockKey = key
				ch, ok, err := harness.PlanPruneRepoRules(adapterName, ptNorm, target.RepoRoot, overrideLockKey)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
				continue
			}
			if key == repoAgentManifestLockKey && (pt.Mode == "" || pt.Mode == harness.ModeFile) {
				pluginsRoot := filepath.Join(target.RepoRoot, ".agents", "plugins")
				ch, ok, err := harness.PlanPruneFile(
					adapterName,
					pt.Scope,
					filepath.Join(pluginsRoot, agentsPluginDirName, "plugin.json"),
					key,
				)
				if err != nil {
					return nil, err
				}
				if ok {
					ch.PruneDirRoot = pluginsRoot
					changes = append(changes, ch)
				}
				continue
			}
			if strings.HasPrefix(key, repoAgentsLockPref) {
				pluginsRoot := filepath.Join(target.RepoRoot, ".agents", "plugins")
				ch, found, err := harness.PlanPruneAgentFile(
					adapterName,
					pt.Scope,
					pt,
					filepath.Join(pluginsRoot, agentsPluginDirName, "agents"),
					repoAgentsLockPref,
					".md",
				)
				if err != nil {
					return nil, err
				}
				if found {
					ch.PruneDirRoot = pluginsRoot
					changes = append(changes, ch)
				}
				continue
			}
			ch, found, err := harness.PlanPruneSkillFile(
				adapterName,
				pt.Scope,
				pt,
				filepath.Join(target.RepoRoot, ".agents", "skills"),
				".agents/skills/",
			)
			if err != nil {
				return nil, err
			}
			if found {
				changes = append(changes, ch)
			}

		case harness.ScopeMachine:
			h, err := getHome()
			if err != nil {
				return nil, err
			}
			if key == "~/.gemini/config/mcp_config.json" {
				if pt.Mode != harness.ModeSubtree {
					continue
				}
				p := filepath.Join(h, ".gemini", "config", "mcp_config.json")
				ch, ok, err := planPruneMCPSubtree(pt.Scope, p, pt.LockKey, pt.ManagedKeys, 0o600)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
				continue
			}
			if key == machineAgentManifestLockKey && (pt.Mode == "" || pt.Mode == harness.ModeFile) {
				pluginsRoot := filepath.Join(h, ".gemini", "config", "plugins")
				ch, ok, err := harness.PlanPruneFile(
					adapterName,
					pt.Scope,
					filepath.Join(pluginsRoot, agentsPluginDirName, "plugin.json"),
					key,
				)
				if err != nil {
					return nil, err
				}
				if ok {
					ch.PruneDirRoot = pluginsRoot
					changes = append(changes, ch)
				}
				continue
			}
			if strings.HasPrefix(key, machineAgentsLockPref) {
				pluginsRoot := filepath.Join(h, ".gemini", "config", "plugins")
				ch, found, err := harness.PlanPruneAgentFile(
					adapterName,
					pt.Scope,
					pt,
					filepath.Join(pluginsRoot, agentsPluginDirName, "agents"),
					machineAgentsLockPref,
					".md",
				)
				if err != nil {
					return nil, err
				}
				if found {
					ch.PruneDirRoot = pluginsRoot
					changes = append(changes, ch)
				}
				continue
			}
			ch, found, err := harness.PlanPruneSkillFile(
				adapterName,
				pt.Scope,
				pt,
				filepath.Join(h, ".agents", "skills"),
				"~/.agents/skills/",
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

	return nil, fmt.Errorf("antigravity: mcp %q must declare command or url", name)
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

const antigravityHookKey = "opskit-guardrails"

// antigravityHookFloor describes Antigravity's policy floor. Measured on macOS and Windows
// (Antigravity CLI 1.5.32, native interactive runs): a deny works only as exit 0 with deny JSON;
// exit 1, exit 2, invalid JSON, a timeout and a missing program all let the command run, and no
// fail-closed setting exists, so none is written. Linux is documented, not measured: Google's
// cloud-agent hooks page says a timed-out or crashed hook is treated as allow.
var antigravityHookFloor = harness.HookFloor{
	Tools:        []harness.ToolFloor{{Tool: harness.AnyOtherTool, Hooked: true}},
	OnCrash:      harness.FailureContinues,
	OnTimeout:    harness.FailureContinues,
	Note:         "Google's cloud-agent hooks documentation says a timed-out or crashed hook is treated as allow",
	MeasuredOn:   []string{"darwin", "windows"},
	MeasuredNote: "on macOS and Windows with Antigravity CLI 1.5.32 only exit 0 with deny JSON refuses; exit 1, exit 2, invalid JSON, a timeout and a missing program all let the command run",
}

// HookFloor reports which Antigravity tools reach opskit's PreToolUse hook and what a failed hook does.
func (a *Adapter) HookFloor() harness.HookFloor { return antigravityHookFloor }

var _ harness.HookFloorProvider = (*Adapter)(nil)

var antigravityHookEvents = []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"}

func projectAntigravityHooks(bundle harness.IRBundle) map[string][]any {
	timeout := harness.HookTimeoutSeconds(bundle)
	return map[string][]any{
		"SessionStart": {
			map[string]any{
				"type":    "command",
				"command": "opskit hook antigravity SessionStart",
				"timeout": timeout,
			},
		},
		"PreToolUse": {
			map[string]any{
				"matcher": antigravityHookFloor.Matcher(),
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": "opskit hook antigravity PreToolUse",
						"timeout": timeout,
					},
				},
			},
		},
		"PostToolUse": {
			map[string]any{
				"matcher": "*",
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": "opskit hook antigravity PostToolUse",
						"timeout": timeout,
					},
				},
			},
		},
		"Stop": {
			map[string]any{
				"type":    "command",
				"command": "opskit hook antigravity Stop",
				"timeout": timeout,
			},
		},
	}
}

func antigravityHookState(raw []byte, group string, events []string, staleKeys []string) (digest string, hasGroup bool, hasOwned bool, presentStale []string) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return "", false, false, nil
	}
	doc, err := harness.DecodeJSONObject(raw)
	if err != nil {
		return "", false, false, nil
	}
	grpMap, hasGroup := doc[group].(map[string]any)
	owned, hasOwned, _ := formats.ExtractOwnedHookEvents(raw, []string{group}, events, harness.IsOpskitHookEntry)

	staleMap := map[string]any{}
	for _, k := range staleKeys {
		if k == group {
			continue
		}
		if v, exists := doc[k]; exists {
			presentStale = append(presentStale, k)
			staleMap[k] = v
		}
	}
	sort.Strings(presentStale)

	state := map[string]any{}
	if hasGroup {
		if en, exists := grpMap["enabled"]; exists {
			state["enabled"] = en
		}
	}
	if hasOwned {
		state["events"] = owned
	}
	if len(staleMap) > 0 {
		state["stale_groups"] = staleMap
	}
	if len(state) == 0 {
		return "", hasGroup, hasOwned, presentStale
	}
	h, err := formats.CanonicalHash(state)
	if err != nil {
		return "", hasGroup, hasOwned, presentStale
	}
	return h, hasGroup, hasOwned, presentStale
}

func planHooksSubtree(scope harness.Scope, path, lockKey string, ownedEvents map[string][]any, staleKeys []string, perm os.FileMode) (harness.PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	managedKeys := []string{antigravityHookKey}
	currentDigest, _, _, _ := antigravityHookState(snap.Bytes, antigravityHookKey, antigravityHookEvents, staleKeys)
	desiredState := map[string]any{
		"enabled": true,
		"events":  ownedEvents,
	}
	newDigest, err := formats.CanonicalHash(desiredState)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	noOp := snap.Exists && currentDigest == newDigest
	var updated []byte
	if !noOp {
		cur := snap.Bytes
		if len(staleKeys) > 0 {
			cur, err = formats.PatchJSON(cur, nil, nil, staleKeys)
			if err != nil {
				return harness.PlannedChange{}, fmt.Errorf("prune stale hook groups %s: %w", path, err)
			}
		}
		cur, err = formats.PatchHookEventsJSON(cur, []string{antigravityHookKey}, ownedEvents, antigravityHookEvents, harness.IsOpskitHookEntry)
		if err != nil {
			return harness.PlannedChange{}, fmt.Errorf("patch hooks %s: %w", path, err)
		}
		updated, err = formats.PatchJSON(cur, []string{antigravityHookKey}, map[string]any{"enabled": true}, nil)
		if err != nil {
			return harness.PlannedChange{}, fmt.Errorf("enable hook group %s: %w", path, err)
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

func planPruneHooksSubtree(scope harness.Scope, path, lockKey string, managedKeys []string, perm os.FileMode) (harness.PlannedChange, bool, error) {
	if len(managedKeys) == 0 {
		managedKeys = []string{antigravityHookKey}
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

	pruneMain := false
	var extraKeys []string
	for _, k := range managedKeys {
		if k == antigravityHookKey {
			if _, exists := doc[k]; exists {
				pruneMain = true
			}
		} else if _, exists := doc[k]; exists {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)

	currentDigest, hasGroup, hasOwned, presentStale := antigravityHookState(snap.Bytes, antigravityHookKey, antigravityHookEvents, extraKeys)
	emptyMainOnly := false
	if pruneMain && hasGroup && !hasOwned {
		if grpMap, ok := doc[antigravityHookKey].(map[string]any); ok && len(grpMap) == 1 {
			if _, isBool := grpMap["enabled"].(bool); isBool {
				emptyMainOnly = true
			}
		}
	}
	if (!pruneMain || (!hasOwned && !emptyMainOnly)) && len(presentStale) == 0 {
		return harness.PlannedChange{}, false, nil
	}

	cur := snap.Bytes
	if pruneMain && (hasOwned || emptyMainOnly) {
		cur, err = formats.PatchAntigravityHooksJSON(cur, antigravityHookKey, antigravityHookEvents, func(_ string, entry any) (any, bool) {
			return formats.FilterHookEntry(entry, harness.IsOpskitHookCommand)
		})
		if err != nil {
			return harness.PlannedChange{}, false, fmt.Errorf("prune hooks %s: %w", path, err)
		}
	}
	if len(presentStale) > 0 {
		cur, err = formats.PatchJSON(cur, nil, nil, presentStale)
		if err != nil {
			return harness.PlannedChange{}, false, fmt.Errorf("prune stale hook groups %s: %w", path, err)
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
		NewContent:     cur,
		Perm:           perm,
		Backup:         true,
	}, true, nil
}

type agentsPluginManifest struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Version     string `json:"version"`
	Description string `json:"description"`
}

func renderAgentsPluginManifest(name, displayName, description string) ([]byte, error) {
	raw, err := json.MarshalIndent(agentsPluginManifest{
		Name:        name,
		DisplayName: displayName,
		Version:     "1.0.0",
		Description: description,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal antigravity plugin.json: %w", err)
	}
	return append(raw, '\n'), nil
}

type antigravityAgentFrontmatter struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Subagent    bool     `yaml:"subagent"`
	MainAgent   bool     `yaml:"mainAgent"`
	Tools       []string `yaml:"tools"`
}

func renderAntigravityAgent(ag harness.AgentDoc) ([]byte, error) {
	mode := ag.Mode
	if mode == "" {
		mode = "subagent"
	}
	var tools []string
	if !ag.ReadOnly && len(ag.Tools) == 0 {
		tools = []string{"read_file", "edit_file", "write_file", "run_command", "manage_task", "search_web"}
	} else {
		seen := make(map[string]bool)
		addTool := func(name string) {
			if !seen[name] {
				seen[name] = true
				tools = append(tools, name)
			}
		}
		for _, tok := range ag.Tools {
			switch tok {
			case "read", "search":
				addTool("read_file")
			case "edit":
				addTool("edit_file")
			case "write":
				addTool("write_file")
			case "shell":
				addTool("run_command")
				addTool("manage_task")
			case "web":
				addTool("search_web")
			}
		}
		if len(tools) == 0 {
			tools = []string{"read_file"}
		}
	}
	fm := antigravityAgentFrontmatter{
		Name:        ag.Name,
		Description: ag.Description,
		Subagent:    mode != "primary",
		MainAgent:   mode == "primary" || mode == "all",
		Tools:       tools,
	}
	return harness.RenderMarkdownFrontmatter(fm, ag.Body)
}
