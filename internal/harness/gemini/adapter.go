// Package gemini implements the HarnessAdapter for Gemini CLI.
package gemini

import (
	"context"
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
	adapterName     = "gemini"
	overrideLockKey = "AGENTS.override.md"
)

var geminiContextFileNames = []any{"AGENTS.md", "AGENTS.override.md", "GEMINI.md"}

var _ harness.HarnessAdapter = (*Adapter)(nil)

// Adapter projects vendor-neutral rules, skills, and MCP configs onto Gemini CLI.
type Adapter struct {
	LookPath func(string) (string, error)
}

// New constructs a Gemini CLI HarnessAdapter with default binary lookup.
func New() *Adapter {
	return &Adapter{LookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares native mechanisms supported by Gemini CLI.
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

// Surfaces declares all canonical repo and machine paths owned or inspected for Gemini CLI.
func (a *Adapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		s.Instructions = append(s.Instructions,
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, "AGENTS.md"), LockKey: "AGENTS.md", MarkerStyle: "html"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, overrideLockKey), LockKey: overrideLockKey, MarkerStyle: "file"},
		)
		s.MCPs = append(s.MCPs, harness.MCPSurface{
			Scope:       harness.ScopeRepo,
			Path:        filepath.Join(target.RepoRoot, ".gemini", "settings.json"),
			LockKey:     ".gemini/settings.json",
			Format:      "json",
			SectionPath: []string{"mcpServers"},
			Perm:        0o644,
		})
		s.Hooks = append(s.Hooks, harness.HookSurface{
			Scope:       harness.ScopeRepo,
			Path:        filepath.Join(target.RepoRoot, ".gemini", "settings.json"),
			LockKey:     ".gemini/settings.json",
			Kind:        "gemini_json",
			SectionPath: []string{"hooks"},
			Events:      []string{"BeforeTool", "AfterTool", "SessionStart"},
			Perm:        0o644,
		})
		s.Skills = append(s.Skills, harness.SkillSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".gemini", "skills"),
			LockPrefix: ".gemini/skills/",
		})
		s.Agents = append(s.Agents, harness.AgentSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".gemini", "agents"),
			LockPrefix: ".gemini/agents/",
			Ext:        ".md",
		})
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".gemini", "settings.json"),
				LockKey:     "~/.gemini/settings.json",
				Format:      "json",
				SectionPath: []string{"mcpServers"},
				Perm:        0o600,
			})
			s.Hooks = append(s.Hooks, harness.HookSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".gemini", "settings.json"),
				LockKey:     "~/.gemini/settings.json",
				Kind:        "gemini_json",
				SectionPath: []string{"hooks"},
				Events:      []string{"BeforeTool", "AfterTool", "SessionStart"},
				Perm:        0o600,
			})
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".gemini", "skills"),
				LockPrefix: "~/.gemini/skills/",
			})
			s.Agents = append(s.Agents, harness.AgentSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".gemini", "agents"),
				LockPrefix: "~/.gemini/agents/",
				Ext:        ".md",
			})
		}
	}
	return s
}

// Detect probes for the gemini binary or ~/.gemini/settings.json.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	var res harness.DetectResult

	lookPath := a.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if bin, err := lookPath("gemini"); err == nil && strings.TrimSpace(bin) != "" {
		res.BinaryPath = bin
		res.Installed = true
	}

	home, err := harness.ResolveHome(target)
	if err == nil {
		settingsPath := filepath.Join(home, ".gemini", "settings.json")
		if isRegularFile(settingsPath) {
			res.ConfigPath = settingsPath
			res.Installed = true
		}
	}

	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "detected gemini binary and settings.json"
	case res.BinaryPath != "":
		res.Reason = "detected gemini binary on PATH"
	case res.ConfigPath != "":
		res.Reason = "detected ~/.gemini/settings.json"
	default:
		res.Reason = "gemini binary and ~/.gemini/settings.json not found"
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
				return nil, fmt.Errorf("gemini plan: repo root is required for repo scope")
			}
		} else {
			if ch, ok, err := harness.PlanRepoRules(adapterName, bundle, target.RepoRoot, overrideLockKey); err != nil {
				return nil, err
			} else if ok {
				changes = append(changes, ch)
			}

			repoOwned, repoKeys, err := projectMCPs(bundle.RepoMCPs)
			if err != nil {
				return nil, err
			}
			if len(repoOwned) > 0 {
				ch, err := planMCPSubtree(
					harness.ScopeRepo,
					filepath.Join(target.RepoRoot, ".gemini", "settings.json"),
					".gemini/settings.json",
					repoOwned,
					repoKeys,
					target.StaleKeys(harness.ScopeRepo, ".gemini/settings.json", repoKeys),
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
					filepath.Join(target.RepoRoot, ".gemini", "skills"),
					".gemini/skills/",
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
					filepath.Join(target.RepoRoot, ".gemini", "agents"),
					".gemini/agents/",
					".md",
					bundle.RepoAgents,
					renderGeminiAgent,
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
		hookOwned := projectGeminiHooks(bundle)
		staleMCPs := target.StaleKeys(harness.ScopeMachine, "~/.gemini/settings.json", userKeys)
		manageContext := len(bundle.MachineRules) > 0 || len(bundle.Rules) > 0 || len(bundle.IncludeInstructions) > 0
		if ch, ok, err := planSettingsSubtree(
			harness.ScopeMachine,
			filepath.Join(home, ".gemini", "settings.json"),
			"~/.gemini/settings.json",
			userOwned,
			userKeys,
			staleMCPs,
			hookOwned,
			manageContext,
			0o600,
		); err != nil {
			return nil, err
		} else if ok {
			changes = append(changes, ch)
		}

		if len(bundle.Skills) > 0 {
			skillChanges, err := harness.PlanSkillTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".gemini", "skills"),
				"~/.gemini/skills/",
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
				filepath.Join(home, ".gemini", "agents"),
				"~/.gemini/agents/",
				".md",
				bundle.Agents,
				renderGeminiAgent,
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
			switch {
			case key == ".gemini/settings.json" && pt.Mode == harness.ModeSubtree:
				p := filepath.Join(target.RepoRoot, ".gemini", "settings.json")
				ch, ok, err := planPruneMCPSubtree(pt.Scope, p, pt.LockKey, pt.ManagedKeys, 0o644)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
			case key == "AGENTS.md" || key == overrideLockKey:
				ptNorm := pt
				ptNorm.LockKey = key
				ch, ok, err := harness.PlanPruneRepoRules(adapterName, ptNorm, target.RepoRoot, overrideLockKey)
				if err != nil {
					return nil, err
				}
				if ok {
					changes = append(changes, ch)
				}
			case pt.Mode == harness.ModeFile && key == "GEMINI.md":
				ch, ok, err := harness.PlanPruneFile(adapterName, pt.Scope, filepath.Join(target.RepoRoot, key), pt.LockKey)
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
					filepath.Join(target.RepoRoot, ".gemini", "agents"),
					".gemini/agents/",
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
					filepath.Join(target.RepoRoot, ".gemini", "skills"),
					".gemini/skills/",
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
			if key == "~/.gemini/settings.json" {
				if pt.Mode != harness.ModeSubtree {
					continue
				}
				p := filepath.Join(h, ".gemini", "settings.json")
				ch, ok, err := planPruneMCPSubtree(pt.Scope, p, pt.LockKey, pt.ManagedKeys, 0o600)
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
				filepath.Join(h, ".gemini", "agents"),
				"~/.gemini/agents/",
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
				filepath.Join(h, ".gemini", "skills"),
				"~/.gemini/skills/",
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

	return nil, fmt.Errorf("gemini: mcp %q must declare command or url", name)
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
		// Still check for owned hooks if MCP keys are absent.
		managedKeys = nil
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
	servers, _ := doc["mcpServers"].(map[string]any)
	hasMCP := false
	for _, k := range managedKeys {
		if _, exists := servers[k]; exists {
			hasMCP = true
			break
		}
	}
	existingHooks, hasHooks, err := formats.ExtractOwnedHookEvents(snap.Bytes, []string{"hooks"}, geminiHookEvents, harness.IsOpskitHookEntry)
	if err != nil {
		return harness.PlannedChange{}, false, err
	}
	contextCurDigest := ""
	if scope == harness.ScopeMachine {
		contextCurDigest = harness.JSONSubtreeDigest(snap.Bytes, []string{"context"}, []string{"fileName"})
	}
	hasContext := contextCurDigest != ""
	if !hasMCP && !hasHooks && !hasContext {
		return harness.PlannedChange{}, false, nil
	}

	keysCopy := make([]string, len(managedKeys))
	copy(keysCopy, managedKeys)
	sort.Strings(keysCopy)

	curComposite := map[string]string{}
	if mcpDigest := harness.JSONSubtreeDigest(snap.Bytes, []string{"mcpServers"}, keysCopy); mcpDigest != "" {
		curComposite["mcp"] = mcpDigest
	}
	if hasHooks {
		if h, err := formats.CanonicalHash(existingHooks); err == nil && h != "" {
			curComposite["hooks"] = h
		}
	}
	if hasContext {
		curComposite["context"] = contextCurDigest
	}
	currentDigest := ""
	if len(curComposite) > 0 {
		currentDigest, _ = formats.CanonicalHash(curComposite)
	}

	updated := snap.Bytes
	if hasMCP {
		updated, err = formats.PatchJSON(updated, []string{"mcpServers"}, nil, keysCopy)
		if err != nil {
			return harness.PlannedChange{}, false, fmt.Errorf("prune %s: %w", path, err)
		}
	}
	if hasHooks {
		updated, err = formats.PatchHookEventsJSON(updated, []string{"hooks"}, nil, geminiHookEvents, harness.IsOpskitHookEntry)
		if err != nil {
			return harness.PlannedChange{}, false, fmt.Errorf("prune hooks %s: %w", path, err)
		}
	}
	if hasContext {
		updated, err = formats.PatchJSON(updated, []string{"context"}, nil, []string{"fileName"})
		if err != nil {
			return harness.PlannedChange{}, false, fmt.Errorf("prune context %s: %w", path, err)
		}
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

var geminiHookEvents = []string{"BeforeTool", "AfterTool", "SessionStart"}

// geminiHookFloor describes Gemini CLI's policy floor from its documentation (ADR-0009 C16): hook
// exit 2 blocks, any other non-zero exit is a warning and the call proceeds, and what a timeout
// does is not stated. No fail-closed setting is documented, so none is written. Not measured.
var geminiHookFloor = harness.HookFloor{
	Tools:     []harness.ToolFloor{{Tool: harness.AnyOtherTool, Hooked: true}},
	OnCrash:   harness.FailureContinues,
	OnTimeout: harness.FailureUnknown,
	Note:      "Gemini CLI documents that a non-zero exit other than 2 is a warning and the call proceeds; it does not say what a timeout does",
}

// HookFloor reports which Gemini CLI tools reach opskit's BeforeTool hook and what a failed hook does.
func (a *Adapter) HookFloor() harness.HookFloor { return geminiHookFloor }

var _ harness.HookFloorProvider = (*Adapter)(nil)

func projectGeminiHooks(bundle harness.IRBundle) map[string][]any {
	if !harness.HooksEnabled(bundle) {
		return nil
	}
	timeoutMS := harness.HookTimeoutSeconds(bundle) * 1000
	matcher := geminiHookFloor.Matcher()
	return map[string][]any{
		"BeforeTool": {
			map[string]any{
				"matcher": matcher,
				"hooks": []any{
					map[string]any{
						"name":    "opskit-before-tool",
						"type":    "command",
						"command": "opskit hook gemini BeforeTool",
						"timeout": timeoutMS,
					},
				},
			},
		},
		"AfterTool": {
			map[string]any{
				"matcher": "*",
				"hooks": []any{
					map[string]any{
						"name":    "opskit-after-tool",
						"type":    "command",
						"command": "opskit hook gemini AfterTool",
						"timeout": timeoutMS,
					},
				},
			},
		},
		"SessionStart": {
			map[string]any{
				"matcher": "*",
				"hooks": []any{
					map[string]any{
						"name":    "opskit-session-start",
						"type":    "command",
						"command": "opskit hook gemini SessionStart",
						"timeout": timeoutMS,
					},
				},
			},
		},
	}
}

func planSettingsSubtree(
	scope harness.Scope,
	path, lockKey string,
	ownedMCP map[string]any,
	managedMCPKeys, staleMCPKeys []string,
	ownedHooks map[string][]any,
	manageContext bool,
	perm os.FileMode,
) (harness.PlannedChange, bool, error) {
	snap, err := atomicfile.ReadSnapshot(path)
	if err != nil {
		return harness.PlannedChange{}, false, err
	}
	existingHooks, hasExistingHooks, err := formats.ExtractOwnedHookEvents(snap.Bytes, []string{"hooks"}, geminiHookEvents, harness.IsOpskitHookEntry)
	if err != nil {
		return harness.PlannedChange{}, false, fmt.Errorf("read hooks %s: %w", path, err)
	}
	contextCurDigest := harness.JSONSubtreeDigest(snap.Bytes, []string{"context"}, []string{"fileName"})
	hasExistingContext := contextCurDigest != ""

	if len(ownedMCP) == 0 && len(staleMCPKeys) == 0 && len(ownedHooks) == 0 && !hasExistingHooks && !manageContext {
		return harness.PlannedChange{}, false, nil
	}
	if len(ownedHooks) == 0 && !hasExistingHooks && !manageContext && !hasExistingContext {
		ch, err := planMCPSubtree(scope, path, lockKey, ownedMCP, managedMCPKeys, staleMCPKeys, perm)
		return ch, err == nil, err
	}

	digestKeys := make([]string, 0, len(managedMCPKeys)+len(staleMCPKeys))
	digestKeys = append(digestKeys, managedMCPKeys...)
	digestKeys = append(digestKeys, staleMCPKeys...)
	mcpCurDigest := harness.JSONSubtreeDigest(snap.Bytes, []string{"mcpServers"}, digestKeys)
	hookCurDigest := ""
	if hasExistingHooks {
		if h, err := formats.CanonicalHash(existingHooks); err == nil {
			hookCurDigest = h
		}
	}
	curComposite := map[string]string{}
	if mcpCurDigest != "" {
		curComposite["mcp"] = mcpCurDigest
	}
	if hookCurDigest != "" {
		curComposite["hooks"] = hookCurDigest
	}
	if contextCurDigest != "" {
		curComposite["context"] = contextCurDigest
	}
	currentDigest := ""
	if len(curComposite) > 0 {
		currentDigest, err = formats.CanonicalHash(curComposite)
		if err != nil {
			return harness.PlannedChange{}, false, err
		}
	}

	ownedContext := map[string]any{"fileName": geminiContextFileNames}
	newComposite := map[string]string{}
	if len(ownedMCP) > 0 {
		if h, err := formats.CanonicalHash(ownedMCP); err == nil {
			newComposite["mcp"] = h
		}
	}
	if len(ownedHooks) > 0 {
		if h, err := formats.CanonicalHash(ownedHooks); err == nil {
			newComposite["hooks"] = h
		}
	}
	if manageContext {
		if h, err := formats.CanonicalHash(ownedContext); err == nil {
			newComposite["context"] = h
		}
	}
	newDigest := ""
	if len(newComposite) > 0 {
		newDigest, err = formats.CanonicalHash(newComposite)
		if err != nil {
			return harness.PlannedChange{}, false, err
		}
	}

	noOp := snap.Exists && currentDigest == newDigest
	var updated []byte
	if !noOp {
		step := snap.Bytes
		if len(ownedMCP) > 0 || len(staleMCPKeys) > 0 {
			step, err = formats.PatchJSON(step, []string{"mcpServers"}, ownedMCP, staleMCPKeys)
			if err != nil {
				return harness.PlannedChange{}, false, fmt.Errorf("patch %s: %w", path, err)
			}
		}
		if len(ownedHooks) > 0 || hasExistingHooks {
			step, err = formats.PatchHookEventsJSON(step, []string{"hooks"}, ownedHooks, geminiHookEvents, harness.IsOpskitHookEntry)
			if err != nil {
				return harness.PlannedChange{}, false, fmt.Errorf("patch hooks %s: %w", path, err)
			}
		}
		if manageContext {
			step, err = formats.PatchJSON(step, []string{"context"}, ownedContext, nil)
			if err != nil {
				return harness.PlannedChange{}, false, fmt.Errorf("patch context %s: %w", path, err)
			}
		}
		updated = step
	}

	return harness.PlannedChange{
		Scope:          scope,
		Mode:           harness.ModeSubtree,
		Path:           path,
		LockKey:        lockKey,
		Adapter:        adapterName,
		ManagedKeys:    managedMCPKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		NewDigest:      newDigest,
		Perm:           perm,
		Backup:         true,
		NoOp:           noOp,
	}, true, nil
}

type geminiAgentFrontmatter struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Kind        string   `yaml:"kind"`
	Tools       []string `yaml:"tools,omitempty"`
	MaxTurns    int      `yaml:"max_turns,omitempty"`
}

func renderGeminiAgent(ag harness.AgentDoc) ([]byte, error) {
	fm := geminiAgentFrontmatter{
		Name:        ag.Name,
		Description: ag.Description,
		Kind:        "local",
		MaxTurns:    ag.MaxTurns,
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
				addTool("read_file")
			case "search":
				addTool("grep_search")
				addTool("list_directory")
			case "edit":
				addTool("replace")
			case "write":
				addTool("write_file")
			case "shell":
				addTool("run_shell_command")
			case "web":
				addTool("google_web_search")
			}
		}
	}
	return harness.RenderMarkdownFrontmatter(fm, ag.Body)
}
