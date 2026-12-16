// Package kimi implements the HarnessAdapter for Kimi Code CLI, surgically merging
// mcpServers in ~/.kimi-code/mcp.json via formats.PatchJSON while preserving all
// foreign keys and wrapping secret-bearing servers via opskit exec-env.
package kimi

import (
	"bytes"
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
	adapterName        = "kimi"
	configLockKey      = "~/.kimi-code/mcp.json"
	repoConfigLockKey  = ".kimi-code/mcp.json"
	skillsLockPref     = "~/.agents/skills/"
	repoSkillsLockPref = ".agents/skills/"
	agentsLockPref     = "~/.agents/agents/"
	repoAgentsLockPref = ".agents/agents/"
	agentsMDLockKey    = "AGENTS.md"
	overrideLockKey    = "AGENTS.override.md"
)

// Adapter projects the vendor-neutral IRBundle onto Kimi Code CLI targets.
type Adapter struct {
	lookPath func(string) (string, error)
}

// New returns a Kimi HarnessAdapter using exec.LookPath for binary detection.
func New() *Adapter {
	return &Adapter{lookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares the features natively supported by Kimi Code CLI.
func (a *Adapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{
		Rules:    true,
		Skills:   true,
		Agents:   true,
		MCP:      true,
		Hooks:    false,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
}

// Surfaces declares all canonical repo and machine paths owned or inspected for Kimi Code CLI.
func (a *Adapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		s.Instructions = append(s.Instructions,
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, agentsMDLockKey), LockKey: agentsMDLockKey, MarkerStyle: "html"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, overrideLockKey), LockKey: overrideLockKey, MarkerStyle: "file"},
		)
		s.MCPs = append(s.MCPs, harness.MCPSurface{
			Scope:       harness.ScopeRepo,
			Path:        filepath.Join(target.RepoRoot, ".kimi-code", "mcp.json"),
			LockKey:     ".kimi-code/mcp.json",
			Format:      "json",
			SectionPath: []string{"mcpServers"},
			Perm:        0o644,
		})
		s.Hooks = append(s.Hooks,
			harness.HookSurface{
				Scope:       harness.ScopeRepo,
				Path:        filepath.Join(target.RepoRoot, ".kimi-code", "config.toml"),
				LockKey:     ".kimi-code/config.toml",
				Kind:        "kimi_toml",
				InspectOnly: true,
				Perm:        0o644,
			},
			harness.HookSurface{
				Scope:       harness.ScopeRepo,
				Path:        filepath.Join(target.RepoRoot, ".kimi", "config.toml"),
				LockKey:     ".kimi/config.toml",
				Kind:        "kimi_toml",
				InspectOnly: true,
				Perm:        0o644,
			},
		)
		s.Skills = append(s.Skills,
			harness.SkillSurface{
				Scope:      harness.ScopeRepo,
				Dir:        filepath.Join(target.RepoRoot, ".agents", "skills"),
				LockPrefix: ".agents/skills/",
			},
			harness.SkillSurface{
				Scope:       harness.ScopeRepo,
				Dir:         filepath.Join(target.RepoRoot, ".kimi-code", "skills"),
				LockPrefix:  ".kimi-code/skills/",
				InspectOnly: true,
			},
			harness.SkillSurface{
				Scope:       harness.ScopeRepo,
				Dir:         filepath.Join(target.RepoRoot, ".kimi", "skills"),
				LockPrefix:  ".kimi/skills/",
				InspectOnly: true,
			},
		)
		s.Agents = append(s.Agents,
			harness.AgentSurface{
				Scope:      harness.ScopeRepo,
				Dir:        filepath.Join(target.RepoRoot, ".agents", "agents"),
				LockPrefix: repoAgentsLockPref,
				Ext:        ".md",
			},
			harness.AgentSurface{
				Scope:       harness.ScopeRepo,
				Dir:         filepath.Join(target.RepoRoot, ".kimi-code", "agents"),
				LockPrefix:  ".kimi-code/agents/",
				Ext:         ".md",
				InspectOnly: true,
			},
		)
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".kimi-code", "mcp.json"),
				LockKey:     "~/.kimi-code/mcp.json",
				Format:      "json",
				SectionPath: []string{"mcpServers"},
				Perm:        0o600,
			})
			s.Hooks = append(s.Hooks,
				harness.HookSurface{
					Scope:       harness.ScopeMachine,
					Path:        filepath.Join(home, ".kimi-code", "config.toml"),
					LockKey:     "~/.kimi-code/config.toml",
					Kind:        "kimi_toml",
					InspectOnly: true,
					Perm:        0o600,
				},
				harness.HookSurface{
					Scope:       harness.ScopeMachine,
					Path:        filepath.Join(home, ".kimi", "config.toml"),
					LockKey:     "~/.kimi/config.toml",
					Kind:        "kimi_toml",
					InspectOnly: true,
					Perm:        0o600,
				},
			)
			s.Skills = append(s.Skills,
				harness.SkillSurface{
					Scope:      harness.ScopeMachine,
					Dir:        filepath.Join(home, ".agents", "skills"),
					LockPrefix: "~/.agents/skills/",
				},
				harness.SkillSurface{
					Scope:       harness.ScopeMachine,
					Dir:         filepath.Join(home, ".kimi-code", "skills"),
					LockPrefix:  "~/.kimi-code/skills/",
					InspectOnly: true,
				},
				harness.SkillSurface{
					Scope:       harness.ScopeMachine,
					Dir:         filepath.Join(home, ".kimi", "skills"),
					LockPrefix:  "~/.kimi/skills/",
					InspectOnly: true,
				},
			)
			s.Agents = append(s.Agents,
				harness.AgentSurface{
					Scope:      harness.ScopeMachine,
					Dir:        filepath.Join(home, ".agents", "agents"),
					LockPrefix: agentsLockPref,
					Ext:        ".md",
				},
				harness.AgentSurface{
					Scope:       harness.ScopeMachine,
					Dir:         filepath.Join(home, ".kimi-code", "agents"),
					LockPrefix:  "~/.kimi-code/agents/",
					Ext:         ".md",
					InspectOnly: true,
				},
			)
		}
	}
	return s
}

// Detect checks whether the kimi binary or ~/.kimi-code directory exists.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	lp := a.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	res := harness.DetectResult{}
	if bin, err := lp("kimi"); err == nil {
		res.BinaryPath = bin
		res.Installed = true
	}
	if home, err := harness.ResolveHome(target); err == nil {
		kimiDir := filepath.Join(home, ".kimi-code")
		mcpPath := filepath.Join(kimiDir, "mcp.json")
		if info, err := os.Stat(mcpPath); err == nil && !info.IsDir() {
			res.ConfigPath = mcpPath
			res.Installed = true
		} else if info, err := os.Stat(kimiDir); err == nil && info.IsDir() {
			res.ConfigPath = kimiDir
			res.Installed = true
		}
	}
	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "kimi binary and config detected"
	case res.BinaryPath != "":
		res.Reason = "kimi binary detected"
	case res.ConfigPath != "":
		res.Reason = "kimi config directory detected"
	default:
		res.Reason = "kimi binary and ~/.kimi-code not found"
	}
	return res
}

// Plan computes all idempotent PlannedChanges for Kimi without mutating disk.
func (a *Adapter) Plan(ctx context.Context, bundle harness.IRBundle, target harness.Target) ([]harness.PlannedChange, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	var changes []harness.PlannedChange

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		if ch, ok, err := harness.PlanRepoRules(adapterName, bundle, target.RepoRoot, overrideLockKey); err != nil {
			return nil, err
		} else if ok {
			changes = append(changes, ch)
		}

		activeRepo := harness.ActiveMCPs(bundle.RepoMCPs)
		if len(activeRepo) > 0 {
			ch, err := a.planMCPJSON(
				harness.ScopeRepo,
				filepath.Join(target.RepoRoot, ".kimi-code", "mcp.json"),
				repoConfigLockKey,
				activeRepo,
				target,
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
				filepath.Join(target.RepoRoot, ".agents", "skills"),
				repoSkillsLockPref,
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
				filepath.Join(target.RepoRoot, ".agents", "agents"),
				repoAgentsLockPref,
				".md",
				bundle.RepoAgents,
				renderKimiAgent,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, agentChanges...)
		}
	}

	if includeMachine {
		home, err := harness.ResolveHome(target)
		if err != nil {
			return nil, err
		}

		active := harness.ActiveMCPs(bundle.UserMCPs)
		if len(active) > 0 {
			ch, err := a.planMCPJSON(
				harness.ScopeMachine,
				filepath.Join(home, ".kimi-code", "mcp.json"),
				configLockKey,
				active,
				target,
				0o600,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}

		if len(bundle.Skills) > 0 {
			skillChanges, err := harness.PlanSkillTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".agents", "skills"),
				skillsLockPref,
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
				filepath.Join(home, ".agents", "agents"),
				agentsLockPref,
				".md",
				bundle.Agents,
				renderKimiAgent,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, agentChanges...)
		}
	}

	return changes, nil
}

func (a *Adapter) planMCPJSON(scope harness.Scope, cfgPath, lockKey string, mcps map[string]formats.MCPServerSpec, target harness.Target, perm os.FileMode) (harness.PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(cfgPath)
	if err != nil {
		return harness.PlannedChange{}, err
	}

	managedKeys := make([]string, 0, len(mcps))
	for name := range mcps {
		managedKeys = append(managedKeys, name)
	}
	sort.Strings(managedKeys)

	owned := make(map[string]any, len(managedKeys))
	for _, name := range managedKeys {
		entry, err := buildKimiMCPEntry(name, mcps[name])
		if err != nil {
			return harness.PlannedChange{}, err
		}
		owned[name] = entry
	}

	staleKeys := target.StaleKeys(scope, lockKey, managedKeys)
	digestKeys := make([]string, 0, len(managedKeys)+len(staleKeys))
	digestKeys = append(digestKeys, managedKeys...)
	digestKeys = append(digestKeys, staleKeys...)

	newDigest, err := formats.CanonicalHash(owned)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	currentDigest := currentJSONSubtreeDigest(snap.Bytes, digestKeys)

	noOp := snap.Exists && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		updated, err := formats.PatchJSON(snap.Bytes, []string{"mcpServers"}, owned, staleKeys)
		if err != nil {
			return harness.PlannedChange{}, fmt.Errorf("patch %s: %w", cfgPath, err)
		}
		newContent = updated
	}

	return harness.PlannedChange{
		Scope:          scope,
		Mode:           harness.ModeSubtree,
		Path:           cfgPath,
		LockKey:        lockKey,
		Adapter:        a.Name(),
		ManagedKeys:    managedKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     newContent,
		NewDigest:      newDigest,
		Perm:           perm,
		Backup:         true,
		NoOp:           noOp,
	}, nil
}

// Apply executes one PlannedChange atomically with CAS verification.
func (a *Adapter) Apply(ctx context.Context, change harness.PlannedChange) error {
	return harness.ApplyChange(ctx, change)
}

// Prune plans surgical removals of kit-owned files or mcpServers JSON keys.
func (a *Adapter) Prune(ctx context.Context, targets []harness.PruneTarget, target harness.Target) ([]harness.PlannedChange, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if _, _, err := harness.ResolveScopes(adapterName, target.ScopeFilter); err != nil {
		return nil, err
	}

	var changes []harness.PlannedChange
	for _, pt := range targets {
		if target.ScopeFilter != "" && pt.Scope != "" && pt.Scope != target.ScopeFilter {
			continue
		}
		key := paths.NormalizeLockKey(pt.LockKey)
		switch {
		case key == agentsMDLockKey || key == overrideLockKey:
			if (pt.Scope != "" && pt.Scope != harness.ScopeRepo) || strings.TrimSpace(target.RepoRoot) == "" {
				continue
			}
			ptNorm := pt
			ptNorm.Scope = harness.ScopeRepo
			ptNorm.LockKey = key
			ch, ok, err := harness.PlanPruneRepoRules(adapterName, ptNorm, target.RepoRoot, overrideLockKey)
			if err != nil {
				return nil, err
			}
			if ok {
				changes = append(changes, ch)
			}

		case key == configLockKey:
			if pt.Scope != "" && pt.Scope != harness.ScopeMachine {
				continue
			}
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			ch, ok, err := a.planPruneMCPJSON(harness.ScopeMachine, filepath.Join(home, ".kimi-code", "mcp.json"), pt, 0o600)
			if err != nil {
				return nil, err
			}
			if ok {
				changes = append(changes, ch)
			}

		case key == repoConfigLockKey:
			if (pt.Scope != "" && pt.Scope != harness.ScopeRepo) || strings.TrimSpace(target.RepoRoot) == "" {
				continue
			}
			ch, ok, err := a.planPruneMCPJSON(harness.ScopeRepo, filepath.Join(target.RepoRoot, ".kimi-code", "mcp.json"), pt, 0o644)
			if err != nil {
				return nil, err
			}
			if ok {
				changes = append(changes, ch)
			}

		case strings.HasPrefix(key, repoSkillsLockPref):
			if strings.TrimSpace(target.RepoRoot) == "" {
				continue
			}
			ch, found, err := harness.PlanPruneSkillFile(
				adapterName,
				harness.ScopeRepo,
				pt,
				filepath.Join(target.RepoRoot, ".agents", "skills"),
				repoSkillsLockPref,
			)
			if err != nil {
				return nil, err
			}
			if found {
				changes = append(changes, ch)
			}

		case strings.HasPrefix(key, skillsLockPref):
			if pt.Scope != "" && pt.Scope != harness.ScopeMachine {
				continue
			}
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			ch, found, err := harness.PlanPruneSkillFile(
				adapterName,
				harness.ScopeMachine,
				pt,
				filepath.Join(home, ".agents", "skills"),
				skillsLockPref,
			)
			if err != nil {
				return nil, err
			}
			if found {
				changes = append(changes, ch)
			}

		case strings.HasPrefix(key, repoAgentsLockPref):
			if strings.TrimSpace(target.RepoRoot) == "" {
				continue
			}
			ch, found, err := harness.PlanPruneAgentFile(
				adapterName,
				harness.ScopeRepo,
				pt,
				filepath.Join(target.RepoRoot, ".agents", "agents"),
				repoAgentsLockPref,
				".md",
			)
			if err != nil {
				return nil, err
			}
			if found {
				changes = append(changes, ch)
			}

		case strings.HasPrefix(key, agentsLockPref):
			if pt.Scope != "" && pt.Scope != harness.ScopeMachine {
				continue
			}
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			ch, found, err := harness.PlanPruneAgentFile(
				adapterName,
				harness.ScopeMachine,
				pt,
				filepath.Join(home, ".agents", "agents"),
				agentsLockPref,
				".md",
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

func (a *Adapter) planPruneMCPJSON(scope harness.Scope, cfgPath string, pt harness.PruneTarget, perm os.FileMode) (harness.PlannedChange, bool, error) {
	snap, err := atomicfile.ReadSnapshot(cfgPath)
	if err != nil {
		return harness.PlannedChange{}, false, err
	}
	if !snap.Exists {
		return harness.PlannedChange{}, false, nil
	}
	if pt.Mode == harness.ModeFile {
		return harness.PlannedChange{
			Scope:          scope,
			Mode:           harness.ModeFile,
			Path:           cfgPath,
			LockKey:        pt.LockKey,
			Adapter:        a.Name(),
			ExpectedSHA256: snap.SHA256,
			CurrentDigest:  snap.SHA256,
			Backup:         true,
			Delete:         true,
		}, true, nil
	}
	if len(pt.ManagedKeys) == 0 {
		return harness.PlannedChange{}, false, nil
	}
	rmKeys := append([]string(nil), pt.ManagedKeys...)
	sort.Strings(rmKeys)
	currentDigest := currentJSONSubtreeDigest(snap.Bytes, rmKeys)
	updated, err := formats.PatchJSON(snap.Bytes, []string{"mcpServers"}, nil, rmKeys)
	if err != nil {
		return harness.PlannedChange{}, false, fmt.Errorf("prune %s: %w", cfgPath, err)
	}
	if bytes.Equal(atomicfile.NormalizeLF(updated), atomicfile.NormalizeLF(snap.Bytes)) {
		return harness.PlannedChange{}, false, nil
	}
	return harness.PlannedChange{
		Scope:          scope,
		Mode:           harness.ModeSubtree,
		Path:           cfgPath,
		LockKey:        pt.LockKey,
		Adapter:        a.Name(),
		ManagedKeys:    rmKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		Perm:           perm,
		Backup:         true,
	}, true, nil
}

func buildKimiMCPEntry(name string, spec formats.MCPServerSpec) (map[string]any, error) {
	if err := harness.ValidateURLMCPNoEnvRefs(adapterName, name, spec); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.URL) != "" {
		return map[string]any{"url": spec.URL}, nil
	}
	if strings.TrimSpace(spec.Command) == "" {
		return nil, fmt.Errorf("mcp server %q must define command or url", name)
	}
	cmd, args := harness.WrapExecEnv(spec.Command, spec.Args, spec.EnvRefs)
	entry := map[string]any{"command": cmd}
	if len(args) > 0 {
		entry["args"] = args
	}
	return entry, nil
}

func currentJSONSubtreeDigest(raw []byte, keys []string) string {
	return harness.JSONSubtreeDigest(raw, []string{"mcpServers"}, keys)
}

type kimiAgentFrontmatter struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Tools       []string `yaml:"tools,omitempty"`
}

func renderKimiAgent(ag harness.AgentDoc) ([]byte, error) {
	fm := kimiAgentFrontmatter{
		Name:        ag.Name,
		Description: ag.Description,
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
				addTool("search_code")
				addTool("glob")
			case "edit":
				addTool("edit_file")
			case "write":
				addTool("write_file")
			case "shell":
				addTool("shell")
			case "web":
				addTool("web_search")
			}
		}
	}
	return harness.RenderMarkdownFrontmatter(fm, ag.Body)
}
