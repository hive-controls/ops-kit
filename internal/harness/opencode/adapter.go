// Package opencode implements the HarnessAdapter for OpenCode v2.3+, surgically
// patching ~/.config/opencode/opencode.jsonc at ["mcp", "servers"] via hujson while
// preserving comments, trailing commas, and foreign server entries.
package opencode

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	adapterName        = "opencode"
	configLockKey      = "~/.config/opencode/opencode.jsonc"
	repoConfigLockKey  = "opencode.jsonc"
	skillsLockPref     = "~/.config/opencode/skills/"
	repoSkillsLockPref = ".opencode/skills/"
	agentsLockPref     = "~/.config/opencode/agents/"
	repoAgentsLockPref = ".opencode/agents/"
	agentsMDLockKey    = "AGENTS.md"
	overrideLockKey    = "AGENTS.override.md"
)

// Adapter projects the vendor-neutral IRBundle onto OpenCode targets.
type Adapter struct {
	lookPath func(string) (string, error)
}

// New returns an OpenCode HarnessAdapter using exec.LookPath for binary detection.
func New() *Adapter {
	return &Adapter{lookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares the features natively supported by OpenCode.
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

// Surfaces declares all canonical repo and machine paths owned or inspected for OpenCode.
func (a *Adapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		s.Instructions = append(s.Instructions,
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, agentsMDLockKey), LockKey: agentsMDLockKey, MarkerStyle: "html"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, overrideLockKey), LockKey: overrideLockKey, MarkerStyle: "file"},
		)
		s.MCPs = append(s.MCPs,
			harness.MCPSurface{
				Scope:              harness.ScopeRepo,
				Path:               filepath.Join(target.RepoRoot, "opencode.jsonc"),
				LockKey:            repoConfigLockKey,
				Format:             "jsonc",
				SectionPath:        []string{"mcp", "servers"},
				LegacySectionPaths: [][]string{{"mcp"}},
				SkipContainerKeys:  []string{"servers"},
				Perm:               0o644,
			},
			harness.MCPSurface{
				Scope:              harness.ScopeRepo,
				Path:               filepath.Join(target.RepoRoot, "opencode.json"),
				LockKey:            "opencode.json",
				Format:             "json",
				SectionPath:        []string{"mcp", "servers"},
				LegacySectionPaths: [][]string{{"mcp"}},
				SkipContainerKeys:  []string{"servers"},
				InspectOnly:        true,
				Perm:               0o644,
			},
		)
		s.Skills = append(s.Skills, harness.SkillSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".opencode", "skills"),
			LockPrefix: ".opencode/skills/",
		})
		s.Agents = append(s.Agents, harness.AgentSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".opencode", "agents"),
			LockPrefix: repoAgentsLockPref,
			Ext:        ".md",
		})
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs,
				harness.MCPSurface{
					Scope:              harness.ScopeMachine,
					Path:               filepath.Join(home, ".config", "opencode", "opencode.jsonc"),
					LockKey:            configLockKey,
					Format:             "jsonc",
					SectionPath:        []string{"mcp", "servers"},
					LegacySectionPaths: [][]string{{"mcp"}},
					SkipContainerKeys:  []string{"servers"},
					Perm:               0o600,
				},
				harness.MCPSurface{
					Scope:              harness.ScopeMachine,
					Path:               filepath.Join(home, ".config", "opencode", "opencode.json"),
					LockKey:            "~/.config/opencode/opencode.json",
					Format:             "json",
					SectionPath:        []string{"mcp", "servers"},
					LegacySectionPaths: [][]string{{"mcp"}},
					SkipContainerKeys:  []string{"servers"},
					InspectOnly:        true,
					Perm:               0o600,
				},
			)
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".config", "opencode", "skills"),
				LockPrefix: "~/.config/opencode/skills/",
			})
			s.Agents = append(s.Agents, harness.AgentSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".config", "opencode", "agents"),
				LockPrefix: agentsLockPref,
				Ext:        ".md",
			})
		}
	}
	return s
}

// Detect checks whether the opencode binary or ~/.config/opencode/opencode.jsonc exists.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	lp := a.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	res := harness.DetectResult{}
	if bin, err := lp("opencode"); err == nil {
		res.BinaryPath = bin
		res.Installed = true
	}
	if home, err := harness.ResolveHome(target); err == nil {
		cfgPath := filepath.Join(home, ".config", "opencode", "opencode.jsonc")
		if info, err := os.Stat(cfgPath); err == nil && !info.IsDir() {
			res.ConfigPath = cfgPath
			res.Installed = true
		}
	}
	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "opencode binary and config detected"
	case res.BinaryPath != "":
		res.Reason = "opencode binary detected"
	case res.ConfigPath != "":
		res.Reason = "opencode config detected"
	default:
		res.Reason = "opencode binary and ~/.config/opencode/opencode.jsonc not found"
	}
	return res
}

// Plan computes all idempotent PlannedChanges for OpenCode without mutating disk.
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
			ch, err := a.planConfigJSONC(
				harness.ScopeRepo,
				filepath.Join(target.RepoRoot, "opencode.jsonc"),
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
				filepath.Join(target.RepoRoot, ".opencode", "skills"),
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
				filepath.Join(target.RepoRoot, ".opencode", "agents"),
				repoAgentsLockPref,
				".md",
				bundle.RepoAgents,
				renderOpenCodeAgent,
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
			ch, err := a.planConfigJSONC(
				harness.ScopeMachine,
				filepath.Join(home, ".config", "opencode", "opencode.jsonc"),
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
				filepath.Join(home, ".config", "opencode", "skills"),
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
				filepath.Join(home, ".config", "opencode", "agents"),
				agentsLockPref,
				".md",
				bundle.Agents,
				renderOpenCodeAgent,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, agentChanges...)
		}
	}

	return changes, nil
}

func (a *Adapter) planConfigJSONC(scope harness.Scope, cfgPath, lockKey string, mcps map[string]formats.MCPServerSpec, target harness.Target, perm os.FileMode) (harness.PlannedChange, error) {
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
		entry, err := buildOpenCodeMCPEntry(name, mcps[name])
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
	currentDigest := currentJSONCSubtreeDigest(snap.Bytes, digestKeys)

	noOp := snap.Exists && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		updated, err := formats.PatchJSONC(snap.Bytes, []string{"mcp", "servers"}, owned, staleKeys)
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

// Prune plans surgical removals of kit-owned files or JSONC mcp.servers entries.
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
			ch, ok, err := a.planPruneConfigJSONC(harness.ScopeMachine, filepath.Join(home, ".config", "opencode", "opencode.jsonc"), pt, 0o600)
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
			ch, ok, err := a.planPruneConfigJSONC(harness.ScopeRepo, filepath.Join(target.RepoRoot, "opencode.jsonc"), pt, 0o644)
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
				filepath.Join(target.RepoRoot, ".opencode", "skills"),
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
				filepath.Join(home, ".config", "opencode", "skills"),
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
				filepath.Join(target.RepoRoot, ".opencode", "agents"),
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
				filepath.Join(home, ".config", "opencode", "agents"),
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

func (a *Adapter) planPruneConfigJSONC(scope harness.Scope, cfgPath string, pt harness.PruneTarget, perm os.FileMode) (harness.PlannedChange, bool, error) {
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
	currentDigest := currentJSONCSubtreeDigest(snap.Bytes, rmKeys)
	updated, err := formats.PatchJSONC(snap.Bytes, []string{"mcp", "servers"}, nil, rmKeys)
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

func buildOpenCodeMCPEntry(name string, spec formats.MCPServerSpec) (map[string]any, error) {
	if err := harness.ValidateURLMCPNoEnvRefs(adapterName, name, spec); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.URL) != "" {
		return map[string]any{
			"type": "remote",
			"url":  spec.URL,
		}, nil
	}
	if strings.TrimSpace(spec.Command) == "" {
		return nil, fmt.Errorf("mcp server %q must define command or url", name)
	}

	cmd, args := harness.WrapExecEnv(spec.Command, spec.Args, spec.EnvRefs)
	commandArr := make([]string, 0, 1+len(args))
	commandArr = append(commandArr, cmd)
	commandArr = append(commandArr, args...)

	return map[string]any{
		"type":    "local",
		"command": commandArr,
	}, nil
}

func currentJSONCSubtreeDigest(raw []byte, keys []string) string {
	if len(bytes.TrimSpace(raw)) == 0 || len(keys) == 0 {
		return ""
	}
	// hujson.Standardize mutates its input slice in place; copy first so snap.Bytes keeps comments.
	buf := append([]byte(nil), raw...)
	std, err := hujson.Standardize(buf)
	if err != nil {
		return ""
	}
	return harness.JSONSubtreeDigest(std, []string{"mcp", "servers"}, keys)
}

type opencodeAgentFrontmatter struct {
	Description string            `yaml:"description"`
	Mode        string            `yaml:"mode"`
	Permission  map[string]string `yaml:"permission,omitempty"`
}

func renderOpenCodeAgent(ag harness.AgentDoc) ([]byte, error) {
	mode := ag.Mode
	if mode == "" {
		mode = "subagent"
	}
	fm := opencodeAgentFrontmatter{
		Description: ag.Description,
		Mode:        mode,
	}
	perm := map[string]string{}
	toolSet := make(map[string]bool, len(ag.Tools))
	for _, t := range ag.Tools {
		toolSet[t] = true
	}
	if ag.ReadOnly {
		perm["edit"] = "deny"
		perm["bash"] = "deny"
		if !toolSet["web"] {
			perm["webfetch"] = "deny"
		}
	} else if len(ag.Tools) > 0 {
		if !toolSet["edit"] && !toolSet["write"] {
			perm["edit"] = "deny"
		}
		if !toolSet["shell"] {
			perm["bash"] = "deny"
		}
		if !toolSet["web"] {
			perm["webfetch"] = "deny"
		}
	}
	if len(perm) > 0 {
		fm.Permission = perm
	}
	return harness.RenderMarkdownFrontmatter(fm, ag.Body)
}
