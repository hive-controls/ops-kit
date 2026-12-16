// Package codex implements the HarnessAdapter for OpenAI Codex CLI, surgically
// managing [mcp_servers.<name>] tables in ~/.codex/config.toml via content-owned
// TOML section patching without comment markers, and managing only kit.lock-owned
// agent files in .codex/agents/ and ~/.codex/agents/ while preserving all foreign .toml files.
package codex

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	adapterName        = "codex"
	configLockKey      = "~/.codex/config.toml"
	repoConfigLockKey  = ".codex/config.toml"
	skillsLockPref     = "~/.codex/skills/"
	repoSkillsLockPref = ".codex/skills/"
	agentsLockPref     = "~/.codex/agents/"
	repoAgentsLockPref = ".codex/agents/"
	agentsMDLockKey    = "AGENTS.md"
	overrideLockKey    = "AGENTS.override.md"
)

// Adapter projects the vendor-neutral IRBundle onto Codex CLI targets.
type Adapter struct {
	lookPath func(string) (string, error)
}

// New returns a Codex HarnessAdapter using exec.LookPath for binary detection.
func New() *Adapter {
	return &Adapter{lookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares the features natively supported by Codex CLI.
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

// Surfaces declares all canonical repo and machine paths owned or inspected for Codex CLI.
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
			Path:        filepath.Join(target.RepoRoot, ".codex", "config.toml"),
			LockKey:     repoConfigLockKey,
			Format:      "toml",
			SectionPath: []string{"mcp_servers"},
			Perm:        0o644,
		})
		s.Hooks = append(s.Hooks,
			harness.HookSurface{
				Scope:       harness.ScopeRepo,
				Path:        filepath.Join(target.RepoRoot, ".codex", "config.toml"),
				LockKey:     repoConfigLockKey,
				Kind:        "codex_toml",
				InspectOnly: true,
				Perm:        0o644,
			},
			harness.HookSurface{
				Scope:       harness.ScopeRepo,
				Path:        filepath.Join(target.RepoRoot, ".codex", "hooks.json"),
				LockKey:     ".codex/hooks.json",
				Kind:        "claude_json",
				SectionPath: []string{"hooks"},
				InspectOnly: true,
				Perm:        0o644,
			},
		)
		s.Skills = append(s.Skills, harness.SkillSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".codex", "skills"),
			LockPrefix: ".codex/skills/",
		})
		s.Agents = append(s.Agents, harness.AgentSurface{
			Scope:      harness.ScopeRepo,
			Dir:        filepath.Join(target.RepoRoot, ".codex", "agents"),
			LockPrefix: repoAgentsLockPref,
			Ext:        ".toml",
		})
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".codex", "config.toml"),
				LockKey:     configLockKey,
				Format:      "toml",
				SectionPath: []string{"mcp_servers"},
				Perm:        0o600,
			})
			s.Hooks = append(s.Hooks,
				harness.HookSurface{
					Scope:       harness.ScopeMachine,
					Path:        filepath.Join(home, ".codex", "config.toml"),
					LockKey:     configLockKey,
					Kind:        "codex_toml",
					InspectOnly: true,
					Perm:        0o600,
				},
				harness.HookSurface{
					Scope:       harness.ScopeMachine,
					Path:        filepath.Join(home, ".codex", "hooks.json"),
					LockKey:     "~/.codex/hooks.json",
					Kind:        "claude_json",
					SectionPath: []string{"hooks"},
					InspectOnly: true,
					Perm:        0o600,
				},
			)
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".codex", "skills"),
				LockPrefix: "~/.codex/skills/",
			})
			s.Agents = append(s.Agents, harness.AgentSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".codex", "agents"),
				LockPrefix: agentsLockPref,
				Ext:        ".toml",
			})
		}
	}
	return s
}

// Detect checks whether the codex binary or ~/.codex/config.toml / ~/.codex exists.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	lp := a.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	res := harness.DetectResult{}
	if bin, err := lp("codex"); err == nil {
		res.BinaryPath = bin
		res.Installed = true
	}
	if home, err := harness.ResolveHome(target); err == nil {
		cfgPath := filepath.Join(home, ".codex", "config.toml")
		codexDir := filepath.Join(home, ".codex")
		if info, err := os.Stat(cfgPath); err == nil && !info.IsDir() {
			res.ConfigPath = cfgPath
			res.Installed = true
		} else if info, err := os.Stat(codexDir); err == nil && info.IsDir() {
			res.ConfigPath = codexDir
			res.Installed = true
		}
	}
	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "codex binary and config detected"
	case res.BinaryPath != "":
		res.Reason = "codex binary detected"
	case res.ConfigPath != "":
		res.Reason = "codex config directory detected"
	default:
		res.Reason = "codex binary and ~/.codex not found"
	}
	return res
}

type codexMCPTable struct {
	URL     string   `toml:"url,omitempty"`
	Command string   `toml:"command,omitempty"`
	Args    []string `toml:"args,omitempty"`
	EnvVars []string `toml:"env_vars,omitempty"`
}

// Plan computes all idempotent PlannedChanges for Codex without mutating disk.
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
			ch, err := a.planConfigTOML(
				harness.ScopeRepo,
				filepath.Join(target.RepoRoot, ".codex", "config.toml"),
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
				filepath.Join(target.RepoRoot, ".codex", "skills"),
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
				filepath.Join(target.RepoRoot, ".codex", "agents"),
				repoAgentsLockPref,
				".toml",
				bundle.RepoAgents,
				renderCodexAgent,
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
			ch, err := a.planConfigTOML(
				harness.ScopeMachine,
				filepath.Join(home, ".codex", "config.toml"),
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
				filepath.Join(home, ".codex", "skills"),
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
				filepath.Join(home, ".codex", "agents"),
				agentsLockPref,
				".toml",
				bundle.Agents,
				renderCodexAgent,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, agentChanges...)
		}
	}

	return changes, nil
}

func (a *Adapter) planConfigTOML(scope harness.Scope, cfgPath, lockKey string, mcps map[string]formats.MCPServerSpec, target harness.Target, perm os.FileMode) (harness.PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(cfgPath)
	if err != nil {
		return harness.PlannedChange{}, err
	}

	names := make([]string, 0, len(mcps))
	for name := range mcps {
		names = append(names, name)
	}
	sort.Strings(names)

	ownedTables := make(map[string]string, len(names))
	desiredMap := make(map[string]any, len(names))
	managedKeys := make([]string, 0, len(names))

	for _, name := range names {
		spec := mcps[name]
		tblKey := formats.TOMLMCPTableKey("mcp_servers", name)
		managedKeys = append(managedKeys, tblKey)

		entry, canon, err := buildCodexMCPEntry(name, spec)
		if err != nil {
			return harness.PlannedChange{}, err
		}
		snippet, err := harness.RenderTOMLTable(tblKey, entry)
		if err != nil {
			return harness.PlannedChange{}, fmt.Errorf("render TOML table %s: %w", tblKey, err)
		}
		ownedTables[tblKey] = snippet
		desiredMap[name] = canon
	}
	sort.Strings(managedKeys)

	staleTables := target.StaleKeys(scope, lockKey, managedKeys)
	digestNames := make([]string, 0, len(names)+len(staleTables))
	digestNames = append(digestNames, names...)
	for i, tbl := range staleTables {
		staleTables[i] = formats.TOMLMCPTableKey("mcp_servers", tbl)
		digestNames = append(digestNames, formats.TOMLMCPServerName("mcp_servers", staleTables[i]))
	}

	newDigest, err := formats.CanonicalHash(desiredMap)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	currentDigest := harness.TOMLSubtreeDigest(snap.Bytes, "mcp_servers", digestNames)

	noOp := snap.Exists && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		updated, err := formats.PatchTOML(snap.Bytes, ownedTables, staleTables)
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

// Prune plans surgical removals of kit-owned files or TOML tables without disturbing foreign content.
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
			ch, ok, err := a.planPruneConfigTOML(harness.ScopeMachine, filepath.Join(home, ".codex", "config.toml"), pt, 0o600)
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
			ch, ok, err := a.planPruneConfigTOML(harness.ScopeRepo, filepath.Join(target.RepoRoot, ".codex", "config.toml"), pt, 0o644)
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
				filepath.Join(target.RepoRoot, ".codex", "skills"),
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
				filepath.Join(home, ".codex", "skills"),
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
				filepath.Join(target.RepoRoot, ".codex", "agents"),
				repoAgentsLockPref,
				".toml",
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
				filepath.Join(home, ".codex", "agents"),
				agentsLockPref,
				".toml",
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

func (a *Adapter) planPruneConfigTOML(scope harness.Scope, cfgPath string, pt harness.PruneTarget, perm os.FileMode) (harness.PlannedChange, bool, error) {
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
	removeTables := make([]string, 0, len(pt.ManagedKeys))
	removeNames := make([]string, 0, len(pt.ManagedKeys))
	for _, k := range pt.ManagedKeys {
		tbl := formats.TOMLMCPTableKey("mcp_servers", k)
		removeTables = append(removeTables, tbl)
		removeNames = append(removeNames, formats.TOMLMCPServerName("mcp_servers", tbl))
	}
	sort.Strings(removeTables)
	currentDigest := harness.TOMLSubtreeDigest(snap.Bytes, "mcp_servers", removeNames)
	updated, err := formats.PatchTOML(snap.Bytes, nil, removeTables)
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
		ManagedKeys:    removeTables,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		Perm:           perm,
		Backup:         true,
	}, true, nil
}

func buildCodexMCPEntry(name string, spec formats.MCPServerSpec) (codexMCPTable, map[string]any, error) {
	if err := harness.ValidateURLMCPNoEnvRefs(adapterName, name, spec); err != nil {
		return codexMCPTable{}, nil, err
	}
	if strings.TrimSpace(spec.URL) != "" {
		tbl := codexMCPTable{URL: spec.URL}
		canon := map[string]any{"url": spec.URL}
		return tbl, canon, nil
	}
	if strings.TrimSpace(spec.Command) == "" {
		return codexMCPTable{}, nil, fmt.Errorf("mcp server %q must define command or url", name)
	}

	envVarSet := map[string]struct{}{}
	var wrappedSecrets []string

	refKeys := make([]string, 0, len(spec.EnvRefs))
	for k := range spec.EnvRefs {
		refKeys = append(refKeys, k)
	}
	sort.Strings(refKeys)

	for _, k := range refKeys {
		ref := strings.TrimSpace(spec.EnvRefs[k])
		if ref == "env."+k {
			envVarSet[k] = struct{}{}
		} else if ref != "" {
			wrappedSecrets = append(wrappedSecrets, k)
		}
	}

	envVars := make([]string, 0, len(envVarSet))
	for v := range envVarSet {
		envVars = append(envVars, v)
	}
	sort.Strings(envVars)

	cmd := spec.Command
	args := append([]string(nil), spec.Args...)
	if len(wrappedSecrets) > 0 {
		wrappedArgs := make([]string, 0, 2+2*len(wrappedSecrets)+1+len(args))
		wrappedArgs = append(wrappedArgs, "exec-env")
		for _, k := range wrappedSecrets {
			wrappedArgs = append(wrappedArgs, "--secret", k)
		}
		wrappedArgs = append(wrappedArgs, "--", cmd)
		wrappedArgs = append(wrappedArgs, args...)
		cmd = "opskit"
		args = wrappedArgs
	}

	tbl := codexMCPTable{
		Command: cmd,
		Args:    args,
		EnvVars: envVars,
	}
	canon := map[string]any{"command": cmd}
	if len(args) > 0 {
		canon["args"] = args
	}
	if len(envVars) > 0 {
		canon["env_vars"] = envVars
	}
	return tbl, canon, nil
}

type codexAgentTOML struct {
	Name                  string `toml:"name"`
	Description           string `toml:"description"`
	SandboxMode           string `toml:"sandbox_mode,omitempty"`
	ModelReasoningEffort  string `toml:"model_reasoning_effort,omitempty"`
	DeveloperInstructions string `toml:"developer_instructions"`
}

func renderCodexAgent(ag harness.AgentDoc) ([]byte, error) {
	doc := codexAgentTOML{
		Name:                  ag.Name,
		Description:           ag.Description,
		DeveloperInstructions: strings.TrimRight(strings.ReplaceAll(ag.Body, "\r\n", "\n"), "\n"),
	}
	if ag.ReadOnly {
		doc.SandboxMode = "read-only"
	}
	if ag.ModelTier != "" && ag.ModelTier != "inherit" {
		doc.ModelReasoningEffort = ag.ModelTier
	}
	raw, err := toml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal codex agent TOML: %w", err)
	}
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	return []byte(norm), nil
}
