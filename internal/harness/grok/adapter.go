// Package grok implements the HarnessAdapter for Grok CLI, surgically managing
// [mcp_servers.<name>] tables in ~/.grok/config.toml via content-owned TOML
// section patching while preserving comments and foreign tables.
package grok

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
	adapterName     = "grok"
	configLockKey   = "~/.grok/config.toml"
	skillsLockPref  = "~/.agents/skills/"
	agentsMDLockKey = "AGENTS.md"
	overrideLockKey = "AGENTS.override.md"
)

// Adapter projects the vendor-neutral IRBundle onto Grok CLI targets.
type Adapter struct {
	lookPath func(string) (string, error)
}

// New returns a Grok HarnessAdapter using exec.LookPath for binary detection.
func New() *Adapter {
	return &Adapter{lookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares the features natively supported by Grok CLI.
func (a *Adapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{
		Rules:    true,
		Skills:   true,
		MCP:      true,
		Hooks:    false,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
}

// Surfaces declares all canonical repo and machine paths owned or inspected for Grok CLI.
func (a *Adapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		s.Instructions = append(s.Instructions,
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, agentsMDLockKey), LockKey: agentsMDLockKey, MarkerStyle: "html"},
			harness.InstructionSurface{Scope: harness.ScopeRepo, Path: filepath.Join(target.RepoRoot, overrideLockKey), LockKey: overrideLockKey, MarkerStyle: "file"},
		)
	}
	if includeMachine {
		if home, err := harness.ResolveHome(target); err == nil && home != "" {
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(home, ".grok", "config.toml"),
				LockKey:     configLockKey,
				Format:      "toml",
				SectionPath: []string{"mcp_servers"},
				Perm:        0o600,
			})
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".agents", "skills"),
				LockPrefix: skillsLockPref,
			})
		}
	}
	return s
}

// Detect checks whether the grok binary or ~/.grok directory exists.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	lp := a.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	res := harness.DetectResult{}
	if bin, err := lp("grok"); err == nil {
		res.BinaryPath = bin
		res.Installed = true
	}
	if home, err := harness.ResolveHome(target); err == nil {
		grokDir := filepath.Join(home, ".grok")
		cfgPath := filepath.Join(grokDir, "config.toml")
		if info, err := os.Stat(cfgPath); err == nil && !info.IsDir() {
			res.ConfigPath = cfgPath
			res.Installed = true
		} else if info, err := os.Stat(grokDir); err == nil && info.IsDir() {
			res.ConfigPath = grokDir
			res.Installed = true
		}
	}
	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "grok binary and config detected"
	case res.BinaryPath != "":
		res.Reason = "grok binary detected"
	case res.ConfigPath != "":
		res.Reason = "grok config directory detected"
	default:
		res.Reason = "grok binary and ~/.grok not found"
	}
	return res
}

type grokMCPTable struct {
	URL     string   `toml:"url,omitempty"`
	Command string   `toml:"command,omitempty"`
	Args    []string `toml:"args,omitempty"`
}

// Plan computes all idempotent PlannedChanges for Grok without mutating disk.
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
	}

	if includeMachine {
		home, err := harness.ResolveHome(target)
		if err != nil {
			return nil, err
		}

		active := harness.ActiveMCPs(bundle.UserMCPs)
		if len(active) > 0 {
			ch, err := a.planConfigTOML(active, home, target)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}

		machineSkills, err := harness.MergeAgentFallbackSkills(adapterName, bundle.Skills, bundle.Agents)
		if err != nil {
			return nil, err
		}
		if len(machineSkills) > 0 {
			skillChanges, err := harness.PlanSkillTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".agents", "skills"),
				skillsLockPref,
				machineSkills,
			)
			if err != nil {
				return nil, err
			}
			changes = append(changes, skillChanges...)
		}
	}

	return changes, nil
}

func (a *Adapter) planConfigTOML(mcps map[string]formats.MCPServerSpec, home string, target harness.Target) (harness.PlannedChange, error) {
	cfgPath := filepath.Join(home, ".grok", "config.toml")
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

		entry, canon, err := buildGrokMCPEntry(name, spec)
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

	staleTables := target.StaleKeys(harness.ScopeMachine, configLockKey, managedKeys)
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
		Scope:          harness.ScopeMachine,
		Mode:           harness.ModeSubtree,
		Path:           cfgPath,
		LockKey:        configLockKey,
		Adapter:        a.Name(),
		ManagedKeys:    managedKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     newContent,
		NewDigest:      newDigest,
		Perm:           0o600,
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
	wantRepo, wantMachine, err := harness.ResolveScopes(adapterName, target.ScopeFilter)
	if err != nil {
		return nil, err
	}

	var changes []harness.PlannedChange
	for _, pt := range targets {
		if target.ScopeFilter != "" && pt.Scope != "" && pt.Scope != target.ScopeFilter {
			continue
		}
		key := paths.NormalizeLockKey(pt.LockKey)
		switch {
		case wantRepo && (pt.Scope == "" || pt.Scope == harness.ScopeRepo) && (key == agentsMDLockKey || key == overrideLockKey):
			if strings.TrimSpace(target.RepoRoot) == "" {
				continue
			}
			ptNorm := pt
			ptNorm.LockKey = key
			ptNorm.Scope = harness.ScopeRepo
			ch, ok, err := harness.PlanPruneRepoRules(a.Name(), ptNorm, target.RepoRoot, overrideLockKey)
			if err != nil {
				return nil, err
			}
			if ok {
				changes = append(changes, ch)
			}

		case wantMachine && (pt.Scope == "" || pt.Scope == harness.ScopeMachine) && key == configLockKey:
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			cfgPath := filepath.Join(home, ".grok", "config.toml")
			snap, err := atomicfile.ReadSnapshot(cfgPath)
			if err != nil {
				return nil, err
			}
			if !snap.Exists {
				continue
			}
			if pt.Mode == harness.ModeFile {
				changes = append(changes, harness.PlannedChange{
					Scope:          harness.ScopeMachine,
					Mode:           harness.ModeFile,
					Path:           cfgPath,
					LockKey:        pt.LockKey,
					Adapter:        a.Name(),
					ExpectedSHA256: snap.SHA256,
					CurrentDigest:  snap.SHA256,
					Backup:         true,
					Delete:         true,
				})
				continue
			}
			if len(pt.ManagedKeys) == 0 {
				continue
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
				return nil, fmt.Errorf("prune %s: %w", cfgPath, err)
			}
			if bytes.Equal(atomicfile.NormalizeLF(updated), atomicfile.NormalizeLF(snap.Bytes)) {
				continue
			}
			changes = append(changes, harness.PlannedChange{
				Scope:          harness.ScopeMachine,
				Mode:           harness.ModeSubtree,
				Path:           cfgPath,
				LockKey:        pt.LockKey,
				Adapter:        a.Name(),
				ManagedKeys:    removeTables,
				ExpectedSHA256: snap.SHA256,
				CurrentDigest:  currentDigest,
				NewContent:     updated,
				Perm:           0o600,
				Backup:         true,
			})

		case wantMachine && (pt.Scope == "" || pt.Scope == harness.ScopeMachine) && strings.HasPrefix(key, skillsLockPref):
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			ptNorm := pt
			ptNorm.LockKey = key
			ch, found, err := harness.PlanPruneSkillFile(
				adapterName,
				harness.ScopeMachine,
				ptNorm,
				filepath.Join(home, ".agents", "skills"),
				skillsLockPref,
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

func buildGrokMCPEntry(name string, spec formats.MCPServerSpec) (grokMCPTable, map[string]any, error) {
	if err := harness.ValidateURLMCPNoEnvRefs(adapterName, name, spec); err != nil {
		return grokMCPTable{}, nil, err
	}
	if strings.TrimSpace(spec.URL) != "" {
		return grokMCPTable{URL: spec.URL}, map[string]any{"url": spec.URL}, nil
	}
	if strings.TrimSpace(spec.Command) == "" {
		return grokMCPTable{}, nil, fmt.Errorf("mcp server %q must define command or url", name)
	}
	cmd, args := harness.WrapExecEnv(spec.Command, spec.Args, spec.EnvRefs)
	tbl := grokMCPTable{
		Command: cmd,
		Args:    args,
	}
	canon := map[string]any{"command": cmd}
	if len(args) > 0 {
		canon["args"] = args
	}
	return tbl, canon, nil
}
