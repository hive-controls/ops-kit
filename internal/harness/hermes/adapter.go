// Package hermes implements the HarnessAdapter for Hermes Agent, resolving the active
// profile from ~/.hermes/active_profile, surgically patching config.yaml under mcp_servers
// via yaml.Node, and splicing SOUL.md inside <!-- opskit:begin -->...<!-- opskit:end --> markers.
package hermes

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
	adapterName     = "hermes"
	agentsMDLockKey = "AGENTS.md"
	overrideLockKey = "AGENTS.override.md"
	skillsLockPref  = "~/.hermes/skills/"
)

// Adapter projects the vendor-neutral IRBundle onto Hermes targets.
type Adapter struct {
	lookPath func(string) (string, error)
}

// New returns a Hermes HarnessAdapter using exec.LookPath for binary detection.
func New() *Adapter {
	return &Adapter{lookPath: exec.LookPath}
}

// Name returns the canonical adapter identifier.
func (a *Adapter) Name() string { return adapterName }

// Capabilities declares the features natively supported by Hermes.
func (a *Adapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{
		Rules:    true,
		Skills:   true,
		MCP:      true,
		Hooks:    false,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
}

// Surfaces declares all canonical repo and machine paths owned or inspected for Hermes.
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
			profileDir, lockPrefix := resolveActiveProfileDir(home)
			s.Instructions = append(s.Instructions, harness.InstructionSurface{
				Scope:       harness.ScopeMachine,
				Path:        filepath.Join(profileDir, "SOUL.md"),
				LockKey:     lockPrefix + "/SOUL.md",
				MarkerStyle: "html",
			})
			activeCfg := filepath.Join(profileDir, "config.yaml")
			s.MCPs = append(s.MCPs, harness.MCPSurface{
				Scope:       harness.ScopeMachine,
				Path:        activeCfg,
				LockKey:     lockPrefix + "/config.yaml",
				Format:      "yaml",
				SectionPath: []string{"mcp_servers"},
				Perm:        0o600,
			})
			rootCfg := filepath.Join(home, ".hermes", "config.yaml")
			if filepath.Clean(rootCfg) != filepath.Clean(activeCfg) {
				s.MCPs = append(s.MCPs, harness.MCPSurface{
					Scope:       harness.ScopeMachine,
					Path:        rootCfg,
					LockKey:     "~/.hermes/config.yaml",
					Format:      "yaml",
					SectionPath: []string{"mcp_servers"},
					Perm:        0o600,
				})
			}
			s.Skills = append(s.Skills, harness.SkillSurface{
				Scope:      harness.ScopeMachine,
				Dir:        filepath.Join(home, ".hermes", "skills"),
				LockPrefix: skillsLockPref,
			})
		}
	}
	return s
}

// Detect checks whether the hermes binary or ~/.hermes directory exists.
func (a *Adapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	lp := a.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	res := harness.DetectResult{}
	if bin, err := lp("hermes"); err == nil {
		res.BinaryPath = bin
		res.Installed = true
	}
	if home, err := harness.ResolveHome(target); err == nil {
		hermesDir := filepath.Join(home, ".hermes")
		if info, err := os.Stat(hermesDir); err == nil && info.IsDir() {
			profileDir, _ := resolveActiveProfileDir(home)
			cfgPath := filepath.Join(profileDir, "config.yaml")
			if cfgInfo, err := os.Stat(cfgPath); err == nil && !cfgInfo.IsDir() {
				res.ConfigPath = cfgPath
			} else {
				res.ConfigPath = hermesDir
			}
			res.Installed = true
		}
	}
	switch {
	case res.BinaryPath != "" && res.ConfigPath != "":
		res.Reason = "hermes binary and config detected"
	case res.BinaryPath != "":
		res.Reason = "hermes binary detected"
	case res.ConfigPath != "":
		res.Reason = "hermes directory detected"
	default:
		res.Reason = "hermes binary and ~/.hermes not found"
	}
	return res
}

// Plan computes all idempotent PlannedChanges for Hermes without mutating disk.
func (a *Adapter) Plan(ctx context.Context, bundle harness.IRBundle, target harness.Target) ([]harness.PlannedChange, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	includeRepo := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo
	includeMachine := target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine

	var changes []harness.PlannedChange

	if includeRepo && strings.TrimSpace(target.RepoRoot) != "" {
		if ch, ok, err := harness.PlanRepoRules(a.Name(), bundle, target.RepoRoot, overrideLockKey); err != nil {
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
		profileDir, lockPrefix := resolveActiveProfileDir(home)

		active := harness.ActiveMCPs(bundle.UserMCPs)
		if len(active) > 0 {
			ch, err := a.planConfigYAML(active, profileDir, lockPrefix, target)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}

		if len(bundle.MachineRules) > 0 {
			ch, ok, err := a.planSoulMD(bundle.MachineRules, profileDir, lockPrefix)
			if err != nil {
				return nil, err
			}
			if ok {
				changes = append(changes, ch)
			}
		}

		machineSkills, err := harness.MergeAgentFallbackSkills(adapterName, bundle.Skills, bundle.Agents)
		if err != nil {
			return nil, err
		}
		if len(machineSkills) > 0 {
			skillChanges, err := harness.PlanSkillTree(
				adapterName,
				harness.ScopeMachine,
				filepath.Join(home, ".hermes", "skills"),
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

func (a *Adapter) planConfigYAML(mcps map[string]formats.MCPServerSpec, profileDir, lockPrefix string, target harness.Target) (harness.PlannedChange, error) {
	cfgPath := filepath.Join(profileDir, "config.yaml")
	lockKey := lockPrefix + "/config.yaml"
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
		entry, err := buildHermesMCPEntry(name, mcps[name])
		if err != nil {
			return harness.PlannedChange{}, err
		}
		owned[name] = entry
	}

	staleKeys := target.StaleKeys(harness.ScopeMachine, lockKey, managedKeys)
	digestKeys := make([]string, 0, len(managedKeys)+len(staleKeys))
	digestKeys = append(digestKeys, managedKeys...)
	digestKeys = append(digestKeys, staleKeys...)

	newDigest, err := formats.CanonicalHash(owned)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	currentDigest := harness.YAMLSubtreeDigest(snap.Bytes, []string{"mcp_servers"}, digestKeys)

	noOp := snap.Exists && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		updated, err := formats.PatchYAML(snap.Bytes, []string{"mcp_servers"}, owned, staleKeys)
		if err != nil {
			return harness.PlannedChange{}, fmt.Errorf("patch %s: %w", cfgPath, err)
		}
		newContent = updated
	}

	return harness.PlannedChange{
		Scope:          harness.ScopeMachine,
		Mode:           harness.ModeSubtree,
		Path:           cfgPath,
		LockKey:        lockKey,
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

func (a *Adapter) planSoulMD(rules []harness.RuleDoc, profileDir, lockPrefix string) (harness.PlannedChange, bool, error) {
	rendered := harness.RenderRulesBytes(rules)
	if len(rendered) == 0 {
		return harness.PlannedChange{}, false, nil
	}
	block := harness.FormatRuleBlock(string(rendered))

	soulPath := filepath.Join(profileDir, "SOUL.md")
	lockKey := lockPrefix + "/SOUL.md"
	snap, err := atomicfile.ReadSnapshot(soulPath)
	if err != nil {
		return harness.PlannedChange{}, false, err
	}

	newDigest := atomicfile.SHA256Hex([]byte(block))
	var currentDigest string
	if snap.Exists {
		if existingBlock, ok := harness.ExtractRuleBlock(snap.Bytes); ok {
			currentDigest = atomicfile.SHA256Hex([]byte(existingBlock))
		}
	}

	noOp := snap.Exists && currentDigest == newDigest
	var newContent []byte
	if !noOp {
		updated, err := harness.SpliceRuleBlock(snap.Bytes, block)
		if err != nil {
			return harness.PlannedChange{}, false, fmt.Errorf("splice %s: %w", soulPath, err)
		}
		newContent = updated
	}

	return harness.PlannedChange{
		Scope:          harness.ScopeMachine,
		Mode:           harness.ModeSubtree,
		Path:           soulPath,
		LockKey:        lockKey,
		Adapter:        a.Name(),
		ManagedKeys:    []string{"opskit"},
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     newContent,
		NewDigest:      newDigest,
		Perm:           0o644,
		Backup:         true,
		NoOp:           noOp,
	}, true, nil
}

// Apply executes one PlannedChange atomically with CAS verification.
func (a *Adapter) Apply(ctx context.Context, change harness.PlannedChange) error {
	return harness.ApplyChange(ctx, change)
}

// Prune plans surgical removals of kit-owned files, YAML mcp_servers entries, or SOUL.md marker blocks.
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

		case wantMachine && (pt.Scope == "" || pt.Scope == harness.ScopeMachine) && isHermesConfigLockKey(key):
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			cfgPath, err := resolveHermesHomeLockPath(home, key)
			if err != nil {
				return nil, err
			}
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
			rmKeys := append([]string(nil), pt.ManagedKeys...)
			sort.Strings(rmKeys)
			currentDigest := harness.YAMLSubtreeDigest(snap.Bytes, []string{"mcp_servers"}, rmKeys)
			updated, err := formats.PatchYAML(snap.Bytes, []string{"mcp_servers"}, nil, rmKeys)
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
				ManagedKeys:    rmKeys,
				ExpectedSHA256: snap.SHA256,
				CurrentDigest:  currentDigest,
				NewContent:     updated,
				Perm:           0o600,
				Backup:         true,
			})

		case wantMachine && (pt.Scope == "" || pt.Scope == harness.ScopeMachine) && isHermesSoulLockKey(key):
			home, err := harness.ResolveHome(target)
			if err != nil {
				return nil, err
			}
			soulPath, err := resolveHermesHomeLockPath(home, key)
			if err != nil {
				return nil, err
			}
			snap, err := atomicfile.ReadSnapshot(soulPath)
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
					Path:           soulPath,
					LockKey:        pt.LockKey,
					Adapter:        a.Name(),
					ExpectedSHA256: snap.SHA256,
					CurrentDigest:  snap.SHA256,
					Backup:         true,
					Delete:         true,
				})
				continue
			}
			var currentDigest string
			if existingBlock, ok := harness.ExtractRuleBlock(snap.Bytes); ok {
				currentDigest = atomicfile.SHA256Hex([]byte(existingBlock))
			}
			updated, changed, emptyAfter, err := harness.RemoveRuleBlock(snap.Bytes)
			if err != nil {
				return nil, fmt.Errorf("prune %s: %w", soulPath, err)
			}
			if !changed {
				continue
			}
			if emptyAfter {
				changes = append(changes, harness.PlannedChange{
					Scope:          harness.ScopeMachine,
					Mode:           harness.ModeSubtree,
					Path:           soulPath,
					LockKey:        pt.LockKey,
					Adapter:        a.Name(),
					ManagedKeys:    []string{"opskit"},
					ExpectedSHA256: snap.SHA256,
					CurrentDigest:  currentDigest,
					Backup:         true,
					Delete:         true,
				})
				continue
			}
			changes = append(changes, harness.PlannedChange{
				Scope:          harness.ScopeMachine,
				Mode:           harness.ModeSubtree,
				Path:           soulPath,
				LockKey:        pt.LockKey,
				Adapter:        a.Name(),
				ManagedKeys:    []string{"opskit"},
				ExpectedSHA256: snap.SHA256,
				CurrentDigest:  currentDigest,
				NewContent:     updated,
				Perm:           0o644,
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
				filepath.Join(home, ".hermes", "skills"),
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

// ActiveProfileConfigPath reads <homeDir>/.hermes/active_profile and returns the valid
// active profile name and its config.yaml path. Empty strings are returned when no valid
// named active profile is configured.
func ActiveProfileConfigPath(homeDir string) (profileName, configPath string) {
	if strings.TrimSpace(homeDir) == "" {
		return "", ""
	}
	hermesDir := filepath.Join(homeDir, ".hermes")
	raw, err := os.ReadFile(filepath.Join(hermesDir, "active_profile"))
	if err != nil {
		return "", ""
	}
	profile := strings.TrimSpace(string(raw))
	if profile == "" || profile == "." || profile == ".." || strings.ContainsAny(profile, `/\`) {
		return "", ""
	}
	return profile, filepath.Join(hermesDir, "profiles", profile, "config.yaml")
}

// resolveActiveProfileDir reads ~/.hermes/active_profile and returns the active profile
// directory and its normalized lock key prefix ("~/.hermes/profiles/<p>" or "~/.hermes").
func resolveActiveProfileDir(home string) (string, string) {
	hermesDir := filepath.Join(home, ".hermes")
	profile, cfgPath := ActiveProfileConfigPath(home)
	if profile == "" {
		return hermesDir, "~/.hermes"
	}
	profileDir := filepath.Dir(cfgPath)
	if info, err := os.Stat(profileDir); err == nil && info.IsDir() {
		return profileDir, "~/.hermes/profiles/" + profile
	}
	return hermesDir, "~/.hermes"
}

func isHermesConfigLockKey(key string) bool {
	if key == "~/.hermes/config.yaml" {
		return true
	}
	return strings.HasPrefix(key, "~/.hermes/profiles/") && strings.HasSuffix(key, "/config.yaml")
}

func isHermesSoulLockKey(key string) bool {
	if key == "~/.hermes/SOUL.md" {
		return true
	}
	return strings.HasPrefix(key, "~/.hermes/profiles/") && strings.HasSuffix(key, "/SOUL.md")
}

func resolveHermesHomeLockPath(home, lockKey string) (string, error) {
	rel := strings.TrimPrefix(lockKey, "~/")
	if err := harness.ValidateRelativeSubpath(rel, ".hermes"); err != nil {
		return "", err
	}
	return filepath.Join(home, filepath.FromSlash(rel)), nil
}

func buildHermesMCPEntry(name string, spec formats.MCPServerSpec) (map[string]any, error) {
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
