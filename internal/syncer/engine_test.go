package syncer_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// fakeAdapter is a controllable HarnessAdapter supporting both ModeFile (repo AGENTS.md + extra files)
// and ModeSubtree (machine shared JSON config with kit-owned mcpServers + foreign keys).
type fakeAdapter struct {
	name            string
	notInstalled    bool
	repoFiles       map[string]string // relPath -> content (if nil, uses AGENTS.md from baseline)
	agentsContent   string
	emitAgents      bool
	emitMachineMCPs bool
	machineRelPath  string // e.g. ".fake-harness.json"
	applyWrites     int
	beforeApplyHook func(ch harness.PlannedChange) error
	seenBundles     []harness.IRBundle
	emptyDigestKey  string // repo lock key for a (wrong) planned removal that carries no content digest
}

func (f *fakeAdapter) Name() string { return f.name }

func (f *fakeAdapter) Detect(_ context.Context, _ harness.Target) harness.DetectResult {
	return harness.DetectResult{Installed: !f.notInstalled}
}

func (f *fakeAdapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{
		Rules:    true,
		Skills:   true,
		MCP:      true,
		Hooks:    false,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
}

func (f *fakeAdapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	var s harness.HarnessSurfaces
	if (target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo) && target.RepoRoot != "" {
		if f.emitAgents {
			s.Instructions = append(s.Instructions, harness.InstructionSurface{
				Scope:   harness.ScopeRepo,
				Path:    filepath.Join(target.RepoRoot, "AGENTS.md"),
				LockKey: "AGENTS.md",
			})
		}
		for rel := range f.repoFiles {
			s.Instructions = append(s.Instructions, harness.InstructionSurface{
				Scope:   harness.ScopeRepo,
				Path:    filepath.Join(target.RepoRoot, filepath.FromSlash(rel)),
				LockKey: rel,
			})
		}
	}
	if (target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine) && f.emitMachineMCPs && target.HomeDir != "" && f.machineRelPath != "" {
		s.MCPs = append(s.MCPs, harness.MCPSurface{
			Scope:       harness.ScopeMachine,
			Path:        filepath.Join(target.HomeDir, filepath.FromSlash(f.machineRelPath)),
			LockKey:     "~/" + f.machineRelPath,
			Format:      "json",
			SectionPath: []string{"mcpServers"},
			Perm:        0o600,
		})
	}
	return s
}

func (f *fakeAdapter) Plan(_ context.Context, bundle harness.IRBundle, target harness.Target) ([]harness.PlannedChange, error) {
	f.seenBundles = append(f.seenBundles, bundle)
	var changes []harness.PlannedChange

	if target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeRepo {
		if f.emitAgents && target.RepoRoot != "" {
			ch, err := planWholeFile(harness.ScopeRepo, f.name, target.RepoRoot, "AGENTS.md", f.agentsContent)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}
		keys := make([]string, 0, len(f.repoFiles))
		for k := range f.repoFiles {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, rel := range keys {
			ch, err := planWholeFile(harness.ScopeRepo, f.name, target.RepoRoot, rel, f.repoFiles[rel])
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}
	}

	if f.emptyDigestKey != "" && target.RepoRoot != "" {
		changes = append(changes, harness.PlannedChange{
			Scope: harness.ScopeRepo, Mode: harness.ModeSubtree, Adapter: f.name, LockKey: f.emptyDigestKey,
			Path: filepath.Join(target.RepoRoot, f.emptyDigestKey), CurrentDigest: strings.Repeat("a", 64),
		})
	}

	if (target.ScopeFilter == "" || target.ScopeFilter == harness.ScopeMachine) && f.emitMachineMCPs && target.HomeDir != "" {
		rel := f.machineRelPath
		if rel == "" {
			rel = ".fake-harness.json"
		}
		fullPath := filepath.Join(target.HomeDir, rel)
		lockKey := "~/" + filepath.ToSlash(rel)

		if len(bundle.UserMCPs) > 0 {
			ch, err := planMCPSubtree(f.name, fullPath, lockKey, bundle.UserMCPs, target)
			if err != nil {
				return nil, err
			}
			changes = append(changes, ch)
		}
	}

	return changes, nil
}

func (f *fakeAdapter) Apply(_ context.Context, ch harness.PlannedChange) error {
	if ch.NoOp {
		return nil
	}
	if f.beforeApplyHook != nil {
		if err := f.beforeApplyHook(ch); err != nil {
			return err
		}
	}
	maxBackups := 0
	if ch.BackupDir != "" {
		maxBackups = atomicfile.DefaultMaxBackups
	}
	opts := atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: ch.ExpectedSHA256,
		Backup:         ch.Backup,
		BackupDir:      ch.BackupDir,
		MaxBackups:     maxBackups,
	}
	if ch.Delete {
		if err := atomicfile.RemoveAtomic(ch.Path, opts); err != nil {
			return err
		}
		f.applyWrites++
		return nil
	}
	if err := atomicfile.WriteAtomic(ch.Path, ch.NewContent, ch.Perm, opts); err != nil {
		return err
	}
	f.applyWrites++
	return nil
}

func (f *fakeAdapter) Prune(_ context.Context, targets []harness.PruneTarget, target harness.Target) ([]harness.PlannedChange, error) {
	var out []harness.PlannedChange
	for _, pt := range targets {
		if pt.Mode == harness.ModeSubtree && pt.Scope == harness.ScopeMachine {
			rel := strings.TrimPrefix(pt.LockKey, "~/")
			fullPath := filepath.Join(target.HomeDir, filepath.FromSlash(rel))
			snap, err := atomicfile.ReadSnapshot(fullPath)
			if err != nil {
				return nil, err
			}
			if !snap.Exists {
				out = append(out, harness.PlannedChange{
					Scope:   pt.Scope,
					Mode:    pt.Mode,
					Path:    fullPath,
					LockKey: pt.LockKey,
					Adapter: f.name,
					NoOp:    true,
					Delete:  true,
				})
				continue
			}

			var doc map[string]any
			if err := json.Unmarshal(snap.Bytes, &doc); err != nil {
				return nil, err
			}
			curSubtree := extractMCPSubtree(doc, pt.ManagedKeys)
			curDigest := ""
			if len(curSubtree) > 0 {
				curDigest, err = formats.CanonicalHash(curSubtree)
				if err != nil {
					return nil, err
				}
			}

			// Remove only kit-managed keys from mcpServers, preserving foreign keys.
			if rawMCPs, ok := doc["mcpServers"].(map[string]any); ok {
				for _, k := range pt.ManagedKeys {
					delete(rawMCPs, k)
				}
				if len(rawMCPs) == 0 {
					delete(doc, "mcpServers")
				}
			}
			newBytes, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return nil, err
			}
			newBytes = append(newBytes, '\n')

			out = append(out, harness.PlannedChange{
				Scope:          pt.Scope,
				Mode:           pt.Mode,
				Path:           fullPath,
				LockKey:        pt.LockKey,
				Adapter:        f.name,
				ExpectedSHA256: snap.SHA256,
				CurrentDigest:  curDigest,
				NewContent:     newBytes,
				Perm:           0o600,
				Delete:         false,
			})
			continue
		}

		// Whole-file prune.
		var fullPath string
		if pt.Scope == harness.ScopeRepo {
			fullPath = filepath.Join(target.RepoRoot, filepath.FromSlash(pt.LockKey))
		} else {
			rel := strings.TrimPrefix(pt.LockKey, "~/")
			fullPath = filepath.Join(target.HomeDir, filepath.FromSlash(rel))
		}
		snap, err := atomicfile.ReadSnapshot(fullPath)
		if err != nil {
			return nil, err
		}
		if !snap.Exists {
			out = append(out, harness.PlannedChange{
				Scope:   pt.Scope,
				Mode:    pt.Mode,
				Path:    fullPath,
				LockKey: pt.LockKey,
				Adapter: f.name,
				Delete:  true,
				NoOp:    true,
			})
			continue
		}
		out = append(out, harness.PlannedChange{
			Scope:          pt.Scope,
			Mode:           pt.Mode,
			Path:           fullPath,
			LockKey:        pt.LockKey,
			Adapter:        f.name,
			ExpectedSHA256: snap.SHA256,
			CurrentDigest:  snap.SHA256,
			Delete:         true,
		})
	}
	return out, nil
}

func planWholeFile(scope harness.Scope, adapterName, root, rel, content string) (harness.PlannedChange, error) {
	fullPath := filepath.Join(root, filepath.FromSlash(rel))
	snap, err := atomicfile.ReadSnapshot(fullPath)
	if err != nil {
		return harness.PlannedChange{}, err
	}
	desiredBytes := []byte(content)
	newDigest := atomicfile.SHA256Hex(desiredBytes)
	curDigest := ""
	if snap.Exists {
		curDigest = snap.SHA256
	}
	noOp := snap.Exists && curDigest == newDigest
	var payload []byte
	if !noOp {
		payload = desiredBytes
	}
	return harness.PlannedChange{
		Scope:          scope,
		Mode:           harness.ModeFile,
		Path:           fullPath,
		LockKey:        paths.NormalizeLockKey(rel),
		Adapter:        adapterName,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  curDigest,
		NewContent:     payload,
		NewDigest:      newDigest,
		Perm:           0o644,
		NoOp:           noOp,
	}, nil
}

func planMCPSubtree(adapterName, fullPath, lockKey string, mcps map[string]formats.MCPServerSpec, target harness.Target) (harness.PlannedChange, error) {
	snap, err := atomicfile.ReadSnapshot(fullPath)
	if err != nil {
		return harness.PlannedChange{}, err
	}

	doc := map[string]any{}
	if snap.Exists {
		if err := json.Unmarshal(snap.Bytes, &doc); err != nil {
			return harness.PlannedChange{}, err
		}
	}

	desiredSubtree := map[string]any{}
	managedKeys := make([]string, 0, len(mcps))
	for id, spec := range mcps {
		managedKeys = append(managedKeys, id)
		entry := map[string]any{}
		if spec.Command != "" {
			entry["command"] = spec.Command
		}
		if len(spec.Args) > 0 {
			entry["args"] = spec.Args
		}
		if spec.URL != "" {
			entry["url"] = spec.URL
		}
		desiredSubtree[id] = entry
	}
	sort.Strings(managedKeys)

	staleKeys := target.StaleKeys(harness.ScopeMachine, lockKey, managedKeys)
	staleSet := make(map[string]struct{}, len(staleKeys))
	for _, k := range staleKeys {
		staleSet[k] = struct{}{}
	}

	newDigest, err := formats.CanonicalHash(desiredSubtree)
	if err != nil {
		return harness.PlannedChange{}, err
	}

	// Compute current digest of kit-owned keys currently in mcpServers (including stale keys).
	curSubtree := map[string]any{}
	if snap.Exists {
		if rawMCPs, ok := doc["mcpServers"].(map[string]any); ok {
			for k, v := range rawMCPs {
				_, isDesired := desiredSubtree[k]
				_, isStale := staleSet[k]
				if isDesired || isStale || strings.HasPrefix(k, "kit-") {
					curSubtree[k] = v
				}
			}
		}
	}
	curDigest := ""
	if len(curSubtree) > 0 {
		curDigest, err = formats.CanonicalHash(curSubtree)
		if err != nil {
			return harness.PlannedChange{}, err
		}
	}

	// Patch doc["mcpServers"] preserving foreign keys.
	mcpMap, _ := doc["mcpServers"].(map[string]any)
	if mcpMap == nil {
		mcpMap = map[string]any{}
	}
	for k := range mcpMap {
		_, isStale := staleSet[k]
		if isStale || strings.HasPrefix(k, "kit-") {
			if _, keep := desiredSubtree[k]; !keep {
				delete(mcpMap, k)
			}
		}
	}
	for k, v := range desiredSubtree {
		mcpMap[k] = v
	}
	doc["mcpServers"] = mcpMap

	noOp := snap.Exists && curDigest == newDigest
	var newBytes []byte
	if !noOp {
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return harness.PlannedChange{}, err
		}
		newBytes = append(raw, '\n')
	}

	return harness.PlannedChange{
		Scope:          harness.ScopeMachine,
		Mode:           harness.ModeSubtree,
		Path:           fullPath,
		LockKey:        lockKey,
		Adapter:        adapterName,
		ManagedKeys:    managedKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  curDigest,
		NewContent:     newBytes,
		NewDigest:      newDigest,
		Perm:           0o600,
		NoOp:           noOp,
	}, nil
}

func extractMCPSubtree(doc map[string]any, keys []string) map[string]any {
	out := map[string]any{}
	rawMCPs, ok := doc["mcpServers"].(map[string]any)
	if !ok {
		return out
	}
	for _, k := range keys {
		if v, exists := rawMCPs[k]; exists {
			out[k] = v
		}
	}
	return out
}

func newTestResolver(t *testing.T, baseDir string) (paths.Resolver, string, string) {
	t.Helper()
	homeDir := filepath.Join(baseDir, "home")
	repoDir := filepath.Join(baseDir, "repo")
	cfgDir := filepath.Join(baseDir, "config")
	dataDir := filepath.Join(baseDir, "data")
	for _, d := range []string{homeDir, repoDir, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	env := map[string]string{
		"OPSKIT_CONFIG_DIR": cfgDir,
		"OPSKIT_DATA_DIR":   dataDir,
	}
	resolver := paths.Resolver{
		GOOS: runtime.GOOS,
		HomeDir: func() (string, error) {
			return homeDir, nil
		},
		LookupEnv: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
	}
	return resolver, repoDir, homeDir
}

func assertNoSymlinks(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			t.Errorf("unexpected symlink created at %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

func TestSyncEngineCreateSkipHealProtectPruneAndZeroSymlinks(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	// Write profile.yaml with an enabled MCP and a disabled MCP.
	profilePath, err := resolver.ProfilePath()
	if err != nil {
		t.Fatalf("ProfilePath: %v", err)
	}
	profileYAML := `version: 1
default_profile: standard
mcps:
  kit-alpha:
    command: opskit
    args: ["mcp"]
    enabled: true
  kit-disabled:
    command: legacy
    enabled: false
`
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatalf("write profile.yaml: %v", err)
	}

	// Pre-populate machine shared config with foreign keys to verify subtree heal-vs-protect.
	machineCfgPath := filepath.Join(homeDir, ".fake-harness.json")
	initialForeign := `{
  "user_theme": "solarized",
  "mcpServers": {
    "foreign-local": {
      "command": "custom-tool"
    }
  }
}
`
	if err := os.WriteFile(machineCfgPath, []byte(initialForeign), 0o600); err != nil {
		t.Fatalf("write initial machine config: %v", err)
	}

	adapter := &fakeAdapter{
		name:            "fake",
		emitAgents:      true,
		agentsContent:   "# Baseline v1\n",
		repoFiles:       map[string]string{".agents/rules/core.md": "rule v1\n"},
		emitMachineMCPs: true,
		machineRelPath:  ".fake-harness.json",
	}

	fixedTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	eng := syncer.NewEngine([]harness.HarnessAdapter{adapter}, resolver, syncer.NewFileLedgerStore())
	eng.Now = func() time.Time { return fixedTime }

	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}

	// 0. DryRun must perform 0 disk writes and not create ledgers.
	dryRes, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, DryRun: true})
	if err != nil {
		t.Fatalf("DryRun Apply: %v", err)
	}
	if dryRes.Applied != 3 || adapter.applyWrites != 0 {
		t.Fatalf("DryRun expected 3 planned creates and 0 writes, got applied=%d writes=%d", dryRes.Applied, adapter.applyWrites)
	}
	if _, err := os.Stat(resolver.RepoLockPath(repoDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("DryRun should not create repo kit.lock")
	}

	// 1. Initial sync creates files + repo & machine ledgers cleanly, excluding disabled MCP.
	res1, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 1: %v", err)
	}
	if res1.Applied != 3 || res1.Healed != 0 || res1.Protected != 0 || res1.Pruned != 0 {
		t.Fatalf("unexpected Apply 1 result: %+v", res1)
	}

	// Verify IRBundle excluded disabled MCP.
	lastBundle := adapter.seenBundles[len(adapter.seenBundles)-1]
	if _, ok := lastBundle.UserMCPs["kit-disabled"]; ok {
		t.Fatal("IRBundle.UserMCPs must exclude enabled:false MCP")
	}
	if _, ok := lastBundle.UserMCPs["kit-alpha"]; !ok {
		t.Fatal("IRBundle.UserMCPs missing enabled kit-alpha MCP")
	}
	if len(lastBundle.Rules) == 0 || len(lastBundle.Skills) == 0 {
		t.Fatalf("expected embedded rules & skills in IRBundle, got rules=%d skills=%d", len(lastBundle.Rules), len(lastBundle.Skills))
	}

	// Verify repo & machine kit.lock ledgers exist, validate, and have expected permissions.
	store := syncer.NewFileLedgerStore()
	repoLock, err := store.Load(resolver.RepoLockPath(repoDir), harness.ScopeRepo)
	if err != nil {
		t.Fatalf("load repo kit.lock: %v", err)
	}
	if len(repoLock.Entries) != 2 {
		t.Fatalf("expected 2 repo lock entries, got %d: %+v", len(repoLock.Entries), repoLock.Entries)
	}
	machineLockPath, _ := resolver.MachineLockPath()
	machineLock, err := store.Load(machineLockPath, harness.ScopeMachine)
	if err != nil {
		t.Fatalf("load machine kit.lock: %v", err)
	}
	if len(machineLock.Entries) != 1 {
		t.Fatalf("expected 1 machine lock entry, got %d", len(machineLock.Entries))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(machineLockPath)
		if err != nil {
			t.Fatalf("stat machine lock: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("machine kit.lock perm=%04o, want 0600", info.Mode().Perm())
		}
	}

	// 2. Second sync is completely ActionSkipUnchanged (0 writes, NeedsApply == false).
	writesBefore := adapter.applyWrites
	plan2, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	if plan2.NeedsApply || plan2.Protected != 0 {
		t.Fatalf("Plan 2 expected NeedsApply=false Protected=0, got %+v", plan2)
	}
	for _, it := range plan2.Items {
		if it.Action != syncer.ActionSkipUnchanged {
			t.Fatalf("Plan 2 expected ActionSkipUnchanged for %s, got %s", it.LockKey, it.Action)
		}
	}
	res2, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 2: %v", err)
	}
	if res2.Skipped != 3 || adapter.applyWrites != writesBefore {
		t.Fatalf("Apply 2 expected 3 skipped & 0 writes, got skipped=%d deltaWrites=%d", res2.Skipped, adapter.applyWrites-writesBefore)
	}

	// 3. Unmodified file AND kit-owned subtree (after foreign keys changed in same file!) -> ActionHeal.
	// Mutate foreign keys in machine shared JSON config (leaving kit-alpha untouched!).
	rawCfg, err := os.ReadFile(machineCfgPath)
	if err != nil {
		t.Fatalf("read machine config: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawCfg, &doc); err != nil {
		t.Fatalf("unmarshal machine config: %v", err)
	}
	doc["user_theme"] = "dracula-modified-by-harness"
	doc["mcpServers"].(map[string]any)["foreign-added"] = map[string]any{"command": "other-tool"}
	mutatedForeign, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(machineCfgPath, append(mutatedForeign, '\n'), 0o600); err != nil {
		t.Fatalf("write foreign-mutated machine config: %v", err)
	}

	// Bump kit baseline for AGENTS.md AND kit-alpha MCP args.
	adapter.agentsContent = "# Baseline v2\n"
	profileV2 := `version: 1
default_profile: standard
mcps:
  kit-alpha:
    command: opskit
    args: ["mcp", "--v2"]
    enabled: true
`
	if err := os.WriteFile(profilePath, []byte(profileV2), 0o600); err != nil {
		t.Fatalf("write profile v2: %v", err)
	}

	plan3, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan 3: %v", err)
	}
	if !plan3.NeedsApply || plan3.Protected != 0 {
		t.Fatalf("Plan 3 expected NeedsApply=true Protected=0, got %+v", plan3)
	}
	heals := 0
	for _, it := range plan3.Items {
		if it.Action == syncer.ActionHeal {
			heals++
		}
	}
	if heals != 2 {
		t.Fatalf("Plan 3 expected 2 ActionHeal (AGENTS.md + subtree), got %d (%+v)", heals, plan3.Items)
	}
	res3, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 3: %v", err)
	}
	if res3.Healed != 2 || res3.Skipped != 1 {
		t.Fatalf("Apply 3 expected Healed=2 Skipped=1, got %+v", res3)
	}
	// Confirm foreign keys survived subtree heal!
	rawAfterHeal, _ := os.ReadFile(machineCfgPath)
	if !strings.Contains(string(rawAfterHeal), "dracula-modified-by-harness") || !strings.Contains(string(rawAfterHeal), "foreign-added") {
		t.Fatalf("foreign keys lost during subtree heal:\n%s", string(rawAfterHeal))
	}

	// 4. User-edited file & kit-owned subtree -> ActionProtectModified (preserved unless Force: true).
	agentsPath := filepath.Join(repoDir, "AGENTS.md")
	userEdit := "# User Custom Instructions\n"
	if err := os.WriteFile(agentsPath, []byte(userEdit), 0o644); err != nil {
		t.Fatalf("edit AGENTS.md: %v", err)
	}
	adapter.agentsContent = "# Baseline v3\n"

	plan4, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan 4: %v", err)
	}
	if plan4.Protected != 1 {
		t.Fatalf("Plan 4 expected Protected=1, got %+v", plan4)
	}
	res4, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 4: %v", err)
	}
	if res4.Protected != 1 {
		t.Fatalf("Apply 4 expected Protected=1, got %+v", res4)
	}
	gotAgents, _ := os.ReadFile(agentsPath)
	if string(gotAgents) != userEdit {
		t.Fatalf("protected user edits were overwritten: got %q", string(gotAgents))
	}

	// With Force: true -> heals and writes 0600 .bak-* backup.
	resForce, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, Force: true})
	if err != nil {
		t.Fatalf("Apply Force: %v", err)
	}
	if resForce.Healed != 1 || resForce.Protected != 0 {
		t.Fatalf("Apply Force expected Healed=1 Protected=0, got %+v", resForce)
	}
	gotAgentsAfterForce, _ := os.ReadFile(agentsPath)
	if string(gotAgentsAfterForce) != "# Baseline v3\n" {
		t.Fatalf("Force did not update AGENTS.md: got %q", string(gotAgentsAfterForce))
	}
	adjacentBackups, _ := filepath.Glob(filepath.Join(repoDir, "AGENTS.md.bak-*"))
	if len(adjacentBackups) != 0 {
		t.Fatalf("expected 0 adjacent backup files in repoDir, got %v", adjacentBackups)
	}
	dataDir, err := resolver.DataDir()
	if err != nil {
		t.Fatalf("DataDir: %v", err)
	}
	backups, _ := filepath.Glob(filepath.Join(dataDir, "backups", "*-AGENTS.md.bak-*"))
	if len(backups) != 1 {
		t.Fatalf("expected 1 backup file in %s on --force overwrite, got %v", filepath.Join(dataDir, "backups"), backups)
	}
	bakBytes, _ := os.ReadFile(backups[0])
	if string(bakBytes) != userEdit {
		t.Fatalf("backup content mismatch: got %q, want %q", string(bakBytes), userEdit)
	}

	// 5. Stale lock entry & disabled MCP -> ActionPrune (and removed from kit.lock).
	delete(adapter.repoFiles, ".agents/rules/core.md")
	// Disable kit-alpha so machine MCPs become empty and stale subtree lock entry is pruned!
	profileV3 := `version: 1
default_profile: standard
mcps:
  kit-alpha:
    command: opskit
    args: ["mcp", "--v2"]
    enabled: false
`
	if err := os.WriteFile(profilePath, []byte(profileV3), 0o600); err != nil {
		t.Fatalf("write profile v3: %v", err)
	}

	res5, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 5 (prune): %v", err)
	}
	if res5.Pruned != 2 {
		t.Fatalf("Apply 5 expected Pruned=2 (stale rule file + disabled MCP subtree), got %+v", res5)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".agents", "rules", "core.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale rule file to be deleted")
	}
	repoLockAfterPrune, _ := store.Load(resolver.RepoLockPath(repoDir), harness.ScopeRepo)
	if _, exists := repoLockAfterPrune.Entries[".agents/rules/core.md"]; exists {
		t.Fatalf("stale key remained in repo kit.lock")
	}
	machineLockAfterPrune, _ := store.Load(machineLockPath, harness.ScopeMachine)
	if len(machineLockAfterPrune.Entries) != 0 {
		t.Fatalf("expected 0 entries in machine kit.lock after pruning disabled MCP, got %+v", machineLockAfterPrune.Entries)
	}
	// Foreign keys must still survive subtree prune!
	rawAfterPrune, _ := os.ReadFile(machineCfgPath)
	if strings.Contains(string(rawAfterPrune), "kit-alpha") {
		t.Fatalf("disabled kit-alpha remained after prune:\n%s", string(rawAfterPrune))
	}
	if !strings.Contains(string(rawAfterPrune), "foreign-local") || !strings.Contains(string(rawAfterPrune), "dracula-modified-by-harness") {
		t.Fatalf("foreign keys lost during prune:\n%s", string(rawAfterPrune))
	}

	// 6. Zero symlinks created anywhere.
	assertNoSymlinks(t, root)
}

func TestSyncEngineDisabledHarnessPrunesStaleEntries(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	adapter := &fakeAdapter{
		name:      "optional-harness",
		repoFiles: map[string]string{".optional/rules.md": "hello\n"},
	}
	eng := syncer.NewEngine([]harness.HarnessAdapter{adapter}, resolver, syncer.NewFileLedgerStore())
	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}

	res1, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 1: %v", err)
	}
	if res1.Applied != 1 {
		t.Fatalf("expected 1 applied, got %+v", res1)
	}

	// Disable optional-harness in profile.yaml.
	profilePath, _ := resolver.ProfilePath()
	profileYAML := `version: 1
harnesses:
  optional-harness:
    enabled: false
`
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatalf("write profile.yaml: %v", err)
	}

	res2, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 2 (disabled harness): %v", err)
	}
	if res2.Pruned != 1 {
		t.Fatalf("expected 1 pruned when harness disabled, got %+v", res2)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".optional", "rules.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected disabled harness file to be pruned")
	}
	assertNoSymlinks(t, root)
}

func TestSyncEnginePublicRepoGitExcludeDirectoryAndWorktree(t *testing.T) {
	t.Run("git directory", func(t *testing.T) {
		root := t.TempDir()
		resolver, repoDir, homeDir := newTestResolver(t, root)

		if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
			t.Fatalf("mkdir .git/info: %v", err)
		}
		gitignorePath := filepath.Join(repoDir, ".gitignore")
		initialGitignore := "node_modules/\n"
		if err := os.WriteFile(gitignorePath, []byte(initialGitignore), 0o644); err != nil {
			t.Fatalf("write .gitignore: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
			t.Fatalf("write .opskit.yaml: %v", err)
		}

		adapter := &fakeAdapter{name: "alpha", emitAgents: true, agentsContent: "# Public repo\n"}
		eng := syncer.NewEngine([]harness.HarnessAdapter{adapter}, resolver, syncer.NewFileLedgerStore())
		ctx := context.Background()
		opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}

		if _, err := eng.Apply(ctx, opts); err != nil {
			t.Fatalf("Apply: %v", err)
		}

		excludeBytes, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
		if err != nil {
			t.Fatalf("read .git/info/exclude: %v", err)
		}
		text := string(excludeBytes)
		if !strings.Contains(text, "# ops-kit (public_repo)") || !strings.Contains(text, ".opskit/kit.lock") || !strings.Contains(text, "AGENTS.md") {
			t.Fatalf("unexpected exclude content:\n%s", text)
		}

		// .gitignore MUST remain untouched.
		gotGitignore, _ := os.ReadFile(gitignorePath)
		if string(gotGitignore) != initialGitignore {
			t.Fatalf(".gitignore was modified: got %q", string(gotGitignore))
		}

		// Idempotent: second Plan reports NeedsApply == false.
		plan2, err := eng.Plan(ctx, opts)
		if err != nil {
			t.Fatalf("Plan 2: %v", err)
		}
		if plan2.NeedsApply {
			t.Fatalf("expected NeedsApply=false after exclude applied, got true")
		}
	})

	t.Run("worktree .git file", func(t *testing.T) {
		root := t.TempDir()
		resolver, repoDir, homeDir := newTestResolver(t, root)

		mainGitDir := filepath.Join(root, "main-git")
		wtGitDir := filepath.Join(mainGitDir, "worktrees", "wt1")
		writeGitSkeleton(t, mainGitDir)
		writeGitSkeleton(t, wtGitDir)
		if err := os.MkdirAll(filepath.Join(mainGitDir, "info"), 0o755); err != nil {
			t.Fatalf("mkdir main git info: %v", err)
		}
		if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o644); err != nil {
			t.Fatalf("write commondir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".git"), []byte(fmt.Sprintf("gitdir: %s\n", wtGitDir)), 0o644); err != nil {
			t.Fatalf("write .git file: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
			t.Fatalf("write .opskit.yaml: %v", err)
		}

		adapter := &fakeAdapter{name: "alpha", emitAgents: true, agentsContent: "# Worktree repo\n"}
		eng := syncer.NewEngine([]harness.HarnessAdapter{adapter}, resolver, syncer.NewFileLedgerStore())
		ctx := context.Background()
		opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}

		if _, err := eng.Apply(ctx, opts); err != nil {
			t.Fatalf("Apply worktree: %v", err)
		}

		excludeBytes, err := os.ReadFile(filepath.Join(mainGitDir, "info", "exclude"))
		if err != nil {
			t.Fatalf("read common git info/exclude: %v", err)
		}
		if !strings.Contains(string(excludeBytes), ".opskit/kit.lock") {
			t.Fatalf("expected .opskit/kit.lock in worktree common info/exclude, got:\n%s", string(excludeBytes))
		}
	})

	t.Run("gitdir file without commondir", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "subrepo")
		gitDir := filepath.Join(root, "subgit")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatalf("mkdir gitDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".git"), []byte("gitdir: ../subgit\n"), 0o644); err != nil {
			t.Fatalf("write .git file: %v", err)
		}

		changed, err := syncer.EnsurePublicRepoExcludes(repoDir, []string{"AGENTS.md", "CLAUDE.md"}, false)
		if err != nil {
			t.Fatalf("EnsurePublicRepoExcludes: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true on first call")
		}
		changed2, err := syncer.EnsurePublicRepoExcludes(repoDir, []string{"AGENTS.md", "CLAUDE.md"}, false)
		if err != nil {
			t.Fatalf("EnsurePublicRepoExcludes 2: %v", err)
		}
		if changed2 {
			t.Fatal("expected changed=false on second idempotent call")
		}
		raw, err := os.ReadFile(filepath.Join(gitDir, "info", "exclude"))
		if err != nil {
			t.Fatalf("read exclude: %v", err)
		}
		if !strings.Contains(string(raw), "CLAUDE.md") || !strings.Contains(string(raw), ".opskit/kit.lock") {
			t.Fatalf("unexpected exclude:\n%s", string(raw))
		}
	})
}

func TestSyncEngineCASConflictDoesNotCorruptLedger(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	adapter := &fakeAdapter{
		name:          "cas-adapter",
		emitAgents:    true,
		agentsContent: "# Baseline v1\n",
	}
	// Simulate concurrent external creation right before Apply commits.
	adapter.beforeApplyHook = func(ch harness.PlannedChange) error {
		return os.WriteFile(ch.Path, []byte("# Concurrent external write\n"), 0o644)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{adapter}, resolver, syncer.NewFileLedgerStore())
	res, err := eng.Apply(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: homeDir})
	if !errors.Is(err, atomicfile.ErrConcurrentModification) {
		t.Fatalf("expected ErrConcurrentModification, got err=%v res=%+v", err, res)
	}
	if len(res.Items) != 1 || res.Items[0].Action != syncer.ActionConflictCAS {
		t.Fatalf("expected ActionConflictCAS in ApplyResult.Items, got %+v", res.Items)
	}
	if _, statErr := os.Stat(resolver.RepoLockPath(repoDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ledger should not be written/corrupted when all changes hit CAS conflict")
	}
	// Verify concurrent external write was preserved.
	got, _ := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if string(got) != "# Concurrent external write\n" {
		t.Fatalf("concurrent write was overwritten: %q", string(got))
	}
}

func TestSyncEngineDeduplicationAndConflictDetection(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	a1 := &fakeAdapter{name: "alpha", emitAgents: true, agentsContent: "# Shared AGENTS\n"}
	a2 := &fakeAdapter{name: "beta", emitAgents: true, agentsContent: "# Shared AGENTS\n"}
	eng := syncer.NewEngine([]harness.HarnessAdapter{a2, a1}, resolver, syncer.NewFileLedgerStore())

	plan, err := eng.Plan(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: homeDir})
	if err != nil {
		t.Fatalf("Plan identical shared target: %v", err)
	}
	if len(plan.Items) != 1 {
		t.Fatalf("expected deduplicated 1 item, got %d: %+v", len(plan.Items), plan.Items)
	}
	if plan.Items[0].Change.Adapter != "alpha" {
		t.Fatalf("expected deterministic adapter selection 'alpha', got %q", plan.Items[0].Change.Adapter)
	}

	// Now make beta emit conflicting content for the same AGENTS.md lock key.
	a2.agentsContent = "# Conflicting AGENTS\n"
	if _, err := eng.Plan(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err == nil {
		t.Fatal("expected error on conflicting content between adapters for same LockKey")
	}
}

func TestFileLedgerStoreValidationAndScopeMismatch(t *testing.T) {
	dir := t.TempDir()
	store := syncer.NewFileLedgerStore()
	lockPath := filepath.Join(dir, "kit.lock")

	// Missing file returns empty valid KitLock.
	empty, err := store.Load(lockPath, harness.ScopeRepo)
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if empty.Version != 1 || empty.Scope != "repo" || len(empty.Entries) != 0 {
		t.Fatalf("unexpected empty lock: %+v", empty)
	}

	// Save valid repo lock, then load with wrong scope -> error.
	empty.Entries["AGENTS.md"] = formats.KitLockEntry{
		SHA256:  atomicfile.SHA256Hex([]byte("hello\n")),
		Mode:    "file",
		Adapter: "alpha",
	}
	if err := store.Save(lockPath, empty); err != nil {
		t.Fatalf("Save valid lock: %v", err)
	}
	if _, err := store.Load(lockPath, harness.ScopeMachine); err == nil {
		t.Fatal("expected scope mismatch error when loading repo lock as machine scope")
	}

	// Save invalid lock (bad sha256) fails schema validation before writing.
	badLock := formats.KitLock{
		Version: 1,
		Scope:   "repo",
		Entries: map[string]formats.KitLockEntry{
			"AGENTS.md": {SHA256: "not-a-sha", Mode: "file"},
		},
	}
	if err := store.Save(filepath.Join(dir, "bad.lock"), badLock); err == nil {
		t.Fatal("expected schema validation error on invalid sha256")
	}
}

func TestSyncEngineSubtreeProtectStaleProtectAndBackfillAndRepoMCPExclusion(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	// .opskit.yaml declares one enabled and one disabled repo MCP.
	opskitYAML := `version: 1
profile: standard
mcps:
  repo-ok:
    url: https://example.com/mcp
    enabled: true
  repo-off:
    url: https://example.com/off
    enabled: false
`
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatalf("write .opskit.yaml: %v", err)
	}

	// Pre-create AGENTS.md with exact matching content before first sync -> ActionSkipUnchanged should backfill kit.lock!
	if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte("# Exact Match\n"), 0o644); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}

	profilePath, _ := resolver.ProfilePath()
	profileYAML := `version: 1
mcps:
  kit-alpha:
    command: opskit
    args: ["mcp"]
    enabled: true
`
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatalf("write profile.yaml: %v", err)
	}

	adapter := &fakeAdapter{
		name:            "fake",
		emitAgents:      true,
		agentsContent:   "# Exact Match\n",
		repoFiles:       map[string]string{".agents/rules/stale.md": "original rule\n"},
		emitMachineMCPs: true,
		machineRelPath:  ".fake-harness.json",
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{adapter}, resolver, syncer.NewFileLedgerStore())
	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}

	res1, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 1: %v", err)
	}
	if res1.Skipped != 1 || res1.Applied != 2 {
		t.Fatalf("expected 1 skipped (AGENTS.md) and 2 applied, got %+v", res1)
	}

	// Verify RepoMCPs excluded repo-off and included repo-ok.
	lastBundle := adapter.seenBundles[len(adapter.seenBundles)-1]
	if _, ok := lastBundle.RepoMCPs["repo-off"]; ok {
		t.Fatal("IRBundle.RepoMCPs must exclude enabled:false MCP")
	}
	if _, ok := lastBundle.RepoMCPs["repo-ok"]; !ok {
		t.Fatal("IRBundle.RepoMCPs missing enabled repo-ok MCP")
	}

	// Verify AGENTS.md was backfilled into repo kit.lock despite ActionSkipUnchanged.
	store := syncer.NewFileLedgerStore()
	repoLock, err := store.Load(resolver.RepoLockPath(repoDir), harness.ScopeRepo)
	if err != nil {
		t.Fatalf("load repo lock: %v", err)
	}
	if _, ok := repoLock.Entries["AGENTS.md"]; !ok {
		t.Fatalf("expected AGENTS.md backfilled in repo kit.lock: %+v", repoLock.Entries)
	}

	// Edit kit-owned subtree entry (kit-alpha) in machine config -> must trigger ActionProtectModified.
	machineCfgPath := filepath.Join(homeDir, ".fake-harness.json")
	rawCfg, _ := os.ReadFile(machineCfgPath)
	editedCfg := strings.Replace(string(rawCfg), `"opskit"`, `"user-custom-binary"`, 1)
	if err := os.WriteFile(machineCfgPath, []byte(editedCfg), 0o600); err != nil {
		t.Fatalf("write edited machine cfg: %v", err)
	}
	// Bump kit-alpha baseline so adapter wants to update it.
	profileV2 := `version: 1
mcps:
  kit-alpha:
    command: opskit
    args: ["mcp", "--v2"]
    enabled: true
`
	if err := os.WriteFile(profilePath, []byte(profileV2), 0o600); err != nil {
		t.Fatalf("write profile v2: %v", err)
	}

	// Also edit stale rule file locally and remove it from adapter so prune must protect user edits!
	stalePath := filepath.Join(repoDir, ".agents", "rules", "stale.md")
	if err := os.WriteFile(stalePath, []byte("user customized stale rule\n"), 0o644); err != nil {
		t.Fatalf("edit stale rule: %v", err)
	}
	delete(adapter.repoFiles, ".agents/rules/stale.md")

	plan2, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	if plan2.Protected != 2 {
		t.Fatalf("expected Protected=2 (edited subtree + edited stale file), got %+v", plan2)
	}
	// Confirm stale file still exists after non-force Apply.
	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply 2: %v", err)
	}
	if _, err := os.Stat(stalePath); err != nil {
		t.Fatalf("expected user-edited stale file to be protected from deletion: %v", err)
	}
	assertNoSymlinks(t, root)
}

func TestSyncEngineDetectGatingAndExplicitOverride(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	// Uninstalled harness with no entry in profile.yaml -> skipped.
	uninstalled := &fakeAdapter{
		name:          "ghost",
		notInstalled:  true,
		emitAgents:    true,
		agentsContent: "# Rules\n",
	}
	eng := syncer.NewEngine([]harness.HarnessAdapter{uninstalled}, resolver, syncer.NewFileLedgerStore())

	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}
	res1, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 1: %v", err)
	}
	if res1.Applied != 0 || len(res1.Items) != 0 {
		t.Fatalf("expected uninstalled adapter skipped when unmentioned, got %+v", res1)
	}

	// Explicit enabled: true in profile.yaml overrides Detect().Installed == false.
	profilePath, _ := resolver.ProfilePath()
	if err := os.WriteFile(profilePath, []byte("version: 1\nharnesses:\n  ghost:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply 2: %v", err)
	}
	if res2.Applied != 1 {
		t.Fatalf("expected explicit enabled override to apply 1 item, got %+v", res2)
	}
}

func TestSyncEnginePartialMCPRemovalHealAndProtect(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	profilePath, _ := resolver.ProfilePath()
	writeProfile := func(body string) {
		if err := os.WriteFile(profilePath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeProfile(`version: 1
mcps:
  alpha:
    command: alpha-bin
    enabled: true
  beta:
    command: beta-bin
    enabled: true
`)
	cfgPath := filepath.Join(homeDir, ".fake-harness.json")
	if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"foreign":{"command":"keep"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := &fakeAdapter{name: "alpha", emitMachineMCPs: true}
	eng := syncer.NewEngine([]harness.HarnessAdapter{ad}, resolver, syncer.NewFileLedgerStore())
	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}

	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply initial: %v", err)
	}

	// Remove beta (keeping alpha). Because PreviousManagedKeys passes ["alpha","beta"], syncer heals beta away cleanly.
	writeProfile(`version: 1
mcps:
  alpha:
    command: alpha-bin
    enabled: true
`)
	res2, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply partial removal: %v", err)
	}
	if res2.Healed != 1 {
		t.Fatalf("expected Healed=1 for partial MCP removal, got %+v", res2)
	}
	raw2, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw2), `"beta"`) || !strings.Contains(string(raw2), `"alpha"`) || !strings.Contains(string(raw2), `"foreign"`) {
		t.Fatalf("unexpected mcpServers after partial heal: %s", string(raw2))
	}

	// Now locally modify existing alpha, add gamma, and disable alpha so gamma stays -> protect!
	edited := strings.Replace(string(raw2), `"alpha-bin"`, `"custom-alpha"`, 1)
	if err := os.WriteFile(cfgPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	writeProfile(`version: 1
mcps:
  gamma:
    command: gamma-bin
    enabled: true
`)
	plan3, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan 3: %v", err)
	}
	if plan3.Protected != 1 {
		t.Fatalf("expected Protected=1 when locally edited key would be replaced/removed, got %+v", plan3)
	}
}

func TestSyncEnginePartialRepoMutationUpdatesExcludesOnCASConflict(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)
	if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
		t.Fatal(err)
	}
	opskitPath := filepath.Join(repoDir, ".opskit.yaml")
	if err := os.WriteFile(opskitPath, []byte("version: 1\npublic_repo: true\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := &fakeAdapter{
		name: "partial",
		repoFiles: map[string]string{
			".agents/rules/01.md": "rule1\n",
			".agents/rules/02.md": "rule2\n",
		},
		beforeApplyHook: func(ch harness.PlannedChange) error {
			if strings.HasSuffix(ch.LockKey, "02.md") {
				if err := os.WriteFile(ch.Path, []byte("external race\n"), 0o644); err != nil {
					return err
				}
			}
			return nil
		},
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{ad}, resolver, syncer.NewFileLedgerStore())
	_, err := eng.Apply(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, RepoOnly: true})
	if err == nil {
		t.Fatal("expected CAS conflict error from 02.md")
	}

	excludeRaw, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read exclude: %v", err)
	}
	if !strings.Contains(string(excludeRaw), ".agents/rules/01.md") {
		t.Fatalf("expected partial repo mutation to update .git/info/exclude, got:\n%s", string(excludeRaw))
	}
}

func TestSyncEngineLoadsRepoLocalRules(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\npublic_repo: true\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	localRulesDir := filepath.Join(repoDir, ".opskit", "local-rules")
	if err := os.MkdirAll(localRulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRulesDir, "10-repo-note.md"), []byte("# Repo Local Rule\nAlways run make check.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRulesDir, "ignore.txt"), []byte("ignored\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := &fakeAdapter{name: "capture"}
	eng := syncer.NewEngine([]harness.HarnessAdapter{ad}, resolver, syncer.NewFileLedgerStore())

	if _, err := eng.Plan(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, RepoOnly: true}); err != nil {
		t.Fatalf("Plan with local-rules: %v", err)
	}
	if len(ad.seenBundles) == 0 {
		t.Fatal("expected adapter Plan to receive IRBundle")
	}

	found := false
	for _, r := range ad.seenBundles[0].Rules {
		if r.Name == "local/10-repo-note.md" {
			found = true
		}
		if strings.Contains(r.Name, "ignore.txt") {
			t.Fatalf("unexpected non-markdown file loaded as rule: %q", r.Name)
		}
	}
	if !found {
		t.Fatalf("expected local/10-repo-note.md in IRBundle.Rules, got %d rules", len(ad.seenBundles[0].Rules))
	}
}

func TestSyncEnginePacksAndExternalSkills(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)
	cfgDir, err := resolver.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}

	// Prepare a custom local pack in <config-dir>/packs/custom-sec/
	localPackRuleDir := filepath.Join(cfgDir, "packs", "custom-sec", "rules")
	localPackSkillDir := filepath.Join(cfgDir, "packs", "custom-sec", "skills", "audit-helper")
	if err := os.MkdirAll(localPackRuleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localPackSkillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localPackRuleDir, "01-sec.md"), []byte("# Custom Security Rule\nValidate boundary inputs.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localPackSkillDir, "SKILL.md"), []byte("---\nname: audit-helper\ndescription: Custom local pack helper.\n---\n\n# Audit Helper\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Prepare a user-owned machine external skill under ~/my-ext-skills/demo-ext/SKILL.md.
	extDir := filepath.Join(homeDir, "my-ext-skills", "demo-ext")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extDir, "SKILL.md"), []byte("---\nname: demo-ext\ndescription: External machine skill.\n---\n\n# Demo Ext\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	disabledExtDir := filepath.Join(homeDir, "my-ext-skills", "off-ext")
	_ = os.MkdirAll(disabledExtDir, 0o755)
	_ = os.WriteFile(filepath.Join(disabledExtDir, "SKILL.md"), []byte("---\nname: off-ext\ndescription: Disabled.\n---\n"), 0o644)

	profilePath, _ := resolver.ProfilePath()
	profileYAML := `version: 1
harnesses:
  claude:
    enabled: true
packs:
  - custom-sec
external_skills:
  - name: demo-ext
    path: ~/my-ext-skills/demo-ext
  - name: off-ext
    path: ~/my-ext-skills/off-ext
    enabled: false
`
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	opskitYAML := `version: 1
profile: standard
public_repo: true
packs:
  - ui-verify
  - go
`
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// A public repository opskit can keep its files out of: a .git at the root, nothing tracked yet.
	// Without one, the private config-folder pack would be refused (nothing keeps it out of git).
	writeGitSkeleton(t, filepath.Join(repoDir, ".git"))
	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, resolver, syncer.NewFileLedgerStore())
	eng.TrackedFiles = func(context.Context, string) ([]string, error) { return nil, nil }
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err != nil {
		t.Fatalf("Apply with packs & external_skills: %v", err)
	}

	// Verify repo AGENTS.md includes embedded pack (ui-verify + go) and local pack rules.
	agentsRaw, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read AGENTS.md: %v", err)
	}
	for _, want := range []string{"UI Visual Verification", "Go Pack Conventions", "Custom Security Rule"} {
		if !strings.Contains(string(agentsRaw), want) {
			t.Errorf("AGENTS.md missing pack rule %q", want)
		}
	}

	// Verify machine-scope pack skills + enabled external skill went to ~/.claude/skills,
	// repo-scope pack skills (ui-verify) went ONLY to <repo>/.claude/skills (no machine bleed),
	// and disabled external skill was skipped.
	for _, wantMachineSkill := range []string{"audit-helper", "demo-ext"} {
		p := filepath.Join(homeDir, ".claude", "skills", wantMachineSkill, "SKILL.md")
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("expected regular synced machine skill file %s, err=%v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".claude", "skills", "ui-verify", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected repo pack skill ui-verify NOT to bleed into machine skills dir, err=%v", err)
	}
	repoPackSkillPath := filepath.Join(repoDir, ".claude", "skills", "ui-verify", "SKILL.md")
	if info, err := os.Lstat(repoPackSkillPath); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected regular synced repo pack skill file %s, err=%v", repoPackSkillPath, err)
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".claude", "skills", "off-ext", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected disabled external skill off-ext not to be synced, err=%v", err)
	}

	// Remove packs and external_skills -> syncer must prune both machine & repo synced skills cleanly.
	if err := os.WriteFile(profilePath, []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err != nil {
		t.Fatalf("Apply after removing packs & external_skills: %v", err)
	}
	for _, prunedSkill := range []string{"audit-helper", "demo-ext"} {
		p := filepath.Join(homeDir, ".claude", "skills", prunedSkill, "SKILL.md")
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected removed machine skill %s to be pruned, err=%v", p, err)
		}
	}
	if _, err := os.Stat(repoPackSkillPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected removed repo pack skill %s to be pruned, err=%v", repoPackSkillPath, err)
	}

	// Negative controls: unknown pack name and skill collision fail cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npacks:\n  - missing-pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err == nil || !strings.Contains(err.Error(), "missing-pack") {
		t.Fatalf("expected unknown pack error, got %v", err)
	}

	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(extDir, "SKILL.md"), []byte("---\nname: orient\ndescription: Collides with core.\n---\n"), 0o644)
	if err := os.WriteFile(profilePath, []byte("version: 1\nexternal_skills:\n  - name: orient\n    path: ~/my-ext-skills/demo-ext\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err == nil || !strings.Contains(err.Error(), "collides with core") {
		t.Fatalf("expected external skill collision error, got %v", err)
	}
}

func TestSyncEngineOverlaysLocalSkillsAndAllHarnesses(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, tmp)
	ovDir := filepath.Join(tmp, "my-fleet")

	for _, d := range []string{
		repoDir,
		homeDir,
		filepath.Join(repoDir, ".opskit", "local-skills", "repo-special"),
		filepath.Join(ovDir, "rules"),
		filepath.Join(ovDir, "skills", "fleet-tool"),
		filepath.Join(ovDir, "packs", "org-stack", "rules"),
		filepath.Join(ovDir, "packs", "org-stack", "skills", "org-helper"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfgDir, _ := resolver.ConfigDir()
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(ovDir, "rules", "fleet.md"), []byte("# Fleet Global Rule\nAlways check telemetry.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovDir, "skills", "fleet-tool", "SKILL.md"), []byte("---\nname: fleet-tool\ndescription: Overlay machine skill.\n---\n# Fleet Tool\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovDir, "packs", "org-stack", "rules", "org.md"), []byte("# Org Stack Rule\nStrict org check.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovDir, "packs", "org-stack", "skills", "org-helper", "SKILL.md"), []byte("---\nname: org-helper\ndescription: Overlay repo pack skill.\n---\n# Org Helper\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit", "local-skills", "repo-special", "SKILL.md"), []byte("---\nname: repo-special\ndescription: Single-repo workflow skill.\n---\n# Repo Special\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	profilePath, _ := resolver.ProfilePath()
	profileYAML := fmt.Sprintf(`version: 1
overlays:
  - name: my-fleet
    path: %s
disabled_core_rules:
  - 04-memory-and-context.md
disabled_core_skills:
  - retro
harnesses:
  antigravity:
    enabled: true
  claude:
    enabled: true
  codex:
    enabled: true
  gemini:
    enabled: true
  kimi:
    enabled: true
  opencode:
    enabled: true
`, ovDir)
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	opskitYAML := `version: 1
profile: standard
public_repo: true
packs:
  - org-stack
mcps:
  repo-db:
    command: repo-db-mcp
    args: ["--readonly"]
`
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	adapters := []harness.HarnessAdapter{
		antigravity.New(),
		claude.New(),
		codex.New(),
		gemini.New(),
		kimi.New(),
		opencode.New(),
	}
	// A public repository opskit can keep its files out of: a .git at the root, nothing tracked yet.
	// Without one, the overlay and local content would be refused (nothing keeps it out of git).
	writeGitSkeleton(t, filepath.Join(repoDir, ".git"))
	eng := syncer.NewEngine(adapters, resolver, syncer.NewFileLedgerStore())
	eng.TrackedFiles = func(context.Context, string) ([]string, error) { return nil, nil }
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err != nil {
		t.Fatalf("Apply across all adapters + overlays + local-skills: %v", err)
	}

	agentsBytes, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read AGENTS.md: %v", err)
	}
	agents := string(agentsBytes)
	if strings.Contains(agents, "Memory & Context") {
		t.Errorf("disabled core rule 04-memory-and-context appeared in AGENTS.md")
	}
	if !strings.Contains(agents, "Fleet Global Rule") || !strings.Contains(agents, "Org Stack Rule") {
		t.Errorf("AGENTS.md missing overlay rules:\n%s", agents)
	}

	// Disabled core skill retro must be absent from machine skill dirs; overlay skill present.
	if _, err := os.Stat(filepath.Join(homeDir, ".claude", "skills", "retro", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected disabled core skill retro not to be synced, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".claude", "skills", "fleet-tool", "SKILL.md")); err != nil {
		t.Fatalf("expected overlay machine skill fleet-tool synced, err=%v", err)
	}

	// Repo-scoped skills (org-helper from overlay pack + repo-special from .opskit/local-skills)
	// MUST appear across all 5 harness repo skill dirs + .agents/skills, and MUST NOT bleed into home/.claude/skills.
	// Overlay/pack skills project direct content; repo local-skills project thin pointer stubs.
	for _, tc := range []struct {
		name    string
		wantSub string
		forbid  string
	}{
		{
			name:    "org-helper",
			wantSub: "# Org Helper",
			forbid:  "Canonical skill definition:",
		},
		{
			name:    "repo-special",
			wantSub: "Canonical skill definition: `.opskit/local-skills/repo-special/SKILL.md`.",
			forbid:  "# Repo Special",
		},
	} {
		if _, err := os.Stat(filepath.Join(homeDir, ".claude", "skills", tc.name, "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected repo skill %q NOT in machine dir, err=%v", tc.name, err)
		}
		for _, relDir := range []string{
			filepath.Join(".claude", "skills", tc.name, "SKILL.md"),
			filepath.Join(".codex", "skills", tc.name, "SKILL.md"),
			filepath.Join(".gemini", "skills", tc.name, "SKILL.md"),
			filepath.Join(".opencode", "skills", tc.name, "SKILL.md"),
			filepath.Join(".agents", "skills", tc.name, "SKILL.md"),
		} {
			raw, err := os.ReadFile(filepath.Join(repoDir, relDir))
			if err != nil {
				t.Errorf("missing synced repo skill %s: %v", relDir, err)
				continue
			}
			body := string(raw)
			if !strings.Contains(body, tc.wantSub) {
				t.Errorf("repo skill %s missing %q:\n%s", relDir, tc.wantSub, body)
			}
			if strings.Contains(body, tc.forbid) {
				t.Errorf("repo skill %s unexpectedly contained %q:\n%s", relDir, tc.forbid, body)
			}
		}
	}

	// RepoMCPs MUST appear across all 5 primary harnesses.
	for _, mcpCheck := range []struct {
		rel  string
		want string
	}{
		{".mcp.json", "repo-db"},
		{filepath.Join(".codex", "config.toml"), "mcp_servers.repo-db"},
		{filepath.Join(".gemini", "settings.json"), "repo-db"},
		{"opencode.jsonc", "repo-db"},
		{filepath.Join(".kimi-code", "mcp.json"), "repo-db"},
	} {
		raw, err := os.ReadFile(filepath.Join(repoDir, mcpCheck.rel))
		if err != nil {
			t.Errorf("read repo MCP file %s: %v", mcpCheck.rel, err)
			continue
		}
		if !strings.Contains(string(raw), mcpCheck.want) {
			t.Errorf("repo MCP file %s missing %q:\n%s", mcpCheck.rel, mcpCheck.want, string(raw))
		}
	}

	// Second Plan/Apply must be completely no-op.
	plan2, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir})
	if err != nil || plan2.NeedsApply {
		t.Fatalf("expected 2nd Plan to need no changes, got NeedsApply=%v err=%v", plan2.NeedsApply, err)
	}
}

func TestSyncEngineBackslashLockKeyPruneAndLocalRulesDirSymlink(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, tmp)
	if cfgDir, err := resolver.ConfigDir(); err == nil {
		_ = os.MkdirAll(cfgDir, 0o755)
	}
	profilePath, _ := resolver.ProfilePath()
	if err := os.WriteFile(profilePath, []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write a stale skill on disk and record its kit.lock entry with Windows-style backslashes.
	staleSkill := filepath.Join(repoDir, ".claude", "skills", "stale-one", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(staleSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	staleBody := []byte("---\nname: stale-one\ndescription: Stale\n---\n")
	if err := os.WriteFile(staleSkill, staleBody, 0o644); err != nil {
		t.Fatal(err)
	}
	store := syncer.NewFileLedgerStore()
	if err := store.Save(resolver.RepoLockPath(repoDir), formats.KitLock{
		Version: 1,
		Scope:   "repo",
		Entries: map[string]formats.KitLockEntry{
			`.claude\skills\stale-one\SKILL.md`: {
				SHA256:  atomicfile.SHA256Hex(staleBody),
				Mode:    "file",
				Adapter: "claude",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, resolver, store)
	res, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir})
	if err != nil {
		t.Fatalf("Apply pruning backslash lock entry: %v", err)
	}
	if res.Protected != 0 || res.Pruned == 0 {
		t.Fatalf("expected clean prune without false protect, got Protected=%d Pruned=%d", res.Protected, res.Pruned)
	}
	if _, err := os.Stat(staleSkill); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale backslash skill deleted, err=%v", err)
	}
	reloaded, err := store.Load(resolver.RepoLockPath(repoDir), harness.ScopeRepo)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Entries) == 0 {
		t.Fatal("expected repo lock populated")
	}
	for k := range reloaded.Entries {
		if strings.Contains(k, `\`) || strings.Contains(k, "stale-one") {
			t.Fatalf("stale backslash entry remained in kit.lock: %q", k)
		}
	}

	// Symlinked .opskit/local-rules directory must be rejected.
	outsideRules := filepath.Join(tmp, "outside-rules")
	if err := os.MkdirAll(outsideRules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideRules, "ext.md"), []byte("# Ext\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".opskit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideRules, filepath.Join(repoDir, ".opskit", "local-rules")); err == nil {
		if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlinked local-rules dir error, got: %v", err)
		}
	} else if runtime.GOOS != "windows" {
		t.Skipf("symlink unsupported: %v", err)
	}
}

func TestResolveConfiguredExtrasParityAndExternalSymlinks(t *testing.T) {
	t.Parallel()

	t.Run("shared pack in profile and opskit populates both scopes without duplicate rules and respects disabled rules", func(t *testing.T) {
		resolver, _, _ := newTestResolver(t, t.TempDir())
		cfgDir, err := resolver.ConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		packDir := filepath.Join(cfgDir, "packs", "custom-pack")
		if err := os.MkdirAll(filepath.Join(packDir, "rules"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(packDir, "skills", "custom-skill"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "rules", "10-keep.md"), []byte("# Keep Rule\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "rules", "20-drop.md"), []byte("# Drop Rule\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "rules", "30-core-drop.md"), []byte("# Core Drop Rule\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "skills", "custom-skill", "SKILL.md"), []byte("---\nname: custom-skill\ndescription: Custom pack skill\n---\nBody\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		prof := formats.ProfileConfig{
			Version:           1,
			Packs:             []string{"custom-pack"},
			DisabledCoreRules: []string{"30-core-drop"},
		}
		opskitCfg := formats.OpskitConfig{
			Version: 1,
			Packs:   []string{"custom-pack"},
			Policy: &formats.PolicyConfig{
				DisabledRules: []string{"20-drop.md"},
			},
		}

		// With wantRepo=false: PackRules omitted, PackSkills populated, RepoPackSkills empty.
		noRepo, err := syncer.ResolveConfiguredExtras(resolver, prof, opskitCfg, false, nil, nil)
		if err != nil {
			t.Fatalf("ResolveConfiguredExtras(wantRepo=false): %v", err)
		}
		if len(noRepo.PackRules) != 0 {
			t.Fatalf("expected zero PackRules when wantRepo=false, got %+v", noRepo.PackRules)
		}
		if len(noRepo.PackSkills) != 1 || noRepo.PackSkills[0].Name != "custom-skill" || len(noRepo.RepoPackSkills) != 0 {
			t.Fatalf("unexpected skill scopes for wantRepo=false: pack=%+v repo=%+v", noRepo.PackSkills, noRepo.RepoPackSkills)
		}

		// With wantRepo=true: both PackSkills and RepoPackSkills populated; disabled rules filtered out; PackRules not duplicated.
		withRepo, err := syncer.ResolveConfiguredExtras(resolver, prof, opskitCfg, true, nil, nil)
		if err != nil {
			t.Fatalf("ResolveConfiguredExtras(wantRepo=true): %v", err)
		}
		if len(withRepo.PackNames) != 1 || withRepo.PackNames[0] != "custom-pack" {
			t.Fatalf("expected deduplicated PackNames, got %v", withRepo.PackNames)
		}
		if len(withRepo.PackRules) != 1 || withRepo.PackRules[0].Name != "pack-custom-pack-10-keep.md" {
			t.Fatalf("expected only pack-custom-pack-10-keep.md after disabled rule filtering, got %+v", withRepo.PackRules)
		}
		if len(withRepo.PackSkills) != 1 || withRepo.PackSkills[0].Name != "custom-skill" {
			t.Fatalf("expected custom-skill in PackSkills, got %+v", withRepo.PackSkills)
		}
		if len(withRepo.RepoPackSkills) != 1 || withRepo.RepoPackSkills[0].Name != "custom-skill" {
			t.Fatalf("expected custom-skill in RepoPackSkills, got %+v", withRepo.RepoPackSkills)
		}
	})

	t.Run("external_skills rejects symlinked file, symlinked dir, and dir with symlinked SKILL.md", func(t *testing.T) {
		tmp := t.TempDir()
		resolver, _, _ := newTestResolver(t, tmp)
		realDir := filepath.Join(tmp, "real-ext")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(realDir, "SKILL.md")
		if err := os.WriteFile(realFile, []byte("---\nname: ext-sym\ndescription: External\n---\nHi\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		symFile := filepath.Join(tmp, "sym-skill.md")
		if err := os.Symlink(realFile, symFile); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		symDir := filepath.Join(tmp, "sym-dir")
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
		dirWithSymChild := filepath.Join(tmp, "dir-with-sym-skill")
		if err := os.MkdirAll(dirWithSymChild, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, filepath.Join(dirWithSymChild, "SKILL.md")); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}

		for _, tc := range []struct {
			label string
			path  string
		}{
			{"symlinked-file", symFile},
			{"symlinked-dir", symDir},
			{"dir-with-symlinked-SKILL.md", dirWithSymChild},
		} {
			prof := formats.ProfileConfig{
				Version: 1,
				ExternalSkills: []formats.ExternalSkillSpec{
					{Name: "ext-sym", Path: tc.path},
				},
			}
			_, err := syncer.ResolveConfiguredExtras(resolver, prof, formats.OpskitConfig{}, false, nil, nil)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
				t.Fatalf("%s: expected symlink error, got %v", tc.label, err)
			}
		}
	})
}

func TestSyncEnginePreservePathsSkipsForceOverwrite(t *testing.T) {
	t.Parallel()

	res, repoDir, home := newTestResolver(t, t.TempDir())

	customAgents := "# Custom Repo Guide\n\nDo not overwrite!\n"
	if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte(customAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npreserve_paths:\n  - AGENTS.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New(), codex.New()}, res, syncer.NewFileLedgerStore())
	applyRes, err := eng.Apply(context.Background(), syncer.Options{
		RepoRoot: repoDir,
		HomeDir:  home,
		Force:    true,
	})
	if err != nil {
		t.Fatalf("Apply with preserve_paths: %v", err)
	}
	for _, it := range applyRes.Items {
		if it.Scope == harness.ScopeRepo && it.LockKey == "AGENTS.md" {
			t.Fatalf("expected preserve_paths to skip repo AGENTS.md completely, got plan item %+v", it)
		}
	}
	got, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != customAgents {
		t.Fatalf("AGENTS.md was modified despite preserve_paths:\n%s", string(got))
	}
}

func TestSyncEnginePublicRepoPreservedAgentsEmitsOverridesAndExcludesLocalRules(t *testing.T) {
	t.Parallel()

	res, repoDir, home := newTestResolver(t, t.TempDir())
	if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".opskit", "local-rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	customAgents := "# Public Contributor Guide\n\nKeep PRs focused.\n"
	if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte(customAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit", "local-rules", "01-private.md"), []byte("# Private Repo Rule\n\nUse internal staging box.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\npreserve_paths:\n  - AGENTS.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine(
		[]harness.HarnessAdapter{claude.New(), antigravity.New(), gemini.New(), codex.New()},
		res,
		syncer.NewFileLedgerStore(),
	)
	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: home}
	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply public_repo + preserve_paths: %v", err)
	}

	// Tracked AGENTS.md must remain completely untouched.
	gotAgents, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if err != nil || string(gotAgents) != customAgents {
		t.Fatalf("AGENTS.md modified: %q (err=%v)", string(gotAgents), err)
	}

	// Override files must be emitted with core + local rules.
	for _, rel := range []string{"CLAUDE.local.md", "AGENTS.override.md", ".agents/rules/opskit.md"} {
		raw, err := os.ReadFile(filepath.Join(repoDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("expected override file %s: %v", rel, err)
		}
		if !strings.Contains(string(raw), "Use internal staging box.") {
			t.Errorf("%s missing private local-rule content:\n%s", rel, string(raw))
		}
	}

	// Repo GEMINI.md must NOT be emitted; ~/.gemini/settings.json must set context.fileName.
	if _, err := os.Stat(filepath.Join(repoDir, "GEMINI.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected GEMINI.md not to be emitted, err=%v", err)
	}
	gSettings, err := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if err != nil || !strings.Contains(string(gSettings), `"AGENTS.override.md"`) {
		t.Fatalf("expected ~/.gemini/settings.json context.fileName, got %q (err=%v)", string(gSettings), err)
	}

	// .git/info/exclude must exclude overrides + .opskit/local-rules/ + .opskit/local-skills/ + kit.lock.
	excl, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read .git/info/exclude: %v", err)
	}
	exclText := string(excl)
	for _, want := range []string{
		".opskit/kit.lock",
		".opskit/local-rules/",
		".opskit/local-skills/",
		"CLAUDE.local.md",
		"AGENTS.override.md",
		".agents/rules/opskit.md",
	} {
		if !strings.Contains(exclText, want) {
			t.Errorf(".git/info/exclude missing %q:\n%s", want, exclText)
		}
	}

	// Second Plan must be 100% idempotent with 0 drift and 0 protected.
	plan2, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	if plan2.NeedsApply || plan2.Protected != 0 {
		t.Fatalf("expected clean idempotent Plan 2, got NeedsApply=%t Protected=%d", plan2.NeedsApply, plan2.Protected)
	}
}

func TestSyncEngineMarkerSplicingPreservesHandAuthoredAgentsMD(t *testing.T) {
	t.Parallel()

	res, repoDir, home := newTestResolver(t, t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	handAuthored := "# My Private Repo\n\nCustom project invariants stay intact.\n"
	agentsPath := filepath.Join(repoDir, "AGENTS.md")
	if err := os.WriteFile(agentsPath, []byte(handAuthored), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine(
		[]harness.HarnessAdapter{claude.New(), codex.New(), gemini.New()},
		res,
		syncer.NewFileLedgerStore(),
	)
	ctx := context.Background()
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}
	applyRes, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply marker splice: %v", err)
	}
	if applyRes.Protected != 0 {
		t.Fatalf("expected 0 protected on initial marker splice onto hand-authored AGENTS.md, got %+v", applyRes)
	}

	spliced, err := os.ReadFile(agentsPath)
	if err != nil {
		t.Fatal(err)
	}
	splicedText := string(spliced)
	if !strings.Contains(splicedText, "Custom project invariants stay intact.") {
		t.Fatalf("hand-authored prose lost after marker splice:\n%s", splicedText)
	}
	if !strings.Contains(splicedText, harness.RuleBeginMarker) || !strings.Contains(splicedText, harness.RuleEndMarker) {
		t.Fatalf("expected opskit markers in AGENTS.md:\n%s", splicedText)
	}

	// User edits OUTSIDE markers must stay NoOp (0 drift, 0 protected).
	editedOutside := strings.Replace(splicedText, "Custom project invariants stay intact.", "Updated by developer freely.", 1) + "\n## Footer\nAlso untouched.\n"
	if err := os.WriteFile(agentsPath, []byte(editedOutside), 0o644); err != nil {
		t.Fatal(err)
	}
	planOutside, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan after outside edit: %v", err)
	}
	if planOutside.NeedsApply || planOutside.Protected != 0 {
		t.Fatalf("expected outside edit to stay clean, got NeedsApply=%t Protected=%d", planOutside.NeedsApply, planOutside.Protected)
	}

	// User edits INSIDE markers must trigger ActionProtectModified without --force.
	editedInside := strings.Replace(editedOutside, harness.RuleBeginMarker+"\n", harness.RuleBeginMarker+"\nTAMPERED\n", 1)
	if err := os.WriteFile(agentsPath, []byte(editedInside), 0o644); err != nil {
		t.Fatal(err)
	}
	planInside, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan after inside edit: %v", err)
	}
	if planInside.Protected == 0 {
		t.Fatalf("expected edit inside markers to trigger Protected > 0, got %+v", planInside)
	}
}

func TestSyncEngineOverlayPerRepoRulesProjectIntoPublicOverrides(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	res, _, home := newTestResolver(t, tmp)
	repoDir := filepath.Join(tmp, "my-public-project")
	ovRepoRulesDir := filepath.Join(tmp, "my-fleet", "repo-rules", "my-public-project")
	for _, d := range []string{
		gitInfoDir(t, repoDir),
		ovRepoRulesDir,
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".gemini", "config"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	profPath, _ := res.ProfilePath()
	if err := os.WriteFile(profPath, []byte("version: 1\noverlays:\n  - name: my-fleet\n    path: "+filepath.Join(tmp, "my-fleet")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRepoRulesDir, "01-deploy.md"), []byte("# Overlay Repo Rule\n\nDeploy via private release runner.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	publicAgents := "# Public README-facing Agents\n"
	if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte(publicAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\npreserve_paths:\n  - AGENTS.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New(), antigravity.New()}, res, syncer.NewFileLedgerStore())
	if _, err := eng.Apply(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: home}); err != nil {
		t.Fatalf("Apply with overlay repo-rules: %v", err)
	}

	gotAgents, _ := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if string(gotAgents) != publicAgents {
		t.Fatalf("AGENTS.md mutated:\n%s", string(gotAgents))
	}
	for _, rel := range []string{"CLAUDE.local.md", ".agents/rules/opskit.md"} {
		raw, err := os.ReadFile(filepath.Join(repoDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !strings.Contains(string(raw), "Deploy via private release runner.") {
			t.Fatalf("%s missing overlay repo-rule:\n%s", rel, string(raw))
		}
	}
}

func TestSyncEngineLocalSkillMultiFileAssetsLifecycle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	res, repoDir, home := newTestResolver(t, root)

	// Author a multi-file repo-local skill whose folder name differs from frontmatter name.
	skillSrc := filepath.Join(repoDir, ".opskit", "local-skills", "multi-file-skill-dir")
	for _, d := range []string{
		gitInfoDir(t, repoDir),
		filepath.Join(skillSrc, "references"),
		filepath.Join(skillSrc, "scripts"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	skillMDv1 := "---\nname: multi-file-skill\ndescription: Multi-file repo workflow v1.\nallowed-tools: Read, Grep\n---\n\n# Detailed Instructions\nSee [ops](references/operations.md).\n"
	if err := os.WriteFile(filepath.Join(skillSrc, "SKILL.md"), []byte(skillMDv1), 0o644); err != nil {
		t.Fatal(err)
	}
	refBody := []byte("# Operations v1\n")
	scriptBody := []byte("#!/bin/sh\necho ok\n")
	if err := os.WriteFile(filepath.Join(skillSrc, "references", "operations.md"), refBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillSrc, "scripts", "run.sh"), scriptBody, 0o755); err != nil {
		t.Fatal(err)
	}

	profPath, _ := res.ProfilePath()
	profYAML := `version: 1
harnesses:
  antigravity:
    enabled: true
  claude:
    enabled: true
  codex:
    enabled: true
  gemini:
    enabled: true
  kimi:
    enabled: true
  opencode:
    enabled: true
`
	if err := os.WriteFile(profPath, []byte(profYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	adapters := []harness.HarnessAdapter{
		antigravity.New(),
		claude.New(),
		codex.New(),
		gemini.New(),
		kimi.New(),
		opencode.New(),
	}
	store := syncer.NewFileLedgerStore()
	eng := syncer.NewEngine(adapters, res, store)

	skillTargets := []struct {
		dir     string
		adapter string
	}{
		{".claude/skills", "claude"},
		{".codex/skills", "codex"},
		{".gemini/skills", "gemini"},
		{".opencode/skills", "opencode"},
		{".agents/skills", "antigravity"},
	}

	// Phase 1: Pre-seed a legacy multi-file installation + kit.lock + .git/info/exclude
	// to verify upgrade healing to thin pointer stubs + asset pruning + empty-dir cleanup
	// + exclude shrinking WITHOUT --force.
	legacyEntries := make(map[string]formats.KitLockEntry)
	var legacyExcludeLines []string
	legacyExcludeLines = append(legacyExcludeLines, "# ops-kit (public_repo)", ".opskit/kit.lock", ".opskit/local-rules/", ".opskit/local-skills/")
	for _, st := range skillTargets {
		base := filepath.Join(repoDir, filepath.FromSlash(st.dir), "multi-file-skill")
		for _, sub := range []string{"references", "scripts"} {
			if err := os.MkdirAll(filepath.Join(base, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(base, "SKILL.md"), []byte(skillMDv1), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "references", "operations.md"), refBody, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "scripts", "run.sh"), scriptBody, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, item := range []struct {
			rel  string
			data []byte
		}{
			{"SKILL.md", []byte(skillMDv1)},
			{"references/operations.md", refBody},
			{"scripts/run.sh", scriptBody},
		} {
			lk := st.dir + "/multi-file-skill/" + item.rel
			legacyEntries[lk] = formats.KitLockEntry{
				SHA256:  atomicfile.SHA256Hex(item.data),
				Mode:    "file",
				Adapter: st.adapter,
			}
			legacyExcludeLines = append(legacyExcludeLines, lk)
		}
	}
	legacyExcludeLines = append(legacyExcludeLines, "# end ops-kit (public_repo)")
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "info", "exclude"), []byte(strings.Join(legacyExcludeLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(res.RepoLockPath(repoDir), formats.KitLock{
		Version: 1,
		Scope:   "repo",
		Entries: legacyEntries,
	}); err != nil {
		t.Fatal(err)
	}

	// Place an untracked foreign note inside one skill's references/ dir to verify it survives upgrade cleanup.
	foreignNote := filepath.Join(repoDir, ".opencode", "skills", "multi-file-skill", "references", "user-note.txt")
	if err := os.WriteFile(foreignNote, []byte("keep foreign note\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	applyUpgrade, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("Apply upgrade: %v", err)
	}
	if applyUpgrade.Healed < 5 || applyUpgrade.Pruned < 10 {
		t.Fatalf("expected 5 healed stubs and 10 pruned legacy assets, got %+v", applyUpgrade)
	}

	// Assert all 5 harness repo skill dirs contain ONLY thin pointer stubs (no duplicated body or assets).
	wantPointer := "Canonical skill definition: `.opskit/local-skills/multi-file-skill-dir/SKILL.md`."
	for _, st := range skillTargets {
		base := filepath.Join(repoDir, filepath.FromSlash(st.dir), "multi-file-skill")
		raw, err := os.ReadFile(filepath.Join(base, "SKILL.md"))
		if err != nil {
			t.Fatalf("read stub %s: %v", st.dir, err)
		}
		body := string(raw)
		if !strings.Contains(body, "allowed-tools: Read, Grep") {
			t.Errorf("stub %s lost extra frontmatter:\n%s", st.dir, body)
		}
		if !strings.Contains(body, wantPointer) {
			t.Errorf("stub %s missing canonical pointer %q:\n%s", st.dir, wantPointer, body)
		}
		if strings.Contains(body, "# Detailed Instructions") {
			t.Errorf("stub %s duplicated full body:\n%s", st.dir, body)
		}
		for _, stale := range []string{
			filepath.Join(base, "references", "operations.md"),
			filepath.Join(base, "scripts", "run.sh"),
		} {
			if _, serr := os.Stat(stale); !os.IsNotExist(serr) {
				t.Errorf("expected stale asset %s pruned, stat err=%v", stale, serr)
			}
		}
		if _, serr := os.Stat(filepath.Join(base, "scripts")); !os.IsNotExist(serr) {
			t.Errorf("expected empty scripts/ dir removed under %s, stat err=%v", st.dir, serr)
		}
		if st.dir != ".opencode/skills" {
			if _, serr := os.Stat(filepath.Join(base, "references")); !os.IsNotExist(serr) {
				t.Errorf("expected empty references/ dir removed under %s, stat err=%v", st.dir, serr)
			}
		}
	}
	if gotForeign, err := os.ReadFile(foreignNote); err != nil || string(gotForeign) != "keep foreign note\n" {
		t.Fatalf("expected foreign note under .opencode to survive cleanup, got %q err=%v", string(gotForeign), err)
	}

	// Verify kit.lock pruned all stale asset entries and kept all 5 stub entries.
	repoLock, err := store.Load(res.RepoLockPath(repoDir), harness.ScopeRepo)
	if err != nil {
		t.Fatalf("load repo kit.lock: %v", err)
	}
	for lk := range repoLock.Entries {
		if strings.Contains(lk, "multi-file-skill/references/") || strings.Contains(lk, "multi-file-skill/scripts/") {
			t.Errorf("stale asset entry %q remained in kit.lock", lk)
		}
	}
	for _, st := range skillTargets {
		lk := st.dir + "/multi-file-skill/SKILL.md"
		if _, ok := repoLock.Entries[lk]; !ok {
			t.Errorf("missing stub entry %q in kit.lock", lk)
		}
	}

	// Verify public_repo .git/info/exclude shrunk to drop stale assets while keeping stubs + .opskit/local-skills/.
	excludeBytes, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read exclude: %v", err)
	}
	excludeText := string(excludeBytes)
	for _, st := range skillTargets {
		wantStub := st.dir + "/multi-file-skill/SKILL.md"
		if !strings.Contains(excludeText, wantStub) {
			t.Errorf("expected stub %q in .git/info/exclude:\n%s", wantStub, excludeText)
		}
	}
	if !strings.Contains(excludeText, ".opskit/local-skills/") {
		t.Errorf("expected .opskit/local-skills/ excluded when public_repo=true and track_local_authored=false:\n%s", excludeText)
	}
	if strings.Contains(excludeText, "references/operations.md") || strings.Contains(excludeText, "scripts/run.sh") {
		t.Errorf("expected pruned asset paths dropped from .git/info/exclude:\n%s", excludeText)
	}

	// Phase 2: public_repo + track_local_authored: true keeps stubs excluded while letting .opskit/local-skills/ be tracked.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\ntrack_local_authored: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("Apply track_local_authored: %v", err)
	}
	excludeTrackedBytes, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read exclude (track_local_authored): %v", err)
	}
	excludeTracked := string(excludeTrackedBytes)
	if strings.Contains(excludeTracked, ".opskit/local-skills/") {
		t.Errorf("expected track_local_authored: true to keep .opskit/local-skills/ committable:\n%s", excludeTracked)
	}
	if !strings.Contains(excludeTracked, ".claude/skills/multi-file-skill/SKILL.md") {
		t.Errorf("expected projected stub still excluded under track_local_authored: true:\n%s", excludeTracked)
	}

	// Phase 3: Hand-edited stub must yield ActionProtectModified without --force while unmodified stubs heal.
	claudeStub := filepath.Join(repoDir, ".claude", "skills", "multi-file-skill", "SKILL.md")
	if err := os.WriteFile(claudeStub, []byte("---\nname: multi-file-skill\ndescription: Local hand edit.\n---\n# Hand edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillMDv2 := "---\nname: multi-file-skill\ndescription: Multi-file repo workflow v2.\nallowed-tools: Read, Grep\n---\n\n# Detailed Instructions v2\n"
	if err := os.WriteFile(filepath.Join(skillSrc, "SKILL.md"), []byte(skillMDv2), 0o644); err != nil {
		t.Fatal(err)
	}
	planProtect, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("Plan protect: %v", err)
	}
	sawClaudeProtected := false
	for _, it := range planProtect.Items {
		if it.LockKey == ".claude/skills/multi-file-skill/SKILL.md" && it.Action == syncer.ActionProtectModified {
			sawClaudeProtected = true
		}
	}
	if !sawClaudeProtected {
		t.Fatalf("expected ActionProtectModified on hand-edited claude stub, got items: %+v", planProtect.Items)
	}
	applyProtect, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("Apply protect: %v", err)
	}
	if applyProtect.Protected == 0 || applyProtect.Healed < 4 {
		t.Fatalf("expected 1 protected claude stub and 4 healed stubs, got %+v", applyProtect)
	}
	gotClaudeStub, _ := os.ReadFile(claudeStub)
	if !strings.Contains(string(gotClaudeStub), "# Hand edit") {
		t.Fatalf("expected local hand edit on claude stub protected, got:\n%s", string(gotClaudeStub))
	}
	gotAgentsStub, _ := os.ReadFile(filepath.Join(repoDir, ".agents", "skills", "multi-file-skill", "SKILL.md"))
	if !strings.Contains(string(gotAgentsStub), "Multi-file repo workflow v2.") {
		t.Fatalf("expected unmodified antigravity stub healed to v2, got:\n%s", string(gotAgentsStub))
	}
}

func TestSyncerProjectsExternalSkillsAndLocalPackMultiFileAssets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	res, repoDir, home := newTestResolver(t, root)
	cfgDir, err := res.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}

	// Local pack with multi-file skill asset + script.
	packSkillDir := filepath.Join(cfgDir, "packs", "audit-pack", "skills", "pack-helper")
	for _, d := range []string{
		filepath.Join(packSkillDir, "references"),
		filepath.Join(packSkillDir, "scripts"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(packSkillDir, "SKILL.md"), []byte("---\nname: pack-helper\ndescription: Pack helper.\n---\n# Pack\n"), 0o644)
	_ = os.WriteFile(filepath.Join(packSkillDir, "references", "checklist.md"), []byte("# Checklist\n"), 0o644)
	_ = os.WriteFile(filepath.Join(packSkillDir, "scripts", "lint.sh"), []byte("#!/bin/sh\necho lint\n"), 0o755)

	// External skill directory with references/ asset.
	extDir := filepath.Join(home, "ext-skills", "ext-bundle")
	if err := os.MkdirAll(filepath.Join(extDir, "references"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(extDir, "SKILL.md"), []byte("---\nname: ext-bundle\ndescription: External bundle.\n---\n# Ext\n"), 0o644)
	_ = os.WriteFile(filepath.Join(extDir, "references", "api.md"), []byte("# API\n"), 0o644)

	profPath, _ := res.ProfilePath()
	_ = os.WriteFile(profPath, []byte(`version: 1
harnesses:
  claude:
    enabled: true
packs:
  - audit-pack
external_skills:
  - name: ext-bundle
    path: ~/ext-skills/ext-bundle
`), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644)

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, res, syncer.NewFileLedgerStore())
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home}); err != nil {
		t.Fatalf("Apply external_skills + local pack: %v", err)
	}

	for _, p := range []string{
		filepath.Join(home, ".claude", "skills", "pack-helper", "SKILL.md"),
		filepath.Join(home, ".claude", "skills", "pack-helper", "references", "checklist.md"),
		filepath.Join(home, ".claude", "skills", "pack-helper", "scripts", "lint.sh"),
		filepath.Join(home, ".claude", "skills", "ext-bundle", "SKILL.md"),
		filepath.Join(home, ".claude", "skills", "ext-bundle", "references", "api.md"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected projected asset %s on disk: %v", p, err)
		}
	}

	machineLockPath, err := res.MachineLockPath()
	if err != nil {
		t.Fatal(err)
	}
	machineLock, err := syncer.NewFileLedgerStore().Load(machineLockPath, harness.ScopeMachine)
	if err != nil {
		t.Fatalf("LoadLockfile machine: %v", err)
	}
	for _, wantKey := range []string{
		"~/.claude/skills/pack-helper/references/checklist.md",
		"~/.claude/skills/pack-helper/scripts/lint.sh",
		"~/.claude/skills/ext-bundle/references/api.md",
	} {
		if _, ok := machineLock.Entries[wantKey]; !ok {
			t.Fatalf("missing lockfile entry %q", wantKey)
		}
	}
}

func TestSyncEngineProjectionLocalPrivateRepoAndTrackLocalAuthored(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	res, repoDir, home := newTestResolver(t, t.TempDir())
	for _, d := range []string{
		gitInfoDir(t, repoDir),
		filepath.Join(repoDir, ".opskit", "local-rules"),
		filepath.Join(repoDir, ".opskit", "local-skills", "repo-helper"),
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".codex"),
		filepath.Join(home, ".gemini", "config"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte("# Tracked Agents Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit", "local-rules", "01-local.md"), []byte("# Local Rule\nKeep local authored committable.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit", "local-skills", "repo-helper", "SKILL.md"), []byte("---\nname: repo-helper\ndescription: Local repo helper.\n---\n# Helper\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Private repo (public_repo: false) with projection: local.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: false\nprojection: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New(), codex.New(), antigravity.New()}, res, syncer.NewFileLedgerStore())
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("Apply projection: local on private repo: %v", err)
	}

	// Tracked AGENTS.md must remain untouched; override files emitted.
	gotAgents, _ := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if string(gotAgents) != "# Tracked Agents Guide\n" {
		t.Fatalf("AGENTS.md should not be modified under projection: local, got %q", string(gotAgents))
	}
	for _, rel := range []string{"CLAUDE.local.md", "AGENTS.override.md", ".agents/rules/opskit.md"} {
		if _, err := os.Stat(filepath.Join(repoDir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected override file %s: %v", rel, err)
		}
	}

	// .git/info/exclude must exclude kit.lock and generated harness projections,
	// while NOT excluding .opskit/local-rules/ or .opskit/local-skills/.
	excl, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read exclude: %v", err)
	}
	exclText := string(excl)
	for _, want := range []string{".opskit/kit.lock", "CLAUDE.local.md", "AGENTS.override.md", ".agents/rules/opskit.md"} {
		if !strings.Contains(exclText, want) {
			t.Errorf("expected %q in .git/info/exclude:\n%s", want, exclText)
		}
	}
	for _, unwanted := range []string{".opskit/local-rules/", ".opskit/local-skills/"} {
		if strings.Contains(exclText, unwanted) {
			t.Errorf("did not expect %q in .git/info/exclude on private projection: local:\n%s", unwanted, exclText)
		}
	}

	// 2. Public repo with track_local_authored: true also keeps local-rules/local-skills committable.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\nprojection: local\ntrack_local_authored: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("Apply public_repo + track_local_authored: %v", err)
	}
	excl2, _ := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if strings.Contains(string(excl2), ".opskit/local-rules/") || strings.Contains(string(excl2), ".opskit/local-skills/") {
		t.Fatalf("expected track_local_authored: true to keep local-rules/local-skills out of exclude:\n%s", string(excl2))
	}
	if !strings.Contains(string(excl2), ".opskit/kit.lock") {
		t.Fatalf("expected .opskit/kit.lock in exclude:\n%s", string(excl2))
	}
}

func TestSyncEngineCanonicalSlugOverlayRepoOverrideIncludeInstructionsAndRegistry(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	res, _, home := newTestResolver(t, tmp)

	// Checkout folder name differs from canonical remote slug ("example-service").
	repoDir := filepath.Join(tmp, "worktrees", "wt-feature-branch")
	ovRoot := filepath.Join(tmp, "my-fleet")
	ovRepoDir := filepath.Join(ovRoot, "repos", "example-service")
	cfgDir, _ := res.ConfigDir()

	for _, d := range []string{
		repoDir,
		filepath.Join(ovRepoDir, "rules"),
		filepath.Join(ovRepoDir, "skills", "fleet-repo-skill"),
		filepath.Join(ovRoot, "packs", "fleet-pack", "rules"),
		filepath.Join(ovRoot, "packs", "fleet-pack", "skills", "fleet-pack-skill"),
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".codex"),
		cfgDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	initGit := exec.Command("git", "-C", repoDir, "init")
	if out, err := initGit.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	setRemote := exec.Command("git", "-C", repoDir, "config", "remote.origin.url", "https://example.com/hive-controls/example-service.git")
	if out, err := setRemote.CombinedOutput(); err != nil {
		t.Fatalf("git config remote.origin.url: %v (%s)", err, string(out))
	}

	profPath, _ := res.ProfilePath()
	if err := os.WriteFile(profPath, []byte("version: 1\noverlays:\n  - name: my-fleet\n    path: "+ovRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Overlay repos/example-service/ provides rules, skills, and repo.yaml with projection: local,
	// extra pack, preserve_paths, include_instructions, and repo MCP.
	if err := os.WriteFile(filepath.Join(ovRepoDir, "rules", "01-fleet-repo.md"), []byte("# Fleet Repo Rule\nFollow fleet SLA.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRepoDir, "skills", "fleet-repo-skill", "SKILL.md"), []byte("---\nname: fleet-repo-skill\ndescription: Overlay repo skill.\n---\n# Fleet Repo Skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRoot, "packs", "fleet-pack", "rules", "01-pack.md"), []byte("# Fleet Pack Rule\nUse fleet pack.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRoot, "packs", "fleet-pack", "skills", "fleet-pack-skill", "SKILL.md"), []byte("---\nname: fleet-pack-skill\ndescription: Pack skill.\n---\n# Pack Skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRepoDir, "repo.yaml"), []byte(`version: 1
projection: local
packs:
  - fleet-pack
preserve_paths:
  - CLAUDE.md
include_instructions:
  - CLAUDE.md
mcps:
  fleet-repo-mcp:
    command: fleet-mcp-bin
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Committed team CLAUDE.md inside repoDir (never copied to overlay; read directly at sync time).
	if err := os.WriteFile(filepath.Join(repoDir, "CLAUDE.md"), []byte("# Team Claude Guide\nNever edit vendor/.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New(), codex.New()}, res, syncer.NewFileLedgerStore())

	// DryRun must NOT register the repo in repos.json.
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true, DryRun: true}); err != nil {
		t.Fatalf("Apply DryRun: %v", err)
	}
	dataDir, err := res.DataDir()
	if err != nil {
		t.Fatal(err)
	}
	regBefore, err := repos.Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(regBefore.Repos) != 0 {
		t.Fatalf("expected DryRun not to upsert repos.json, got %+v", regBefore.Repos)
	}

	// Real Apply merges overlay repos/example-service/, applies include_instructions, and upserts repos.json.
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Team CLAUDE.md must remain untouched (preserve_paths from repo.yaml).
	gotClaudeMD, _ := os.ReadFile(filepath.Join(repoDir, "CLAUDE.md"))
	if string(gotClaudeMD) != "# Team Claude Guide\nNever edit vendor/.\n" {
		t.Fatalf("CLAUDE.md was unexpectedly mutated: %q", string(gotClaudeMD))
	}

	// CLAUDE.local.md must include fleet rules/pack rules, and skip CLAUDE.md natively.
	claudeLocal, err := os.ReadFile(filepath.Join(repoDir, "CLAUDE.local.md"))
	if err != nil {
		t.Fatalf("read CLAUDE.local.md: %v", err)
	}
	if !strings.Contains(string(claudeLocal), "Follow fleet SLA.") || !strings.Contains(string(claudeLocal), "Use fleet pack.") {
		t.Fatalf("CLAUDE.local.md missing overlay rules:\n%s", string(claudeLocal))
	}
	if strings.Contains(string(claudeLocal), "<!-- opskit:include CLAUDE.md -->") {
		t.Fatalf("CLAUDE.local.md must skip native CLAUDE.md:\n%s", string(claudeLocal))
	}

	// AGENTS.override.md (Codex) must include CLAUDE.md with opskit:include header.
	agentsOverride, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.override.md"))
	if err != nil {
		t.Fatalf("read AGENTS.override.md: %v", err)
	}
	if !strings.Contains(string(agentsOverride), "<!-- opskit:include CLAUDE.md -->\n# Team Claude Guide\nNever edit vendor/.") {
		t.Fatalf("AGENTS.override.md missing included CLAUDE.md:\n%s", string(agentsOverride))
	}

	// Overlay repo skill + fleet-pack skill must be projected as repo skills.
	for _, skillRel := range []string{
		".claude/skills/fleet-repo-skill/SKILL.md",
		".claude/skills/fleet-pack-skill/SKILL.md",
	} {
		if _, err := os.Stat(filepath.Join(repoDir, filepath.FromSlash(skillRel))); err != nil {
			t.Fatalf("expected projected repo skill %s: %v", skillRel, err)
		}
	}

	// Overlay repo MCP must be projected to .mcp.json.
	mcpRaw, err := os.ReadFile(filepath.Join(repoDir, ".mcp.json"))
	if err != nil || !strings.Contains(string(mcpRaw), `"fleet-repo-mcp"`) {
		t.Fatalf("expected fleet-repo-mcp in .mcp.json, got %q (err=%v)", string(mcpRaw), err)
	}

	// repos.json must contain the canonical entry with slug "example-service" and projection "local".
	regAfter, err := repos.Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(regAfter.Repos) != 1 {
		t.Fatalf("expected 1 repo in repos.json, got %+v", regAfter.Repos)
	}
	entry := regAfter.Repos[0]
	if entry.Slug != "example-service" || entry.Projection != "local" {
		t.Fatalf("unexpected repos.json entry: %+v", entry)
	}
}

func TestSyncEngineIncludeInstructionsRejectsUnsafePaths(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	res, repoDir, home := newTestResolver(t, tmp)
	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, res, syncer.NewFileLedgerStore())

	outsideFile := filepath.Join(tmp, "outside.md")
	if err := os.WriteFile(outsideFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	setInclude := func(p string) {
		t.Helper()
		cfg := fmt.Sprintf("version: 1\nprofile: standard\nprojection: local\ninclude_instructions:\n  - %q\n", p)
		if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, bad := range []string{outsideFile, "/etc/passwd", "../outside.md", "subdir/../AGENTS.md", "~/secret.md", "~/.ssh/id_rsa"} {
		setInclude(bad)
		if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err == nil {
			t.Errorf("Plan succeeded for unsafe include_instructions %q, want error", bad)
		}
	}

	// Secret path (.env) inside repo must be rejected fail-closed.
	if err := os.WriteFile(filepath.Join(repoDir, ".env"), []byte("API_KEY=demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setInclude(".env")
	if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err == nil {
		t.Fatal("expected error for secret path .env in include_instructions")
	}

	// Directory (non-regular file) must be rejected.
	setInclude("subdir")
	if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err == nil {
		t.Fatal("expected error when include_instructions points to a directory")
	}

	// Oversized file > content.MaxSkillAssetBytes must be rejected.
	bigPath := filepath.Join(repoDir, "BIG.md")
	bigData := make([]byte, content.MaxSkillAssetBytes+1)
	if err := os.WriteFile(bigPath, bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	setInclude("BIG.md")
	if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err == nil {
		t.Fatal("expected error for oversized include_instructions file")
	}
	_ = os.Remove(bigPath)

	// Symlinked file inside repo must be rejected.
	insideTarget := filepath.Join(repoDir, "real.md")
	_ = os.WriteFile(insideTarget, []byte("real\n"), 0o644)
	symPath := filepath.Join(repoDir, "sym.md")
	if err := os.Symlink(insideTarget, symPath); err == nil {
		setInclude("sym.md")
		if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err == nil {
			t.Fatal("expected error for symlinked include_instructions file")
		}
	}

	// Symlinked parent directory inside repo must be rejected.
	if err := os.WriteFile(filepath.Join(repoDir, "subdir", "note.md"), []byte("inside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(repoDir, "symdir")
	if err := os.Symlink(filepath.Join(repoDir, "subdir"), symDir); err == nil {
		setInclude("symdir/note.md")
		if _, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}); err == nil {
			t.Fatal("expected error for include_instructions under symlinked parent dir")
		}
	}
}

func TestSyncEngineProjectionLocalIncludeClaudeMDWithoutPreservePaths(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	res, repoDir, home := newTestResolver(t, t.TempDir())
	for _, d := range []string{
		gitInfoDir(t, repoDir),
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".codex"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	teamClaude := "# Team Claude Guide\nDo not overwrite me.\n"
	if err := os.WriteFile(filepath.Join(repoDir, "CLAUDE.md"), []byte(teamClaude), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: local\ninclude_instructions:\n  - CLAUDE.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New(), codex.New()}, res, syncer.NewFileLedgerStore())
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}

	plan, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Protected != 0 {
		t.Fatalf("expected Protected=0 without preserve_paths under projection: local, got %d (%+v)", plan.Protected, plan.Items)
	}

	applyRes, err := eng.Apply(ctx, opts)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if applyRes.Protected != 0 {
		t.Fatalf("expected apply Protected=0, got %+v", applyRes)
	}

	gotClaude, err := os.ReadFile(filepath.Join(repoDir, "CLAUDE.md"))
	if err != nil || string(gotClaude) != teamClaude {
		t.Fatalf("CLAUDE.md was mutated under projection: local: %q (err=%v)", string(gotClaude), err)
	}
	claudeLocal, err := os.ReadFile(filepath.Join(repoDir, "CLAUDE.local.md"))
	if err != nil {
		t.Fatalf("read CLAUDE.local.md: %v", err)
	}
	if strings.Contains(string(claudeLocal), "<!-- opskit:include CLAUDE.md -->") {
		t.Fatalf("CLAUDE.local.md must not include native CLAUDE.md:\n%s", string(claudeLocal))
	}
	agentsOverride, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.override.md"))
	if err != nil {
		t.Fatalf("read AGENTS.override.md: %v", err)
	}
	if !strings.Contains(string(agentsOverride), "<!-- opskit:include CLAUDE.md -->\n# Team Claude Guide") {
		t.Fatalf("AGENTS.override.md missing included CLAUDE.md:\n%s", string(agentsOverride))
	}
}

func TestSyncEngineDotRepoRootResolution(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	res, _, home := newTestResolver(t, tmp)

	repoDir := filepath.Join(tmp, "dot-real-slug")
	ovRoot := filepath.Join(tmp, "my-fleet")
	ovRepoDir := filepath.Join(ovRoot, "repos", "dot-real-slug")
	cfgDir, _ := res.ConfigDir()
	for _, d := range []string{
		gitInfoDir(t, repoDir),
		filepath.Join(ovRepoDir, "rules"),
		filepath.Join(home, ".claude"),
		cfgDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	profPath, _ := res.ProfilePath()
	if err := os.WriteFile(profPath, []byte("version: 1\noverlays:\n  - name: my-fleet\n    path: "+ovRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRepoDir, "rules", "01-dot.md"), []byte("# Dot Slug Rule\nResolved via Abs.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Chdir(repoDir)

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, res, syncer.NewFileLedgerStore())
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: ".", HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("Apply with RepoRoot='.': %v", err)
	}

	claudeLocal, err := os.ReadFile(filepath.Join(repoDir, "CLAUDE.local.md"))
	if err != nil || !strings.Contains(string(claudeLocal), "Resolved via Abs.") {
		t.Fatalf("expected overlay rule from resolved slug 'dot-real-slug', got %q (err=%v)", string(claudeLocal), err)
	}
	dataDir, _ := res.DataDir()
	reg, err := repos.Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Repos) != 1 || reg.Repos[0].Slug != "dot-real-slug" {
		t.Fatalf("expected repos.json slug 'dot-real-slug', got %+v", reg.Repos)
	}
}

func TestSyncEngineExcludeSwitchToCommittedAndPublicCommitted(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	res, repoDir, home := newTestResolver(t, t.TempDir())
	for _, d := range []string{
		gitInfoDir(t, repoDir),
		filepath.Join(home, ".claude"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	excludePath := filepath.Join(repoDir, ".git", "info", "exclude")
	if err := os.WriteFile(excludePath, []byte("# user exclude\n*.tmp\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, res, syncer.NewFileLedgerStore())
	opts := syncer.Options{RepoRoot: repoDir, HomeDir: home, RepoOnly: true}

	// 1. projection: local writes managed exclude block.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\nprojection: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply local: %v", err)
	}
	exclLocal, _ := os.ReadFile(excludePath)
	if !strings.Contains(string(exclLocal), "# ops-kit (public_repo)") || !strings.Contains(string(exclLocal), "CLAUDE.local.md") {
		t.Fatalf("expected managed exclude block under projection: local, got:\n%s", string(exclLocal))
	}

	// 2. Switching to projection: committed (even with public_repo: true) cleans up the managed block
	// and does not exclude AGENTS.md or CLAUDE.md, while keeping user excludes intact.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\nprojection: committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	planSwitch, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan switch to committed: %v", err)
	}
	if !planSwitch.NeedsApply {
		t.Fatal("expected NeedsApply=true when switching from local to committed")
	}
	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply switch to committed: %v", err)
	}
	exclCommitted, _ := os.ReadFile(excludePath)
	exclStr := string(exclCommitted)
	if strings.Contains(exclStr, "# ops-kit (public_repo)") || strings.Contains(exclStr, "AGENTS.md") || strings.Contains(exclStr, "CLAUDE.md") {
		t.Fatalf("expected managed exclude block removed under projection: committed:\n%s", exclStr)
	}
	if !strings.Contains(exclStr, "*.tmp") {
		t.Fatalf("expected user exclude *.tmp preserved:\n%s", exclStr)
	}

	planAfter, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan after switch: %v", err)
	}
	if planAfter.NeedsApply {
		t.Fatalf("expected idempotent clean Plan after switch to committed, got NeedsApply=true (%+v)", planAfter.Items)
	}
}

func TestSyncEngineHermesSoulIsolationAndSharedIncludeInstructionsNoCollision(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repo := filepath.Join(tmp, "repo")
	localRulesDir := filepath.Join(repo, ".opskit", "local-rules")
	for _, d := range []string{home, cfgDir, dataDir, repo, localRulesDir, filepath.Join(home, ".claude"), filepath.Join(home, ".codex"), filepath.Join(home, ".gemini"), filepath.Join(home, ".hermes", "profiles", "default")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".hermes", "active_profile"), []byte("default\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			}
			return "", false
		},
	}

	// Global profile with python pack; repo with go pack, local rule, and unsorted include_instructions.
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\npacks: [python]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("@AGENTS.md\n# Claude Guidance\nUse repo helper.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "GEMINI.md"), []byte("# Gemini Guidance\nFollow layout.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRulesDir, "90-repo-local.md"), []byte("# Repo Local Sentinel\nUNIQUE_REPO_LOCAL_MARKER\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opskitYAML := `version: 1
profile: standard
projection: committed
packs: [go]
preserve_paths: [CLAUDE.md]
include_instructions: ["./GEMINI.md", "CLAUDE.md"]
`
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	adapters := []harness.HarnessAdapter{claude.New(), codex.New(), gemini.New(), hermes.New()}
	eng := syncer.NewEngine(adapters, res, syncer.NewFileLedgerStore())

	// 1. Committed mode: zero collision across gemini/codex/claude/hermes, AGENTS.md carries deterministic Project Instructions refs,
	// and machine-scope Hermes SOUL.md MUST NOT contain repo-local or repo-pack rules.
	opts := syncer.Options{RepoRoot: repo, HomeDir: home}
	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply committed failed: %v", err)
	}
	agentsBytes, err := os.ReadFile(filepath.Join(repo, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read AGENTS.md: %v", err)
	}
	agentsStr := string(agentsBytes)
	wantOrder := "- `CLAUDE.md`\n- `GEMINI.md`"
	if !strings.Contains(agentsStr, "## Project Instructions") || !strings.Contains(agentsStr, wantOrder) {
		t.Fatalf("expected deterministic sorted Project Instructions list in AGENTS.md:\n%s", agentsStr)
	}

	soulBytes, err := os.ReadFile(filepath.Join(home, ".hermes", "profiles", "default", "SOUL.md"))
	if err != nil {
		t.Fatalf("read Hermes SOUL.md: %v", err)
	}
	soulStr := string(soulBytes)
	if strings.Contains(soulStr, "UNIQUE_REPO_LOCAL_MARKER") || strings.Contains(soulStr, "CGO_ENABLED=0") {
		t.Fatalf("repo rule or repo go pack leaked into machine Hermes SOUL.md:\n%s", soulStr)
	}
	if !strings.Contains(soulStr, "pytest") {
		t.Fatalf("expected global profile pack (python) in machine Hermes SOUL.md:\n%s", soulStr)
	}

	// Second Plan in committed mode must be clean (no kit.lock churn).
	planCommitted, err := eng.Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan committed failed: %v", err)
	}
	if planCommitted.NeedsApply {
		t.Fatalf("expected idempotent committed Plan, got NeedsApply=true (%+v)", planCommitted.Items)
	}

	// 2. MachineOnly sync keeps SOUL.md unchanged (identical MachineRules).
	planMachine, err := eng.Plan(ctx, syncer.Options{HomeDir: home, MachineOnly: true})
	if err != nil {
		t.Fatalf("Plan MachineOnly failed: %v", err)
	}
	if planMachine.NeedsApply {
		t.Fatalf("expected MachineOnly Plan to match committed MachineRules without SOUL.md drift, got NeedsApply=true (%+v)", planMachine.Items)
	}

	// 3. Local projection with gemini + codex + claude enabled must NOT collide on AGENTS.override.md!
	opskitLocalYAML := `version: 1
profile: standard
projection: local
include_instructions: ["GEMINI.md", "CLAUDE.md"]
`
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitLocalYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(ctx, opts); err != nil {
		t.Fatalf("Apply local with gemini+codex failed (possible AGENTS.override.md collision): %v", err)
	}
	overrideBytes, err := os.ReadFile(filepath.Join(repo, "AGENTS.override.md"))
	if err != nil {
		t.Fatalf("read AGENTS.override.md: %v", err)
	}
	overrideStr := string(overrideBytes)
	if !strings.Contains(overrideStr, "<!-- opskit:include CLAUDE.md -->") || !strings.Contains(overrideStr, "<!-- opskit:include GEMINI.md -->") {
		t.Fatalf("expected both CLAUDE.md and GEMINI.md in shared AGENTS.override.md:\n%s", overrideStr)
	}
}

func TestSyncEngineUninstalledHarnessDoesNotPruneRepoTargets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)

	// Machine A has both alpha and gemini installed -> writes repo targets for both.
	alphaA := &fakeAdapter{
		name:      "alpha",
		repoFiles: map[string]string{".alpha/rules.md": "alpha\n"},
	}
	geminiA := &fakeAdapter{
		name:      "gemini",
		repoFiles: map[string]string{".gemini/skills/helper/SKILL.md": "gemini-skill\n"},
	}
	store := syncer.NewFileLedgerStore()
	engA := syncer.NewEngine([]harness.HarnessAdapter{alphaA, geminiA}, resolver, store)
	resA, err := engA.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, RepoOnly: true})
	if err != nil {
		t.Fatalf("Machine A Apply: %v", err)
	}
	if resA.Applied != 2 {
		t.Fatalf("Machine A expected Applied=2, got %+v", resA)
	}

	// Machine B has alpha installed and gemini uninstalled (not mentioned in profile.yaml).
	alphaB := &fakeAdapter{
		name:      "alpha",
		repoFiles: map[string]string{".alpha/rules.md": "alpha\n"},
	}
	geminiB := &fakeAdapter{
		name:         "gemini",
		notInstalled: true,
		repoFiles:    map[string]string{".gemini/skills/helper/SKILL.md": "gemini-skill\n"},
	}
	engB := syncer.NewEngine([]harness.HarnessAdapter{alphaB, geminiB}, resolver, store)
	planB, err := engB.Plan(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, RepoOnly: true, Check: true})
	if err != nil {
		t.Fatalf("Machine B Plan: %v", err)
	}
	if planB.NeedsApply || planB.Protected != 0 {
		t.Fatalf("Machine B expected NeedsApply=false Protected=0 when gemini is uninstalled, got NeedsApply=%t Protected=%d items=%+v",
			planB.NeedsApply, planB.Protected, planB.Items)
	}
	resB, err := engB.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, RepoOnly: true})
	if err != nil {
		t.Fatalf("Machine B Apply: %v", err)
	}
	if resB.Pruned != 0 {
		t.Fatalf("Machine B expected Pruned=0, got %+v", resB)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".gemini", "skills", "helper", "SKILL.md")); err != nil {
		t.Fatalf("expected gemini repo target preserved on host without gemini: %v", err)
	}

	// Negative control 1: explicitly disabling gemini in profile.yaml DOES prune its repo targets.
	profilePath, _ := resolver.ProfilePath()
	if err := os.WriteFile(profilePath, []byte("version: 1\nharnesses:\n  gemini:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resDisabled, err := engB.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir, RepoOnly: true})
	if err != nil {
		t.Fatalf("Disabled gemini Apply: %v", err)
	}
	if resDisabled.Pruned != 1 {
		t.Fatalf("expected Pruned=1 when gemini explicitly disabled, got %+v", resDisabled)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".gemini", "skills", "helper", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected gemini repo target pruned when explicitly disabled, err=%v", err)
	}
}

func TestSyncEngineExternalSkillsDoNotBleedIntoAntigravityRepoSkills(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)
	if err := os.MkdirAll(filepath.Join(homeDir, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}

	extDir := filepath.Join(root, "ext-cua")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extDir, "SKILL.md"), []byte("---\nname: cua-driver\ndescription: Native GUI.\n---\n# CUA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extDir, "MACOS.md"), []byte("# macOS only\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	profilePath, _ := resolver.ProfilePath()
	profileYAML := fmt.Sprintf("version: 1\nexternal_skills:\n  - name: cua-driver\n    path: %s\n", extDir)
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := syncer.NewEngine([]harness.HarnessAdapter{antigravity.New()}, resolver, syncer.NewFileLedgerStore())
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoDir, HomeDir: homeDir}); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	// Machine ~/.agents/skills receives cua-driver/MACOS.md, repo .agents/skills does NOT.
	if _, err := os.Stat(filepath.Join(homeDir, ".agents", "skills", "cua-driver", "MACOS.md")); err != nil {
		t.Fatalf("expected machine external skill asset in ~/.agents/skills: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".agents", "skills", "cua-driver")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected machine external_skill NOT in repo .agents/skills, err=%v", err)
	}
}

// A planned change without a content digest would write an empty sha256 into kit.lock. Removing what an
// adapter wrote is the stale-entry prune's job, so the engine refuses such a plan and names the adapter.
func TestSyncEngineRefusesPlannedChangeWithoutDigest(t *testing.T) {
	root := t.TempDir()
	resolver, repoDir, homeDir := newTestResolver(t, root)
	eng := syncer.NewEngine([]harness.HarnessAdapter{&fakeAdapter{name: "sloppy", emptyDigestKey: "x/hooks.json"}}, resolver, syncer.NewFileLedgerStore())

	_, err := eng.Plan(context.Background(), syncer.Options{RepoRoot: repoDir, HomeDir: homeDir})
	if err == nil || !strings.Contains(err.Error(), "sloppy") || !strings.Contains(err.Error(), "no content digest") {
		t.Fatalf("want an error naming the adapter and the missing digest, got %v", err)
	}
}
