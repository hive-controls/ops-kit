package harness_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type mockAdapter struct {
	createSymlink      bool
	clobberForeign     bool
	skipCAS            bool
	mutateOnPlan       bool
	zeroChangeOnly     bool
	missingPruneDigest bool
	allowURLEnvRefs    bool
}

func (m *mockAdapter) Name() string { return "mock" }

func (m *mockAdapter) Detect(_ context.Context, target harness.Target) harness.DetectResult {
	return harness.DetectResult{Installed: true, ConfigPath: filepath.Join(target.HomeDir, ".mock.json")}
}

func (m *mockAdapter) Capabilities() harness.Capabilities {
	if m.zeroChangeOnly {
		return harness.Capabilities{ReadOnly: harness.ReadOnlyProseOnly}
	}
	return harness.Capabilities{Rules: true, MCP: true, ReadOnly: harness.ReadOnlyProseOnly}
}

func (m *mockAdapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	if m.zeroChangeOnly || target.HomeDir == "" {
		return harness.HarnessSurfaces{}
	}
	if target.ScopeFilter != "" && target.ScopeFilter != harness.ScopeMachine {
		return harness.HarnessSurfaces{}
	}
	return harness.HarnessSurfaces{
		MCPs: []harness.MCPSurface{{
			Scope:       harness.ScopeMachine,
			Path:        filepath.Join(target.HomeDir, ".mock.json"),
			LockKey:     "~/.mock.json",
			Format:      "json",
			SectionPath: []string{"mcpServers"},
			Perm:        0o600,
		}},
	}
}

func (m *mockAdapter) Plan(_ context.Context, bundle harness.IRBundle, target harness.Target) ([]harness.PlannedChange, error) {
	if m.zeroChangeOnly {
		return nil, nil
	}
	cfgPath := filepath.Join(target.HomeDir, ".mock.json")
	if m.mutateOnPlan {
		_ = os.WriteFile(cfgPath, []byte(`{"mutated":"during-plan"}`), 0o644)
	}
	snap, err := atomicfile.ReadSnapshot(cfgPath)
	if err != nil {
		return nil, err
	}

	owned := map[string]any{}
	var managedKeys []string
	for name, spec := range bundle.UserMCPs {
		if !m.allowURLEnvRefs {
			if err := harness.ValidateURLMCPNoEnvRefs("mock", name, spec); err != nil {
				return nil, err
			}
		}
		owned[name] = map[string]any{"command": spec.Command, "args": spec.Args}
		managedKeys = append(managedKeys, name)
	}
	stale := target.StaleKeys(harness.ScopeMachine, "~/.mock.json", managedKeys)
	digestKeys := append(append([]string(nil), managedKeys...), stale...)
	currentDigest := currentSubtreeDigest(snap.Bytes, digestKeys)

	var updated []byte
	if m.clobberForeign {
		updated, err = formats.CanonicalJSON(map[string]any{"mcpServers": owned})
	} else {
		updated, err = formats.PatchJSON(snap.Bytes, []string{"mcpServers"}, owned, stale)
	}
	if err != nil {
		return nil, err
	}
	newDigest, err := formats.CanonicalHash(owned)
	if err != nil {
		return nil, err
	}
	noOp := snap.Exists && currentDigest == newDigest && atomicfile.SHA256Hex(updated) == snap.SHA256
	return []harness.PlannedChange{{
		Scope:          harness.ScopeMachine,
		Mode:           harness.ModeSubtree,
		Path:           cfgPath,
		LockKey:        "~/.mock.json",
		Adapter:        m.Name(),
		ManagedKeys:    managedKeys,
		ExpectedSHA256: snap.SHA256,
		CurrentDigest:  currentDigest,
		NewContent:     updated,
		NewDigest:      newDigest,
		Perm:           0o600,
		Backup:         true,
		NoOp:           noOp,
	}}, nil
}

func currentSubtreeDigest(raw []byte, keys []string) string {
	if len(raw) == 0 {
		return ""
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok {
		return ""
	}
	sub := map[string]any{}
	for _, k := range keys {
		if v, exists := servers[k]; exists {
			sub[k] = v
		}
	}
	if len(sub) == 0 {
		return ""
	}
	h, err := formats.CanonicalHash(sub)
	if err != nil {
		return ""
	}
	return h
}

func (m *mockAdapter) Apply(_ context.Context, change harness.PlannedChange) error {
	if m.createSymlink {
		linkPath := change.Path + ".link"
		_ = os.Remove(linkPath)
		if err := os.Symlink(change.Path, linkPath); err != nil {
			return err
		}
	}
	if change.NoOp {
		return nil
	}
	opts := atomicfile.WriteOptions{
		CheckCAS:       !m.skipCAS,
		ExpectedSHA256: change.ExpectedSHA256,
		Backup:         change.Backup,
	}
	if change.Delete {
		return atomicfile.RemoveAtomic(change.Path, opts)
	}
	return atomicfile.WriteAtomic(change.Path, change.NewContent, change.Perm, opts)
}

func (m *mockAdapter) Prune(_ context.Context, targets []harness.PruneTarget, target harness.Target) ([]harness.PlannedChange, error) {
	var changes []harness.PlannedChange
	for _, pt := range targets {
		if pt.LockKey != "~/.mock.json" {
			continue
		}
		cfgPath := filepath.Join(target.HomeDir, ".mock.json")
		snap, err := atomicfile.ReadSnapshot(cfgPath)
		if err != nil || !snap.Exists {
			continue
		}
		if pt.Mode == harness.ModeFile {
			changes = append(changes, harness.PlannedChange{
				Scope:          pt.Scope,
				Mode:           pt.Mode,
				Path:           cfgPath,
				LockKey:        pt.LockKey,
				Adapter:        m.Name(),
				ExpectedSHA256: snap.SHA256,
				Delete:         true,
				Backup:         true,
			})
			continue
		}
		updated, err := formats.PatchJSON(snap.Bytes, []string{"mcpServers"}, nil, pt.ManagedKeys)
		if err != nil {
			return nil, err
		}
		var currentDigest string
		if !m.missingPruneDigest {
			currentDigest = currentSubtreeDigest(snap.Bytes, pt.ManagedKeys)
		}
		changes = append(changes, harness.PlannedChange{
			Scope:          pt.Scope,
			Mode:           pt.Mode,
			Path:           cfgPath,
			LockKey:        pt.LockKey,
			Adapter:        m.Name(),
			ExpectedSHA256: snap.SHA256,
			CurrentDigest:  currentDigest,
			NewContent:     updated,
			Perm:           0o600,
		})
	}
	return changes, nil
}

func isolatedResolver(home string) paths.Resolver {
	return paths.Resolver{
		GOOS:    "darwin",
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return filepath.Join(home, ".config", "ops-kit"), true
			case "OPSKIT_DATA_DIR":
				return filepath.Join(home, ".local", "share", "ops-kit"), true
			default:
				return "", false
			}
		},
	}
}

func makeMockFactory(ad *mockAdapter) harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		if err := os.MkdirAll(home, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		cfgPath := filepath.Join(home, ".mock.json")
		seed := []byte(`{"foreignFlag": true, "mcpServers": {"userTool": {"command": "echo"}}}` + "\n")
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}
		return harness.FixtureSetup{
			Adapter: ad,
			Target: harness.Target{
				RepoRoot: repo,
				HomeDir:  home,
				Paths:    isolatedResolver(home),
			},
			Bundle: harness.IRBundle{
				UserMCPs: map[string]formats.MCPServerSpec{
					"opskit": {Command: "opskit", Args: []string{"mcp"}},
				},
			},
			PruneTargets: []harness.PruneTarget{{
				Scope:       harness.ScopeMachine,
				LockKey:     "~/.mock.json",
				Mode:        harness.ModeSubtree,
				ManagedKeys: []string{"opskit"},
			}},
			ExpectZeroChanges: ad.zeroChangeOnly,
			CheckForeignSurvive: func(r string) error {
				data, err := os.ReadFile(filepath.Join(r, "home", ".mock.json"))
				if err != nil {
					return err
				}
				var decoded map[string]any
				if err := json.Unmarshal(data, &decoded); err != nil {
					return err
				}
				if decoded["foreignFlag"] != true {
					return fmt.Errorf("foreignFlag lost: %s", string(data))
				}
				servers, _ := decoded["mcpServers"].(map[string]any)
				if _, ok := servers["userTool"]; !ok {
					return fmt.Errorf("userTool lost: %s", string(data))
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				data, err := os.ReadFile(filepath.Join(r, "home", ".mock.json"))
				if err != nil {
					return err
				}
				if strings.Contains(string(data), `"opskit"`) {
					return fmt.Errorf("opskit key remained after prune: %s", string(data))
				}
				return nil
			},
		}, nil
	}
}

func TestConformanceSuitePassesCompliantAdapter(t *testing.T) {
	harness.RunConformanceSuite(t, makeMockFactory(&mockAdapter{}))
}

func TestConformanceSuiteZeroChangeAdapter(t *testing.T) {
	harness.RunConformanceSuite(t, makeMockFactory(&mockAdapter{zeroChangeOnly: true}))
}

func TestConformanceSuiteNegativeControls(t *testing.T) {
	cases := []struct {
		name    string
		adapter *mockAdapter
	}{
		{"clobbers_foreign", &mockAdapter{clobberForeign: true}},
		{"ignores_cas", &mockAdapter{skipCAS: true}},
		{"mutates_during_plan", &mockAdapter{mutateOnPlan: true}},
		{"creates_symlink", &mockAdapter{createSymlink: true}},
		{"missing_prune_digest", &mockAdapter{missingPruneDigest: true}},
		{"allows_url_env_refs", &mockAdapter{allowURLEnvRefs: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failures := harness.CheckConformance(t.TempDir(), makeMockFactory(tc.adapter))
			if len(failures) == 0 {
				t.Fatalf("expected conformance failures for broken adapter %s, got 0", tc.name)
			}
		})
	}

	// Mutating adapter cannot hide behind ExpectZeroChanges=true.
	t.Run("mutating_adapter_misusing_expect_zero_changes", func(t *testing.T) {
		badFactory := func(root string) (harness.FixtureSetup, error) {
			setup, err := makeMockFactory(&mockAdapter{})(root)
			if err != nil {
				return setup, err
			}
			setup.ExpectZeroChanges = true
			return setup, nil
		}
		failures := harness.CheckConformance(t.TempDir(), badFactory)
		if len(failures) == 0 {
			t.Fatal("expected conformance failure when ExpectZeroChanges is set on adapter with write capabilities")
		}
	})
}
