package antigravity_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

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

func makeConformanceFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		cfgDir := filepath.Join(home, ".gemini", "config")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}

		// Messy pre-existing ~/.gemini/config/mcp_config.json with foreign keys and custom server.
		mcpCfgPath := filepath.Join(cfgDir, "mcp_config.json")
		seed := `{
  "foreignSetting": "preserve-me",
  "mcpServers": {
    "userCustomHTTP": {
      "url": "https://example.com/mcp"
    }
  }
}
`
		if err := os.WriteFile(mcpCfgPath, []byte(seed), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		return harness.FixtureSetup{
			Adapter: antigravity.New(),
			Target: harness.Target{
				RepoRoot: repo,
				HomeDir:  home,
				Paths:    isolatedResolver(home),
			},
			Bundle: harness.IRBundle{
				Rules: []harness.RuleDoc{
					{Name: "02-style.md", Content: "# Style\n\nKeep code simple.\n"},
					{Name: "01-core.md", Content: "# Core\n\nVerify before commit.  \n\n"},
				},
				Skills: []harness.SkillDoc{
					{
						Name:        "check-repo",
						Description: "Verify repository invariants",
						Content:     "---\nname: check-repo\ndescription: Verify repository invariants\n---\n\nRun checks.\n",
					},
				},
				RepoSkills: []harness.SkillDoc{
					{
						Name:        "repo-check",
						Description: "Verify repo-scoped skill",
						Content:     "---\nname: repo-check\ndescription: Verify repo-scoped skill\n---\n\nRun repo checks.\n",
					},
				},
				UserMCPs: map[string]formats.MCPServerSpec{
					"opskit": {Command: "opskit", Args: []string{"mcp"}},
					"remote": {URL: "https://mcp.example.com/sse"},
				},
			},
			PruneTargets: []harness.PruneTarget{
				{Scope: harness.ScopeRepo, LockKey: "AGENTS.md", Mode: harness.ModeFile},
				{Scope: harness.ScopeRepo, LockKey: ".agents/skills/repo-check/SKILL.md", Mode: harness.ModeFile},
				{Scope: harness.ScopeMachine, LockKey: "~/.gemini/config/mcp_config.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit", "remote"}},
				{Scope: harness.ScopeMachine, LockKey: "~/.agents/skills/check-repo/SKILL.md", Mode: harness.ModeFile},
			},
			CheckForeignSurvive: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".gemini", "config", "mcp_config.json"))
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					return err
				}
				if doc["foreignSetting"] != "preserve-me" {
					return fmt.Errorf("foreignSetting lost:\n%s", string(raw))
				}
				servers, _ := doc["mcpServers"].(map[string]any)
				if _, ok := servers["userCustomHTTP"]; !ok {
					return fmt.Errorf("userCustomHTTP lost:\n%s", string(raw))
				}
				// Ensure GEMINI.md is NOT created by antigravity in repo root.
				if _, err := os.Stat(filepath.Join(r, "repo", "GEMINI.md")); !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("antigravity must not duplicate rules into GEMINI.md")
				}
				// Ensure machine Skills do NOT bleed into repo .agents/skills/.
				if _, err := os.Stat(filepath.Join(r, "repo", ".agents", "skills", "check-repo", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("antigravity must not project machine skills into repo .agents/skills/")
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				for _, rel := range []string{
					filepath.Join("repo", "AGENTS.md"),
					filepath.Join("repo", ".agents", "skills", "repo-check", "SKILL.md"),
					filepath.Join("home", ".agents", "skills", "check-repo", "SKILL.md"),
				} {
					if _, err := os.Stat(filepath.Join(r, rel)); !errors.Is(err, os.ErrNotExist) {
						return fmt.Errorf("file %s still exists after prune", rel)
					}
				}
				raw, err := os.ReadFile(filepath.Join(r, "home", ".gemini", "config", "mcp_config.json"))
				if err != nil {
					return err
				}
				if strings.Contains(string(raw), `"opskit"`) || strings.Contains(string(raw), `"remote"`) {
					return fmt.Errorf("kit MCP keys remained after prune:\n%s", string(raw))
				}
				return nil
			},
		}, nil
	}
}

func TestConformance(t *testing.T) {
	harness.RunConformanceSuite(t, makeConformanceFactory())
}

func TestCapabilitiesAndName(t *testing.T) {
	ad := antigravity.New()
	if ad.Name() != "antigravity" {
		t.Fatalf("Name() = %q, want antigravity", ad.Name())
	}
	caps := ad.Capabilities()
	want := harness.Capabilities{
		Rules:    true,
		Skills:   true,
		Agents:   true,
		MCP:      true,
		Hooks:    true,
		ReadOnly: harness.ReadOnlyProseOnly,
	}
	if caps != want {
		t.Fatalf("Capabilities() = %+v, want %+v", caps, want)
	}
}

func TestDetect(t *testing.T) {
	ctx := context.Background()

	t.Run("not_installed", func(t *testing.T) {
		home := t.TempDir()
		res := antigravity.New().Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if res.Installed {
			t.Fatalf("expected Installed=false, got %+v", res)
		}
	})

	t.Run("via_gemini_config_dir", func(t *testing.T) {
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".gemini", "config")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		res := antigravity.New().Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.ConfigPath != cfgDir {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})

	t.Run("via_gemini_antigravity_dir", func(t *testing.T) {
		home := t.TempDir()
		agyDir := filepath.Join(home, ".gemini", "antigravity")
		if err := os.MkdirAll(agyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		res := antigravity.New().Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.ConfigPath != agyDir {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})
}

func TestByteIdenticalAgentsMDAndEnvRefsAndHTTP(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	homeAgy := filepath.Join(root, "home-agy")
	repoAgy := filepath.Join(root, "repo-agy")
	homeClaude := filepath.Join(root, "home-claude")
	repoClaude := filepath.Join(root, "repo-claude")
	for _, d := range []string{homeAgy, repoAgy, homeClaude, repoClaude} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	syntheticSecret := "sk-" + "antigravity_example_secret_0000"
	t.Setenv("API_KEY", syntheticSecret)

	bundle := harness.IRBundle{
		Rules: []harness.RuleDoc{
			{Name: "02.md", Content: "# Rule 2\n\nContent 2.\n"},
			{Name: "01.md", Content: "# Rule 1\n\nContent 1.   \n\n"},
		},
		Skills: []harness.SkillDoc{
			{Name: "orient", Description: "Orient", Content: "---\nname: orient\ndescription: Orient\n---\nGo.\n"},
		},
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-orient", Description: "Repo Orient", Content: "---\nname: repo-orient\ndescription: Repo Orient\n---\nGo repo.\n"},
		},
		UserMCPs: map[string]formats.MCPServerSpec{
			"stdio-secret": {
				Command: "my-mcp",
				Args:    []string{"--stdio"},
				EnvRefs: map[string]string{
					"API_KEY": "env.API_KEY",
				},
			},
			"http-srv": {
				URL: "https://mcp.example.com/stream",
			},
		},
	}

	agy := antigravity.New()
	agyChanges, err := agy.Plan(ctx, bundle, harness.Target{RepoRoot: repoAgy, HomeDir: homeAgy, Paths: isolatedResolver(homeAgy)})
	if err != nil {
		t.Fatalf("antigravity Plan: %v", err)
	}
	for _, ch := range agyChanges {
		if err := agy.Apply(ctx, ch); err != nil {
			t.Fatalf("antigravity Apply %s: %v", ch.Path, err)
		}
	}

	cl := claude.New()
	clChanges, err := cl.Plan(ctx, bundle, harness.Target{RepoRoot: repoClaude, HomeDir: homeClaude, Paths: isolatedResolver(homeClaude), ScopeFilter: harness.ScopeRepo})
	if err != nil {
		t.Fatalf("claude Plan: %v", err)
	}
	for _, ch := range clChanges {
		if err := cl.Apply(ctx, ch); err != nil {
			t.Fatalf("claude Apply %s: %v", ch.Path, err)
		}
	}

	agyAgents, err := os.ReadFile(filepath.Join(repoAgy, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	clAgents, err := os.ReadFile(filepath.Join(repoClaude, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(agyAgents) != string(clAgents) {
		t.Fatalf("AGENTS.md differs between antigravity and claude:\nagy:\n%s\nclaude:\n%s", string(agyAgents), string(clAgents))
	}

	// Verify repo and machine skill targets are properly scoped.
	for _, skillPath := range []string{
		filepath.Join(repoAgy, ".agents", "skills", "repo-orient", "SKILL.md"),
		filepath.Join(homeAgy, ".agents", "skills", "orient", "SKILL.md"),
	} {
		if _, err := os.Stat(skillPath); err != nil {
			t.Fatalf("expected skill at %s: %v", skillPath, err)
		}
	}
	if _, err := os.Stat(filepath.Join(repoAgy, ".agents", "skills", "orient", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected machine skill orient NOT in repo .agents/skills, err=%v", err)
	}

	// Verify ~/.gemini/config/mcp_config.json Zero-Plaintext-Write + HTTP + perm 0600.
	mcpCfgPath := filepath.Join(homeAgy, ".gemini", "config", "mcp_config.json")
	rawCfg, err := os.ReadFile(mcpCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), syntheticSecret) {
		t.Fatalf("Zero-Plaintext-Write violated in %s", mcpCfgPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(mcpCfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mcp_config.json perm = %o, want 0600", info.Mode().Perm())
		}
	}

	var parsed struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			URL     string            `json:"url"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		t.Fatal(err)
	}
	stdio := parsed.MCPServers["stdio-secret"]
	if stdio.Command != "opskit" || len(stdio.Env) > 0 {
		t.Fatalf("unexpected stdio entry: %+v", stdio)
	}
	wantArgs := []string{"exec-env", "--secret", "API_KEY", "--", "my-mcp", "--stdio"}
	if !reflect.DeepEqual(stdio.Args, wantArgs) {
		t.Fatalf("args = %v, want %v", stdio.Args, wantArgs)
	}
	if parsed.MCPServers["http-srv"].URL != "https://mcp.example.com/stream" {
		t.Fatalf("unexpected http entry: %+v", parsed.MCPServers["http-srv"])
	}
}

func TestAntigravityHookProjectionAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(repo, ".agents", "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(`{
  "user-custom": {
    "enabled": true,
    "Stop": [{"type": "command", "command": "./scripts/user-stop.sh"}]
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := antigravity.New()
	enabled := true
	bundle := harness.IRBundle{
		Profile: formats.ProfileConfig{
			Version: 1,
			Hooks:   &formats.HooksConfig{Enabled: &enabled, TimeoutSeconds: 9},
		},
	}
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	changes, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}

	raw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse .agents/hooks.json: %v", err)
	}
	if _, ok := parsed["user-custom"]; !ok {
		t.Fatalf("foreign user-custom hook lost:\n%s", string(raw))
	}
	kitHook := parsed["opskit-guardrails"]
	if kitHook == nil || kitHook["enabled"] != true || kitHook["PreToolUse"] == nil || kitHook["Stop"] == nil {
		t.Fatalf("unexpected opskit-guardrails hook block:\n%s", string(raw))
	}

	pruneChanges, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: ".agents/hooks.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit-guardrails"}},
	}, target)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(pruneChanges) != 1 {
		t.Fatalf("expected 1 prune change for .agents/hooks.json, got %d", len(pruneChanges))
	}
	if err := ad.Apply(ctx, pruneChanges[0]); err != nil {
		t.Fatalf("Apply prune: %v", err)
	}
	prunedRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prunedRaw), "user-custom") || strings.Contains(string(prunedRaw), "opskit-guardrails") {
		t.Fatalf("unexpected .agents/hooks.json after prune:\n%s", string(prunedRaw))
	}
}

func TestAntigravityRepoSkillsIsolationAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ad := antigravity.New()
	target := harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
		Paths:    isolatedResolver(home),
	}
	bundle := harness.IRBundle{
		Skills: []harness.SkillDoc{
			{Name: "machine-sk", Description: "Machine", Content: "---\nname: machine-sk\ndescription: Machine\n---\n# Machine\n"},
		},
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-sk", Description: "Repo", Content: "---\nname: repo-sk\ndescription: Repo\n---\n# Repo\n"},
		},
	}
	ch1, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	for _, ch := range ch1 {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply 1: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, ".agents", "skills", "repo-sk", "SKILL.md")); err != nil {
		t.Fatalf("expected repo-sk in repo .agents/skills: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".agents", "skills", "machine-sk", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected machine-sk NOT in repo .agents/skills, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents", "skills", "machine-sk", "SKILL.md")); err != nil {
		t.Fatalf("expected machine-sk in machine ~/.agents/skills: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents", "skills", "repo-sk", "SKILL.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected repo-sk NOT in machine ~/.agents/skills, err=%v", err)
	}
}

func TestAntigravityHooksPreserveForeignEntriesInsideOpskitGroup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(repo, ".agents", "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(`{
  "opskit-guardrails": {
    "enabled": false,
    "Stop": [{"type": "command", "command": "./scripts/custom-inside.sh"}]
  },
  "user-custom": {
    "enabled": true,
    "Stop": [{"type": "command", "command": "./scripts/user-stop.sh"}]
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := antigravity.New()
	enabled := true
	bundle := harness.IRBundle{
		Profile: formats.ProfileConfig{
			Version: 1,
			Hooks:   &formats.HooksConfig{Enabled: &enabled, TimeoutSeconds: 9},
		},
	}
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	changes, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}
	afterApply, _ := os.ReadFile(hooksPath)
	if !strings.Contains(string(afterApply), "./scripts/custom-inside.sh") || !strings.Contains(string(afterApply), "opskit hook antigravity Stop") {
		t.Fatalf("expected both foreign and opskit hooks inside opskit-guardrails:\n%s", string(afterApply))
	}

	// Idempotent 2nd Plan must be NoOp=true.
	changes2, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	for _, ch := range changes2 {
		if ch.LockKey == ".agents/hooks.json" && !ch.NoOp {
			t.Fatalf("expected .agents/hooks.json Plan 2 to be NoOp=true")
		}
	}

	// Prune must strip only opskit entries and keep custom-inside.sh + user-custom!
	pruneChanges, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: ".agents/hooks.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit-guardrails"}},
	}, target)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	for _, ch := range pruneChanges {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply prune: %v", err)
		}
	}
	afterPrune, _ := os.ReadFile(hooksPath)
	if strings.Contains(string(afterPrune), "opskit hook antigravity") {
		t.Fatalf("opskit hook remained after prune:\n%s", string(afterPrune))
	}
	if !strings.Contains(string(afterPrune), "./scripts/custom-inside.sh") || !strings.Contains(string(afterPrune), "user-custom") {
		t.Fatalf("foreign hook lost on prune:\n%s", string(afterPrune))
	}
}

func TestAntigravityHooksNestedMatcherProtectEnabledStaleAndForeignOnlyPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{
		home, cfgDir, dataDir,
		filepath.Join(repo, ".agents"),
		filepath.Join(home, ".gemini", "antigravity"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Nested matcher block containing both ./custom.sh and an opskit hook preserves ./custom.sh across Plan/Apply/Prune.
	hooksPath := filepath.Join(repo, ".agents", "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(`{
  "opskit-guardrails": {
    "enabled": true,
    "PreToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {"type": "command", "command": "./custom.sh"},
          {"type": "command", "command": "opskit hook antigravity PreToolUse"}
        ]
      }
    ]
  },
  "user-custom": {
    "enabled": true,
    "Stop": [{"type": "command", "command": "./user-stop.sh"}]
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := antigravity.New()
	enabled := true
	bundle := harness.IRBundle{
		Profile: formats.ProfileConfig{
			Version: 1,
			Hooks:   &formats.HooksConfig{Enabled: &enabled, TimeoutSeconds: 9},
		},
	}
	res := paths.Resolver{
		GOOS:    "darwin",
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
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       res,
		ScopeFilter: harness.ScopeRepo,
	}
	ch1, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan 1: %v", err)
	}
	for _, ch := range ch1 {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply 1 (%s): %v", ch.Path, err)
		}
	}
	afterApply, _ := os.ReadFile(hooksPath)
	if !strings.Contains(string(afterApply), "./custom.sh") || !strings.Contains(string(afterApply), "opskit hook antigravity") {
		t.Fatalf("expected nested custom.sh and opskit hook after Apply:\n%s", string(afterApply))
	}

	// Prune must strip opskit hook but preserve ./custom.sh inside the shared matcher and user-custom.
	pr1, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: ".agents/hooks.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit-guardrails"}},
	}, target)
	if err != nil {
		t.Fatalf("Prune 1: %v", err)
	}
	if len(pr1) == 0 {
		t.Fatalf("expected prune change when opskit hook is inside shared matcher")
	}
	for _, ch := range pr1 {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply prune 1: %v", err)
		}
	}
	afterPrune, _ := os.ReadFile(hooksPath)
	if strings.Contains(string(afterPrune), "opskit hook antigravity") {
		t.Fatalf("opskit hook survived prune:\n%s", string(afterPrune))
	}
	if !strings.Contains(string(afterPrune), "./custom.sh") || !strings.Contains(string(afterPrune), "user-custom") {
		t.Fatalf("foreign hooks lost on shared matcher prune:\n%s", string(afterPrune))
	}

	// 2. Foreign-only opskit-guardrails group must return 0 prune changes.
	prForeignOnly, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: ".agents/hooks.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit-guardrails"}},
	}, target)
	if err != nil {
		t.Fatalf("Prune foreign-only: %v", err)
	}
	if len(prForeignOnly) != 0 {
		t.Fatalf("expected 0 prune changes for foreign-only opskit-guardrails group, got %+v", prForeignOnly)
	}

	// 3. Syncer integration: `enabled: false` triggers ActionProtectModified, and staleKeys prune obsolete opskit groups.
	profPath, _ := res.ProfilePath()
	_ = os.WriteFile(profPath, []byte("version: 1\nharnesses:\n  antigravity:\n    enabled: true\nhooks:\n  enabled: true\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644)

	eng := syncer.NewEngine([]harness.HarnessAdapter{ad}, res, syncer.NewFileLedgerStore())
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repo, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("syncer Apply baseline: %v", err)
	}

	// Flip `"enabled": true` -> false inside opskit-guardrails -> syncer.Plan must classify .agents/hooks.json as ProtectModified!
	rawHooks, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	disabledHooks := strings.Replace(string(rawHooks), `"enabled": true`, `"enabled": false`, 1)
	if disabledHooks == string(rawHooks) {
		t.Fatalf("could not flip enabled flag in:\n%s", string(rawHooks))
	}
	if err := os.WriteFile(hooksPath, []byte(disabledHooks), 0o644); err != nil {
		t.Fatal(err)
	}
	planRes, err := eng.Plan(ctx, syncer.Options{RepoRoot: repo, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("syncer Plan after enabled=false: %v", err)
	}
	sawProtect := false
	for _, item := range planRes.Items {
		if item.LockKey == ".agents/hooks.json" {
			if item.Action != syncer.ActionProtectModified {
				t.Fatalf("expected ActionProtectModified when enabled=false, got %s", item.Action)
			}
			sawProtect = true
		}
	}
	if !sawProtect {
		t.Fatalf("missing .agents/hooks.json in syncer Plan items: %+v", planRes.Items)
	}

	// Test staleKeys pruning with Target.PreviousManagedKeys (`opskit-old-guardrails`).
	if err := os.WriteFile(hooksPath, []byte(`{
  "opskit-guardrails": {"enabled": true, "Stop": [{"type": "command", "command": "opskit hook antigravity Stop"}]},
  "opskit-old-guardrails": {"enabled": true, "Stop": [{"type": "command", "command": "opskit hook antigravity Stop"}]},
  "user-custom": {"enabled": true, "Stop": [{"type": "command", "command": "./user-stop.sh"}]}
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	staleTarget := target
	staleTarget.PreviousManagedKeys = map[string][]string{
		harness.PreviousKeysLockKey(harness.ScopeRepo, ".agents/hooks.json"): {"opskit-guardrails", "opskit-old-guardrails"},
	}
	staleChanges, err := ad.Plan(ctx, bundle, staleTarget)
	if err != nil {
		t.Fatalf("Plan with staleKeys: %v", err)
	}
	for _, ch := range staleChanges {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply with staleKeys (%s): %v", ch.Path, err)
		}
	}
	afterStale, _ := os.ReadFile(hooksPath)
	if strings.Contains(string(afterStale), "opskit-old-guardrails") {
		t.Fatalf("expected stale hook group pruned, got:\n%s", string(afterStale))
	}
	if !strings.Contains(string(afterStale), "opskit-guardrails") || !strings.Contains(string(afterStale), "user-custom") {
		t.Fatalf("expected active and foreign groups preserved, got:\n%s", string(afterStale))
	}

	// 4. Unlocked foreign-only `opskit-guardrails` without `"enabled"` classifies as ActionCreate and adopts cleanly without --force.
	repoAdopt := filepath.Join(root, "repo-adopt-foreign")
	if err := os.MkdirAll(filepath.Join(repoAdopt, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	adoptHooksPath := filepath.Join(repoAdopt, ".agents", "hooks.json")
	if err := os.WriteFile(adoptHooksPath, []byte(`{
  "opskit-guardrails": {
    "Stop": [{"type": "command", "command": "./scripts/custom.sh"}]
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoAdopt, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644)
	planAdopt, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoAdopt, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("syncer Plan foreign-only without enabled: %v", err)
	}
	sawCreate := false
	for _, item := range planAdopt.Items {
		if item.LockKey == ".agents/hooks.json" {
			if item.Action != syncer.ActionCreate {
				t.Fatalf("expected ActionCreate for foreign-only opskit-guardrails without enabled flag, got %s", item.Action)
			}
			sawCreate = true
		}
	}
	if !sawCreate {
		t.Fatalf("missing .agents/hooks.json item in Plan: %+v", planAdopt.Items)
	}
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoAdopt, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("syncer Apply foreign-only without enabled: %v", err)
	}
	afterAdopt, _ := os.ReadFile(adoptHooksPath)
	if !strings.Contains(string(afterAdopt), "./scripts/custom.sh") || !strings.Contains(string(afterAdopt), "opskit hook antigravity") {
		t.Fatalf("expected custom.sh preserved alongside installed opskit hooks:\n%s", string(afterAdopt))
	}

	// 5. Unlocked foreign-only `opskit-guardrails` with `"enabled": false` classifies as ActionProtectModified and is untouched without --force.
	repoProt := filepath.Join(root, "repo-protect-disabled")
	if err := os.MkdirAll(filepath.Join(repoProt, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	protHooksPath := filepath.Join(repoProt, ".agents", "hooks.json")
	if err := os.WriteFile(protHooksPath, []byte(`{
  "opskit-guardrails": {
    "enabled": false,
    "Stop": [{"type": "command", "command": "./scripts/custom.sh"}]
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoProt, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644)
	planProt, err := eng.Plan(ctx, syncer.Options{RepoRoot: repoProt, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("syncer Plan unlocked disabled group: %v", err)
	}
	sawProtDisabled := false
	for _, item := range planProt.Items {
		if item.LockKey == ".agents/hooks.json" {
			if item.Action != syncer.ActionProtectModified {
				t.Fatalf("expected ActionProtectModified for unlocked enabled:false group, got %s", item.Action)
			}
			sawProtDisabled = true
		}
	}
	if !sawProtDisabled {
		t.Fatalf("missing .agents/hooks.json item in disabled Plan: %+v", planProt.Items)
	}
	if _, err := eng.Apply(ctx, syncer.Options{RepoRoot: repoProt, HomeDir: home, RepoOnly: true}); err != nil {
		t.Fatalf("syncer Apply unlocked disabled group: %v", err)
	}
	afterProt, _ := os.ReadFile(protHooksPath)
	if !strings.Contains(string(afterProt), `"enabled": false`) || strings.Contains(string(afterProt), "opskit hook antigravity") {
		t.Fatalf("expected unlocked enabled:false group preserved untouched without --force:\n%s", string(afterProt))
	}
}
