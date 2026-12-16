package gemini_test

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
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/paths"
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
		geminiDir := filepath.Join(home, ".gemini")
		if err := os.MkdirAll(geminiDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}

		// Messy pre-existing ~/.gemini/settings.json with foreign hooks and custom MCP.
		settingsPath := filepath.Join(geminiDir, "settings.json")
		seed := `{
  "theme": "Default",
  "hooks": {
    "BeforeTool": [
      {"matcher": "shell", "command": "echo check"}
    ]
  },
  "mcpServers": {
    "userTool": {
      "command": "echo",
      "args": ["ok"]
    }
  }
}
`
		if err := os.WriteFile(settingsPath, []byte(seed), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		ad := gemini.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("not on path") }

		return harness.FixtureSetup{
			Adapter: ad,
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
				UserMCPs: map[string]formats.MCPServerSpec{
					"opskit": {Command: "opskit", Args: []string{"mcp"}},
				},
			},
			PruneTargets: []harness.PruneTarget{
				{Scope: harness.ScopeRepo, LockKey: "AGENTS.md", Mode: harness.ModeSubtree},
				{Scope: harness.ScopeMachine, LockKey: "~/.gemini/settings.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit"}},
				{Scope: harness.ScopeMachine, LockKey: "~/.gemini/skills/check-repo/SKILL.md", Mode: harness.ModeFile},
			},
			CheckForeignSurvive: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".gemini", "settings.json"))
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					return err
				}
				if doc["theme"] != "Default" {
					return fmt.Errorf("theme lost:\n%s", string(raw))
				}
				if _, ok := doc["hooks"]; !ok {
					return fmt.Errorf("hooks foreign object lost:\n%s", string(raw))
				}
				servers, _ := doc["mcpServers"].(map[string]any)
				if _, ok := servers["userTool"]; !ok {
					return fmt.Errorf("userTool MCP lost:\n%s", string(raw))
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				for _, rel := range []string{
					filepath.Join("repo", "AGENTS.md"),
					filepath.Join("repo", "GEMINI.md"),
					filepath.Join("home", ".gemini", "skills", "check-repo", "SKILL.md"),
				} {
					if _, err := os.Stat(filepath.Join(r, rel)); !errors.Is(err, os.ErrNotExist) {
						return fmt.Errorf("file %s still exists after prune", rel)
					}
				}
				raw, err := os.ReadFile(filepath.Join(r, "home", ".gemini", "settings.json"))
				if err != nil {
					return err
				}
				if strings.Contains(string(raw), `"opskit"`) {
					return fmt.Errorf("opskit remained in settings.json after prune:\n%s", string(raw))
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
	ad := gemini.New()
	if ad.Name() != "gemini" {
		t.Fatalf("Name() = %q, want gemini", ad.Name())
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
		ad := gemini.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if res.Installed {
			t.Fatalf("expected Installed=false, got %+v", res)
		}
	})

	t.Run("via_binary", func(t *testing.T) {
		home := t.TempDir()
		ad := gemini.New()
		ad.LookPath = func(bin string) (string, error) {
			if bin == "gemini" {
				return "/usr/local/bin/gemini", nil
			}
			return "", errors.New("not found")
		}
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.BinaryPath != "/usr/local/bin/gemini" {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})

	t.Run("via_settings_json", func(t *testing.T) {
		home := t.TempDir()
		settings := filepath.Join(home, ".gemini", "settings.json")
		if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ad := gemini.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.ConfigPath != settings {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})
}

func TestGeminiMDRulesEnvRefsAndScopeFilter(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	syntheticSecret := "AIza" + "SyntheticExampleKey1234567890123456789"
	t.Setenv("GEMINI_KEY", syntheticSecret)

	bundle := harness.IRBundle{
		Rules: []harness.RuleDoc{
			{Name: "b.md", Content: "# B\n\nSecond.\n\n"},
			{Name: "a.md", Content: "# A\n\nFirst.  \n"},
		},
		Skills: []harness.SkillDoc{
			{Name: "orient", Description: "Orient", Content: "---\nname: orient\ndescription: Orient\n---\nGo.\n"},
		},
		UserMCPs: map[string]formats.MCPServerSpec{
			"search": {
				Command: "search-mcp",
				Args:    []string{"serve"},
				EnvRefs: map[string]string{
					"GEMINI_KEY": "env.GEMINI_KEY",
					"ALPHA_KEY":  "bws:11111111-2222-3333-4444-555555555555",
				},
			},
		},
	}

	ad := gemini.New()

	// Repo-only scope
	repoChanges, err := ad.Plan(ctx, bundle, harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	})
	if err != nil {
		t.Fatalf("Plan repo-only: %v", err)
	}
	for _, ch := range repoChanges {
		if ch.Scope != harness.ScopeRepo {
			t.Fatalf("expected ScopeRepo, got %+v", ch)
		}
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply repo-only: %v", err)
		}
	}

	agentsMD, err := os.ReadFile(filepath.Join(repo, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	wantAgents := "<!-- opskit:begin -->\n# A\n\nFirst.\n\n# B\n\nSecond.\n<!-- opskit:end -->\n"
	if string(agentsMD) != wantAgents {
		t.Fatalf("AGENTS.md mismatch: %q", string(agentsMD))
	}
	if _, err := os.Stat(filepath.Join(repo, "GEMINI.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected repo GEMINI.md to not be emitted (context.fileName replaces it), err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini", "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("repo-only scope wrote machine settings.json")
	}

	// Machine-only scope
	machChanges, err := ad.Plan(ctx, bundle, harness.Target{
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeMachine,
	})
	if err != nil {
		t.Fatalf("Plan machine-only: %v", err)
	}
	for _, ch := range machChanges {
		if ch.Scope != harness.ScopeMachine {
			t.Fatalf("expected ScopeMachine, got %+v", ch)
		}
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply machine-only: %v", err)
		}
	}

	settingsPath := filepath.Join(home, ".gemini", "settings.json")
	rawCfg, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), syntheticSecret) {
		t.Fatalf("Zero-Plaintext-Write violated in %s", settingsPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(settingsPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("settings.json perm = %o, want 0600", info.Mode().Perm())
		}
	}

	var parsed struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		t.Fatal(err)
	}
	search, ok := parsed.MCPServers["search"]
	if !ok {
		t.Fatalf("missing search MCP: %s", string(rawCfg))
	}
	if search.Command != "opskit" || len(search.Env) > 0 {
		t.Fatalf("unexpected search entry: %+v", search)
	}
	wantArgs := []string{
		"exec-env",
		"--secret", "ALPHA_KEY",
		"--secret", "GEMINI_KEY",
		"--",
		"search-mcp", "serve",
	}
	if !reflect.DeepEqual(search.Args, wantArgs) {
		t.Fatalf("args = %v, want %v", search.Args, wantArgs)
	}
}

func TestStaleMCPPrunedOnPartialRemovalAndTrailingNewline(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	settingsPath := filepath.Join(home, ".gemini", "settings.json")
	seed := `{
  "mcpServers": {
    "userTool": {"command": "echo", "args": ["keep"]},
    "alpha": {"command": "alpha-mcp"},
    "beta": {"command": "beta-mcp"}
  }
}
`
	if err := os.WriteFile(settingsPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := gemini.New()
	bundle := harness.IRBundle{
		Skills: []harness.SkillDoc{
			{Name: "orient", Description: "Orient", Content: "---\nname: orient\n---\nBody without newline"},
		},
		UserMCPs: map[string]formats.MCPServerSpec{
			"alpha": {Command: "alpha-mcp"},
		},
	}
	target := harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
		Paths:    isolatedResolver(home),
		PreviousManagedKeys: map[string][]string{
			harness.PreviousKeysLockKey(harness.ScopeMachine, "~/.gemini/settings.json"): {"alpha", "beta"},
		},
	}

	changes, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if ch.NoOp {
			t.Fatalf("expected non-noop for %s when stale key or missing newline exists", ch.LockKey)
		}
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}

	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		MCPServers map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.MCPServers["userTool"]; !ok {
		t.Fatalf("foreign userTool lost: %s", string(raw))
	}
	if _, ok := doc.MCPServers["alpha"]; !ok {
		t.Fatalf("alpha lost: %s", string(raw))
	}
	if _, ok := doc.MCPServers["beta"]; ok {
		t.Fatalf("stale beta remained: %s", string(raw))
	}

	skillRaw, err := os.ReadFile(filepath.Join(home, ".gemini", "skills", "orient", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(skillRaw), "\n") {
		t.Fatalf("skill missing trailing newline: %q", string(skillRaw))
	}
}

func TestGeminiCombinedMCPAndHooksSinglePlannedChange(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(home, ".gemini", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{
  "theme": "Default",
  "hooks": {
    "BeforeTool": [
      {"matcher": "shell", "command": "echo foreign"}
    ]
  },
  "mcpServers": {
    "foreignMCP": {"command": "echo", "args": ["ok"]}
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := gemini.New()
	enabled := true
	bundle := harness.IRBundle{
		Profile: formats.ProfileConfig{
			Version: 1,
			Hooks:   &formats.HooksConfig{Enabled: &enabled, TimeoutSeconds: 8},
		},
		UserMCPs: map[string]formats.MCPServerSpec{
			"opskit": {Command: "opskit", Args: []string{"mcp"}},
		},
	}
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeMachine,
	}
	changes, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	settingsChanges := 0
	for _, ch := range changes {
		if ch.Path == settingsPath {
			settingsChanges++
		}
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}
	if settingsChanges != 1 {
		t.Fatalf("expected exactly 1 PlannedChange for ~/.gemini/settings.json, got %d", settingsChanges)
	}

	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// Foreign hook + foreign MCP must survive, opskit hook timeout must be in milliseconds (8000).
	if !strings.Contains(s, "echo foreign") || !strings.Contains(s, "foreignMCP") || !strings.Contains(s, "opskit hook gemini BeforeTool") || !strings.Contains(s, `"timeout": 8000`) {
		t.Fatalf("unexpected ~/.gemini/settings.json:\n%s", s)
	}

	// Second Plan must report NoOp for settings.json.
	changes2, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	for _, ch := range changes2 {
		if ch.Path == settingsPath && !ch.NoOp {
			t.Fatalf("expected second Plan for settings.json to be NoOp, got %+v", ch)
		}
	}

	// Prune removes opskit MCP + hooks in 1 change while keeping foreign entries intact.
	pruneChanges, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeMachine, LockKey: "~/.gemini/settings.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit"}},
	}, target)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(pruneChanges) != 1 {
		t.Fatalf("expected 1 prune change for settings.json, got %d", len(pruneChanges))
	}
	if err := ad.Apply(ctx, pruneChanges[0]); err != nil {
		t.Fatalf("Apply prune: %v", err)
	}
	prunedRaw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prunedRaw), "echo foreign") || !strings.Contains(string(prunedRaw), "foreignMCP") || strings.Contains(string(prunedRaw), "opskit hook ") {
		t.Fatalf("unexpected settings.json after prune:\n%s", string(prunedRaw))
	}
}

func TestGeminiRepoSkillsAndRepoMCPsPlanApplyAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoSettings := filepath.Join(repo, ".gemini", "settings.json")
	if err := os.WriteFile(repoSettings, []byte("{\"foreignSetting\": true, \"mcpServers\": {\"foreign_mcp\": {\"command\": \"foreign\"}}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := gemini.New()
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	bundle := harness.IRBundle{
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-gem", Description: "Repo gemini skill", Content: "---\nname: repo-gem\ndescription: Repo gemini skill\n---\n# Gem Repo\n"},
		},
		RepoMCPs: map[string]formats.MCPServerSpec{
			"kit_repo_mcp": {Command: "repo-mcp"},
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
	raw, _ := os.ReadFile(repoSettings)
	if !strings.Contains(string(raw), "foreignSetting") || !strings.Contains(string(raw), "foreign_mcp") || !strings.Contains(string(raw), "kit_repo_mcp") {
		t.Fatalf("unexpected repo .gemini/settings.json:\n%s", string(raw))
	}
	skillPath := filepath.Join(repo, ".gemini", "skills", "repo-gem", "SKILL.md")
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("expected repo skill at %s: %v", skillPath, err)
	}

	ch2, err := ad.Plan(ctx, bundle, target)
	if err != nil || len(ch2) == 0 {
		t.Fatalf("Plan 2 failed: len=%d err=%v", len(ch2), err)
	}
	for _, ch := range ch2 {
		if !ch.NoOp {
			t.Fatalf("Plan 2 expected NoOp=true for %s", ch.LockKey)
		}
	}

	pruneCh, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: ".gemini/settings.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"kit_repo_mcp"}},
		{Scope: harness.ScopeRepo, LockKey: ".gemini/skills/repo-gem/SKILL.md", Mode: harness.ModeFile},
	}, target)
	if err != nil || len(pruneCh) != 2 {
		t.Fatalf("Prune failed: len=%d err=%v", len(pruneCh), err)
	}
	for _, ch := range pruneCh {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply prune: %v", err)
		}
	}
	pruned, _ := os.ReadFile(repoSettings)
	if !strings.Contains(string(pruned), "foreign_mcp") || strings.Contains(string(pruned), "kit_repo_mcp") {
		t.Fatalf("unexpected repo .gemini/settings.json after prune:\n%s", string(pruned))
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("expected repo skill pruned, err=%v", err)
	}
}
