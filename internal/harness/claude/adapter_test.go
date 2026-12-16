package claude_test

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
	"github.com/hive-controls/ops-kit/internal/harness/claude"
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
		if err := os.MkdirAll(home, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}

		// Messy pre-existing ~/.claude.json with foreign keys, 64-bit integer, and custom MCP.
		userCfgPath := filepath.Join(home, ".claude.json")
		userSeed := `{
  "numStartups": 42,
  "bigInt": 9007199254740993,
  "projects": {
    "/Users/example/work": {
      "hasTrustDialogAccepted": true
    }
  },
  "mcpServers": {
    "userCustom": {
      "command": "node",
      "args": ["server.js"]
    }
  }
}
`
		if err := os.WriteFile(userCfgPath, []byte(userSeed), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		// Messy pre-existing repo .mcp.json with foreign server and foreign root key.
		repoMCPPath := filepath.Join(repo, ".mcp.json")
		repoSeed := `{
  "foreignMeta": "keep-me",
  "mcpServers": {
    "repoCustom": {
      "command": "python3",
      "args": ["-m", "http.server"]
    }
  }
}
`
		if err := os.WriteFile(repoMCPPath, []byte(repoSeed), 0o644); err != nil {
			return harness.FixtureSetup{}, err
		}

		ad := claude.New()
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
				RepoMCPs: map[string]formats.MCPServerSpec{
					"repo-tool": {Command: "npx", Args: []string{"-y", "demo-mcp"}},
				},
			},
			PruneTargets: []harness.PruneTarget{
				{Scope: harness.ScopeRepo, LockKey: "AGENTS.md", Mode: harness.ModeFile},
				{Scope: harness.ScopeRepo, LockKey: "CLAUDE.md", Mode: harness.ModeFile},
				{Scope: harness.ScopeRepo, LockKey: ".mcp.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"repo-tool"}},
				{Scope: harness.ScopeMachine, LockKey: "~/.claude.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit"}},
				{Scope: harness.ScopeMachine, LockKey: "~/.claude/skills/check-repo/SKILL.md", Mode: harness.ModeFile},
			},
			CheckForeignSurvive: func(r string) error {
				rawUser, err := os.ReadFile(filepath.Join(r, "home", ".claude.json"))
				if err != nil {
					return err
				}
				if !strings.Contains(string(rawUser), `"bigInt": 9007199254740993`) {
					return fmt.Errorf("bigInt precision lost in ~/.claude.json:\n%s", string(rawUser))
				}
				var userDoc map[string]any
				if err := json.Unmarshal(rawUser, &userDoc); err != nil {
					return err
				}
				if _, ok := userDoc["projects"]; !ok {
					return fmt.Errorf("projects foreign key lost in ~/.claude.json")
				}
				userServers, _ := userDoc["mcpServers"].(map[string]any)
				if _, ok := userServers["userCustom"]; !ok {
					return fmt.Errorf("userCustom MCP lost in ~/.claude.json")
				}

				rawRepo, err := os.ReadFile(filepath.Join(r, "repo", ".mcp.json"))
				if err != nil {
					return err
				}
				var repoDoc map[string]any
				if err := json.Unmarshal(rawRepo, &repoDoc); err != nil {
					return err
				}
				if repoDoc["foreignMeta"] != "keep-me" {
					return fmt.Errorf("foreignMeta lost in .mcp.json")
				}
				repoServers, _ := repoDoc["mcpServers"].(map[string]any)
				if _, ok := repoServers["repoCustom"]; !ok {
					return fmt.Errorf("repoCustom MCP lost in .mcp.json")
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				for _, rel := range []string{
					filepath.Join("repo", "AGENTS.md"),
					filepath.Join("repo", "CLAUDE.md"),
					filepath.Join("home", ".claude", "skills", "check-repo", "SKILL.md"),
				} {
					if _, err := os.Stat(filepath.Join(r, rel)); !errors.Is(err, os.ErrNotExist) {
						return fmt.Errorf("file %s still exists after prune", rel)
					}
				}
				rawUser, err := os.ReadFile(filepath.Join(r, "home", ".claude.json"))
				if err != nil {
					return err
				}
				if strings.Contains(string(rawUser), `"opskit"`) {
					return fmt.Errorf("opskit remained in ~/.claude.json after prune:\n%s", string(rawUser))
				}
				rawRepo, err := os.ReadFile(filepath.Join(r, "repo", ".mcp.json"))
				if err != nil {
					return err
				}
				if strings.Contains(string(rawRepo), `"repo-tool"`) {
					return fmt.Errorf("repo-tool remained in .mcp.json after prune:\n%s", string(rawRepo))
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
	ad := claude.New()
	if ad.Name() != "claude" {
		t.Fatalf("Name() = %q, want claude", ad.Name())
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
		ad := claude.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if res.Installed {
			t.Fatalf("expected Installed=false, got %+v", res)
		}
	})

	t.Run("via_binary", func(t *testing.T) {
		home := t.TempDir()
		ad := claude.New()
		ad.LookPath = func(bin string) (string, error) {
			if bin == "claude" {
				return "/usr/local/bin/claude", nil
			}
			return "", errors.New("not found")
		}
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.BinaryPath != "/usr/local/bin/claude" {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})

	t.Run("via_claude_dir", func(t *testing.T) {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
			t.Fatal(err)
		}
		ad := claude.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.ConfigPath != filepath.Join(home, ".claude") {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})

	t.Run("via_claude_json", func(t *testing.T) {
		home := t.TempDir()
		cfg := filepath.Join(home, ".claude.json")
		if err := os.WriteFile(cfg, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ad := claude.New()
		ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
		res := ad.Detect(ctx, harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
		if !res.Installed || res.ConfigPath != cfg {
			t.Fatalf("unexpected Detect result: %+v", res)
		}
	})
}

func TestRulesPointerEnvRefsAndScopeFilter(t *testing.T) {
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

	syntheticSecret := "ghp_" + "synthetic0000000000000000"
	t.Setenv("GITHUB_TOKEN", syntheticSecret)

	disabled := false
	bundle := harness.IRBundle{
		Rules: []harness.RuleDoc{
			{Name: "b.md", Content: "# B\n\nSecond.\n\n"},
			{Name: "a.md", Content: "# A\n\nFirst.  \n"},
		},
		Skills: []harness.SkillDoc{
			{Name: "demo", Description: "Demo", Content: "---\nname: demo\ndescription: Demo\n---\nBody\n"},
		},
		UserMCPs: map[string]formats.MCPServerSpec{
			"github": {
				Command: "npx",
				Args:    []string{"-y", "@modelcontextprotocol/server-github"},
				EnvRefs: map[string]string{
					"Z_KEY":        "bws:11111111-2222-3333-4444-555555555555",
					"GITHUB_TOKEN": "env.GITHUB_TOKEN",
				},
			},
			"disabled-srv": {
				Command: "should-not-appear",
				Enabled: &disabled,
			},
		},
		RepoMCPs: map[string]formats.MCPServerSpec{
			"local": {Command: "opskit", Args: []string{"mcp"}},
		},
	}

	ad := claude.New()

	// Repo-only scope filter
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
			t.Fatalf("expected only ScopeRepo changes, got %+v", ch)
		}
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply repo-only: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".claude.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("repo-only scope wrote machine file ~/.claude.json")
	}

	// Verify AGENTS.md deterministic formatting & CLAUDE.md exact pointer
	agentsBytes, err := os.ReadFile(filepath.Join(repo, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	wantAgents := "<!-- opskit:begin -->\n# A\n\nFirst.\n\n# B\n\nSecond.\n<!-- opskit:end -->\n"
	if string(agentsBytes) != wantAgents {
		t.Fatalf("AGENTS.md mismatch:\ngot:\n%q\nwant:\n%q", string(agentsBytes), wantAgents)
	}
	claudeBytes, err := os.ReadFile(filepath.Join(repo, "CLAUDE.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(claudeBytes) != "@AGENTS.md\n" {
		t.Fatalf("CLAUDE.md = %q, want %q", string(claudeBytes), "@AGENTS.md\n")
	}

	// Machine-only scope filter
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
			t.Fatalf("expected only ScopeMachine changes, got %+v", ch)
		}
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply machine-only: %v", err)
		}
	}

	claudeJSONPath := filepath.Join(home, ".claude.json")
	rawCfg, err := os.ReadFile(claudeJSONPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), syntheticSecret) {
		t.Fatalf("Zero-Plaintext-Write violated: secret value found in %s", claudeJSONPath)
	}
	if strings.Contains(string(rawCfg), "should-not-appear") {
		t.Fatalf("disabled MCP server written to %s", claudeJSONPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(claudeJSONPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("~/.claude.json perm = %o, want 0600", info.Mode().Perm())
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
	gh, ok := parsed.MCPServers["github"]
	if !ok {
		t.Fatalf("missing github MCP in ~/.claude.json: %s", string(rawCfg))
	}
	if len(gh.Env) > 0 {
		t.Fatalf("unexpected env map written to ~/.claude.json: %+v", gh.Env)
	}
	if gh.Command != "opskit" {
		t.Fatalf("command = %q, want opskit", gh.Command)
	}
	wantArgs := []string{
		"exec-env",
		"--secret", "GITHUB_TOKEN",
		"--secret", "Z_KEY",
		"--",
		"npx", "-y", "@modelcontextprotocol/server-github",
	}
	if !reflect.DeepEqual(gh.Args, wantArgs) {
		t.Fatalf("args = %v, want %v", gh.Args, wantArgs)
	}
}

func TestClaudeHookProjectionPreservesForeignAndPrunes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{
  "model": "sonnet",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/user-pre"}]}
    ]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := claude.New()
	enabled := true
	bundle := harness.IRBundle{
		Profile: formats.ProfileConfig{
			Version: 1,
			Hooks:   &formats.HooksConfig{Enabled: &enabled, TimeoutSeconds: 12},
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
	for _, ch := range changes {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}

	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "user-pre") || !strings.Contains(s, `"model": "sonnet"`) || !strings.Contains(s, "opskit hook claude PreToolUse") || !strings.Contains(s, `"timeout": 12`) {
		t.Fatalf("unexpected settings.json after hook sync:\n%s", s)
	}

	// Second Plan must be NoOp.
	changes2, err := ad.Plan(ctx, bundle, target)
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	for _, ch := range changes2 {
		if ch.LockKey == "~/.claude/settings.json" && !ch.NoOp {
			t.Fatalf("expected second hook Plan to be NoOp, got %+v", ch)
		}
	}

	// Prune removes opskit hooks while preserving foreign user hook.
	pruneChanges, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeMachine, LockKey: "~/.claude/settings.json", Mode: harness.ModeSubtree},
	}, target)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(pruneChanges) != 1 {
		t.Fatalf("expected 1 prune change, got %d", len(pruneChanges))
	}
	if err := ad.Apply(ctx, pruneChanges[0]); err != nil {
		t.Fatalf("Apply prune: %v", err)
	}
	prunedRaw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prunedRaw), "user-pre") || strings.Contains(string(prunedRaw), "opskit hook ") {
		t.Fatalf("unexpected settings.json after hook prune:\n%s", string(prunedRaw))
	}
}

func TestClaudeRepoSkillsPlanApplyAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	ad := claude.New()
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	bundle := harness.IRBundle{
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-helper", Description: "Repo helper", Content: "---\nname: repo-helper\ndescription: Repo helper\n---\n# Helper\n"},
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
	skillPath := filepath.Join(repo, ".claude", "skills", "repo-helper", "SKILL.md")
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("expected repo skill at %s: %v", skillPath, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills", "repo-helper", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("repo skill bled into machine scope, err=%v", err)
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
		{Scope: harness.ScopeRepo, LockKey: ".claude/skills/repo-helper/SKILL.md", Mode: harness.ModeFile},
	}, target)
	if err != nil || len(pruneCh) != 1 {
		t.Fatalf("Prune failed: len=%d err=%v", len(pruneCh), err)
	}
	if err := ad.Apply(ctx, pruneCh[0]); err != nil {
		t.Fatalf("Apply prune: %v", err)
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("expected repo skill to be pruned, err=%v", err)
	}
}

func TestClaudeInspectOnlySettingsLocalSurface(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	ad := claude.New()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)}
	surfs := ad.Surfaces(target)

	var foundRepoLocal bool
	for _, hs := range surfs.Hooks {
		if hs.LockKey == ".claude/settings.local.json" {
			foundRepoLocal = true
			if hs.Scope != harness.ScopeRepo || !hs.InspectOnly || hs.Kind != "claude_json" || hs.Perm != 0o600 {
				t.Fatalf("unexpected .claude/settings.local.json surface: %+v", hs)
			}
		}
		if hs.LockKey == "~/.claude/settings.local.json" {
			t.Fatalf("unexpected machine settings.local.json surface: %+v", hs)
		}
	}
	if !foundRepoLocal {
		t.Fatalf("missing InspectOnly .claude/settings.local.json hook surface in %+v", surfs.Hooks)
	}

	hooksEnabled := true
	bundle := harness.IRBundle{
		Profile: formats.ProfileConfig{
			Hooks: &formats.HooksConfig{Enabled: &hooksEnabled},
		},
		Rules: []harness.RuleDoc{{Name: "01-core.md", Content: "# Core\n"}},
		RepoMCPs: map[string]formats.MCPServerSpec{
			"repo_mcp": {Command: "repo-bin"},
		},
	}
	changes, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if strings.Contains(ch.LockKey, "settings.local.json") {
			t.Fatalf("Plan must never emit settings.local.json: %+v", ch)
		}
	}
}
