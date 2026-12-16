package hermes_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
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

const messyHermesYAML = `# Hermes profile assistant configuration — header comment MUST survive
model: gpt-5 # inline model comment MUST survive
terminal:
  backend: local # keep backend comment
mcp_servers:
  # User custom MCP comment MUST survive
  user_tool:
    command: python3 # keep inline command comment
    args:
      - -m
      - custom_server
  opskit:
    command: legacy-opskit
`

const messyHermesSoulMD = `# Assistant Persona

I am a thoughtful collaborator with user-authored guidelines.

## Personal Style
Keep responses concise and direct.
`

func sampleBundle() harness.IRBundle {
	disabled := false
	return harness.IRBundle{
		MachineRules: []harness.RuleDoc{
			{Name: "02-verify.md", Content: "## Verify\nRun tests before commit.\n\n"},
			{Name: "01-core.md", Content: "# Core Rules\nNever leak secrets.   \n"},
		},
		Rules: []harness.RuleDoc{
			{Name: "02-verify.md", Content: "## Verify\nRun tests before commit.\n\n"},
			{Name: "01-core.md", Content: "# Core Rules\nNever leak secrets.   \n"},
		},
		Skills: []harness.SkillDoc{
			{Name: "triage", Description: "Triage issues", Content: "---\nname: triage\n---\n# Triage\n"},
		},
		UserMCPs: map[string]formats.MCPServerSpec{
			"opskit": {
				Command: "opskit",
				Args:    []string{"mcp"},
			},
			"github": {
				Command: "npx",
				Args:    []string{"-y", "@modelcontextprotocol/server-github"},
				EnvRefs: map[string]string{
					"Z_KEY":        "bws:11111111-2222-3333-4444-555555555555",
					"GITHUB_TOKEN": "env.GITHUB_TOKEN",
				},
			},
			"remote": {
				URL: "https://mcp.example.com/sse",
			},
			"disabled_srv": {
				Command: "should-not-appear",
				Enabled: &disabled,
			},
		},
	}
}

func makeHermesFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		hermesDir := filepath.Join(home, ".hermes")
		profileDir := filepath.Join(hermesDir, "profiles", "assistant")
		if err := os.MkdirAll(profileDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.WriteFile(filepath.Join(hermesDir, "active_profile"), []byte("assistant\n"), 0o644); err != nil {
			return harness.FixtureSetup{}, err
		}
		cfgPath := filepath.Join(profileDir, "config.yaml")
		if err := os.WriteFile(cfgPath, []byte(messyHermesYAML), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}
		soulPath := filepath.Join(profileDir, "SOUL.md")
		if err := os.WriteFile(soulPath, []byte(messyHermesSoulMD), 0o644); err != nil {
			return harness.FixtureSetup{}, err
		}

		return harness.FixtureSetup{
			Adapter:          hermes.New(),
			MutateTargetPath: cfgPath,
			Target: harness.Target{
				RepoRoot: repo,
				HomeDir:  home,
				Paths:    isolatedResolver(home),
			},
			Bundle: sampleBundle(),
			PruneTargets: []harness.PruneTarget{
				{
					Scope:       harness.ScopeMachine,
					LockKey:     "~/.hermes/profiles/assistant/config.yaml",
					Mode:        harness.ModeSubtree,
					ManagedKeys: []string{"github", "opskit", "remote"},
				},
				{
					Scope:       harness.ScopeMachine,
					LockKey:     "~/.hermes/profiles/assistant/SOUL.md",
					Mode:        harness.ModeSubtree,
					ManagedKeys: []string{"opskit"},
				},
				{
					Scope:   harness.ScopeMachine,
					LockKey: "~/.hermes/skills/triage/SKILL.md",
					Mode:    harness.ModeFile,
				},
				{
					Scope:   harness.ScopeRepo,
					LockKey: "AGENTS.md",
					Mode:    harness.ModeFile,
				},
			},
			CheckForeignSurvive: func(r string) error {
				cfgRaw, err := os.ReadFile(filepath.Join(r, "home", ".hermes", "profiles", "assistant", "config.yaml"))
				if err != nil {
					return err
				}
				cfgText := string(cfgRaw)
				mustYAML := []string{
					"# Hermes profile assistant configuration — header comment MUST survive",
					"# inline model comment MUST survive",
					"# keep backend comment",
					"# User custom MCP comment MUST survive",
					"# keep inline command comment",
					"user_tool:",
				}
				for _, needle := range mustYAML {
					if !strings.Contains(cfgText, needle) {
						return fmt.Errorf("missing foreign YAML comment/key %q:\n%s", needle, cfgText)
					}
				}
				if strings.Contains(cfgText, "disabled_srv") {
					return fmt.Errorf("disabled server written to config.yaml")
				}

				soulRaw, err := os.ReadFile(filepath.Join(r, "home", ".hermes", "profiles", "assistant", "SOUL.md"))
				if err != nil {
					return err
				}
				soulText := string(soulRaw)
				if !strings.Contains(soulText, "# Assistant Persona") || !strings.Contains(soulText, "Keep responses concise and direct.") {
					return fmt.Errorf("user-authored SOUL.md content lost:\n%s", soulText)
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				cfgRaw, err := os.ReadFile(filepath.Join(r, "home", ".hermes", "profiles", "assistant", "config.yaml"))
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := yaml.Unmarshal(cfgRaw, &doc); err != nil {
					return err
				}
				servers, _ := doc["mcp_servers"].(map[string]any)
				for _, removed := range []string{"opskit", "github", "remote"} {
					if _, exists := servers[removed]; exists {
						return fmt.Errorf("pruned YAML key %q remained", removed)
					}
				}
				if _, exists := servers["user_tool"]; !exists {
					return fmt.Errorf("foreign user_tool lost during prune")
				}

				soulRaw, err := os.ReadFile(filepath.Join(r, "home", ".hermes", "profiles", "assistant", "SOUL.md"))
				if err != nil {
					return err
				}
				if strings.Contains(string(soulRaw), "<!-- opskit:begin -->") || strings.Contains(string(soulRaw), "Never leak secrets.") {
					return fmt.Errorf("SOUL.md marker block remained after prune:\n%s", string(soulRaw))
				}
				if _, err := os.Stat(filepath.Join(r, "home", ".hermes", "skills", "triage", "SKILL.md")); !os.IsNotExist(err) {
					return fmt.Errorf("skill file remained after prune")
				}
				if _, err := os.Stat(filepath.Join(r, "repo", "AGENTS.md")); !os.IsNotExist(err) {
					return fmt.Errorf("AGENTS.md remained after prune")
				}
				return nil
			},
		}, nil
	}
}

func TestHermesConformanceSuiteActiveProfileAssistant(t *testing.T) {
	harness.RunConformanceSuite(t, makeHermesFactory())
}

func TestHermesFallbackProfileAndSecretWrapping(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".hermes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	// active_profile points to missing profile -> must fallback to ~/.hermes/{config.yaml,SOUL.md}.
	if err := os.WriteFile(filepath.Join(home, ".hermes", "active_profile"), []byte("nonexistent\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	syntheticSecret := "ghp_" + "synthetic0123456789abcdef"
	t.Setenv("GITHUB_TOKEN", syntheticSecret)

	ad := hermes.New()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)}
	changes, err := ad.Plan(context.Background(), sampleBundle(), target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if err := ad.Apply(context.Background(), ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}

	cfgPath := filepath.Join(home, ".hermes", "config.yaml")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("expected fallback config.yaml at %s: %v", cfgPath, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config.yaml perm = %o, want 0600", info.Mode().Perm())
	}

	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgRaw), syntheticSecret) {
		t.Fatal("plaintext secret leaked into Hermes config.yaml")
	}

	var doc map[string]any
	if err := yaml.Unmarshal(cfgRaw, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcp_servers"].(map[string]any)
	gh := servers["github"].(map[string]any)
	if gh["command"] != "opskit" {
		t.Fatalf("github command = %v, want opskit", gh["command"])
	}
	wantArgs := []string{"exec-env", "--secret", "GITHUB_TOKEN", "--secret", "Z_KEY", "--", "npx", "-y", "@modelcontextprotocol/server-github"}
	if !slices.Equal(toStringSlice(gh["args"]), wantArgs) {
		t.Fatalf("github args = %v, want %v", gh["args"], wantArgs)
	}

	// Verify SOUL.md created at fallback path and deletes cleanly on prune when no user prose exists.
	soulPath := filepath.Join(home, ".hermes", "SOUL.md")
	if _, err := os.Stat(soulPath); err != nil {
		t.Fatalf("expected fallback SOUL.md: %v", err)
	}
	pruneChanges, err := ad.Prune(context.Background(), []harness.PruneTarget{{
		Scope:       harness.ScopeMachine,
		LockKey:     "~/.hermes/SOUL.md",
		Mode:        harness.ModeSubtree,
		ManagedKeys: []string{"opskit"},
	}}, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range pruneChanges {
		if err := ad.Apply(context.Background(), ch); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(soulPath); !os.IsNotExist(err) {
		t.Fatalf("expected empty-after-prune SOUL.md to be deleted")
	}

	// Verify exact shared deterministic AGENTS.md format.
	agentsRaw, err := os.ReadFile(filepath.Join(repo, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	wantAgents := "<!-- opskit:begin -->\n# Core Rules\nNever leak secrets.\n\n## Verify\nRun tests before commit.\n<!-- opskit:end -->\n"
	if string(agentsRaw) != wantAgents {
		t.Fatalf("AGENTS.md mismatch:\ngot:\n%q\nwant:\n%q", string(agentsRaw), wantAgents)
	}
}

func TestHermesCurrentDigestIsolatesUserEditsInYAMLAndSoulMD(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	profileDir := filepath.Join(home, ".hermes", "profiles", "assistant")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".hermes", "active_profile"), []byte("assistant\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(profileDir, "config.yaml")
	soulPath := filepath.Join(profileDir, "SOUL.md")
	if err := os.WriteFile(cfgPath, []byte(messyHermesYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(soulPath, []byte(messyHermesSoulMD), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := hermes.New()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home), ScopeFilter: harness.ScopeMachine}
	bundle := sampleBundle()

	changes1, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range changes1 {
		if err := ad.Apply(context.Background(), ch); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Edit foreign YAML key AND edit user prose outside SOUL.md markers -> BOTH must stay NoOp!
	cfgRaw, _ := os.ReadFile(cfgPath)
	cfgForeign := strings.Replace(string(cfgRaw), "model: gpt-5", "model: gpt-5-mini", 1)
	if err := os.WriteFile(cfgPath, []byte(cfgForeign), 0o600); err != nil {
		t.Fatal(err)
	}
	soulRaw, _ := os.ReadFile(soulPath)
	soulUserEdit := strings.Replace(string(soulRaw), "Keep responses concise and direct.", "User edited persona freely outside markers.", 1) + "\n## Footer Added By User\nStill untouched.\n"
	if err := os.WriteFile(soulPath, []byte(soulUserEdit), 0o644); err != nil {
		t.Fatal(err)
	}

	changes2, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	cfgCh2 := findChange(t, changes2, "~/.hermes/profiles/assistant/config.yaml")
	if !cfgCh2.NoOp || cfgCh2.CurrentDigest != cfgCh2.NewDigest {
		t.Fatalf("foreign YAML edit should not affect CurrentDigest: %+v", cfgCh2)
	}
	soulCh2 := findChange(t, changes2, "~/.hermes/profiles/assistant/SOUL.md")
	if !soulCh2.NoOp || soulCh2.CurrentDigest != soulCh2.NewDigest {
		t.Fatalf("user SOUL.md edit outside markers should not affect CurrentDigest: %+v", soulCh2)
	}

	// 2. Edit kit-owned YAML key AND kit-owned SOUL.md block -> BOTH must detect drift!
	cfgOwned := strings.Replace(cfgForeign, "https://mcp.example.com/sse", "https://tampered.example.com/sse", 1)
	if err := os.WriteFile(cfgPath, []byte(cfgOwned), 0o600); err != nil {
		t.Fatal(err)
	}
	soulOwned := strings.Replace(soulUserEdit, "Never leak secrets.", "Tampered inside markers.", 1)
	if err := os.WriteFile(soulPath, []byte(soulOwned), 0o644); err != nil {
		t.Fatal(err)
	}

	changes3, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	cfgCh3 := findChange(t, changes3, "~/.hermes/profiles/assistant/config.yaml")
	if cfgCh3.NoOp || cfgCh3.CurrentDigest == cfgCh3.NewDigest {
		t.Fatalf("kit-owned YAML edit should change CurrentDigest: %+v", cfgCh3)
	}
	soulCh3 := findChange(t, changes3, "~/.hermes/profiles/assistant/SOUL.md")
	if soulCh3.NoOp || soulCh3.CurrentDigest == soulCh3.NewDigest {
		t.Fatalf("kit-owned SOUL.md edit inside markers should change CurrentDigest: %+v", soulCh3)
	}
	// Re-applying SOUL.md heals inside markers while keeping BOTH user header AND user footer!
	if err := ad.Apply(context.Background(), soulCh3); err != nil {
		t.Fatal(err)
	}
	healedSoul, _ := os.ReadFile(soulPath)
	if !strings.Contains(string(healedSoul), "User edited persona freely outside markers.") ||
		!strings.Contains(string(healedSoul), "## Footer Added By User") ||
		!strings.Contains(string(healedSoul), "Never leak secrets.") {
		t.Fatalf("re-spliced SOUL.md did not preserve user edits + healed rules:\n%s", string(healedSoul))
	}
}

func TestHermesCapabilitiesDetectAndScopeFilter(t *testing.T) {
	ad := hermes.New()
	if ad.Name() != "hermes" {
		t.Fatalf("Name = %q, want hermes", ad.Name())
	}
	caps := ad.Capabilities()
	if !caps.Rules || !caps.Skills || !caps.MCP || caps.Hooks || caps.ReadOnly != harness.ReadOnlyProseOnly {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".hermes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	res := ad.Detect(context.Background(), harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
	if !res.Installed {
		t.Fatalf("expected Hermes detected via ~/.hermes: %+v", res)
	}

	repoOnly, err := ad.Plan(context.Background(), sampleBundle(), harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(repoOnly) != 1 || repoOnly[0].LockKey != "AGENTS.md" {
		t.Fatalf("ScopeRepo returned unexpected changes: %+v", repoOnly)
	}

	// Prune normalizes Windows backslash skill lock keys.
	bsSkill := filepath.Join(home, ".hermes", "skills", "foo", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(bsSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bsSkill, []byte("---\nname: foo\ndescription: foo\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pruned, err := ad.Prune(context.Background(), []harness.PruneTarget{
		{Scope: harness.ScopeMachine, LockKey: `~\.hermes\skills\foo\SKILL.md`, Mode: harness.ModeFile},
	}, harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)})
	if err != nil {
		t.Fatalf("Prune backslash lockKey: %v", err)
	}
	if len(pruned) != 1 || !pruned[0].Delete || pruned[0].Path != bsSkill {
		t.Fatalf("expected delete change for backslash skill lockKey, got %+v", pruned)
	}

	// Cross-scope Prune isolation when ScopeFilter == "": mismatched PruneTarget.Scope must emit 0 changes.
	if err := os.WriteFile(filepath.Join(home, ".hermes", "config.yaml"), []byte("mcp_servers:\n  alpha:\n    command: echo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".hermes", "SOUL.md"), []byte("<!-- opskit:begin -->\nhi\n<!-- opskit:end -->\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("<!-- opskit:begin -->\nhi\n<!-- opskit:end -->\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mismatched, err := ad.Prune(context.Background(), []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: "~/.hermes/config.yaml", Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: "~/.hermes/SOUL.md", Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: "~/.hermes/skills/foo/SKILL.md", Mode: harness.ModeFile},
		{Scope: harness.ScopeMachine, LockKey: "AGENTS.md", Mode: harness.ModeFile},
	}, harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)})
	if err != nil {
		t.Fatalf("Prune mismatched scopes: %v", err)
	}
	if len(mismatched) != 0 {
		t.Fatalf("expected 0 changes for mismatched cross-scope PruneTargets, got %+v", mismatched)
	}
}

func TestHermesMachineRulesExcludeRepoRules(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".hermes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := harness.IRBundle{
		MachineRules: []harness.RuleDoc{
			{Name: "01-core.md", Content: "# Core Rules\nGlobal machine rule.\n"},
		},
		Rules: []harness.RuleDoc{
			{Name: "01-core.md", Content: "# Core Rules\nGlobal machine rule.\n"},
			{Name: "99-repo-only.md", Content: "# Repo Only\nREPO_ONLY_SENTINEL\n"},
		},
	}
	ad := hermes.New()
	changes, err := ad.Plan(ctx, bundle, harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
		Paths:    isolatedResolver(home),
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	soul := findChange(t, changes, "~/.hermes/SOUL.md")
	if strings.Contains(string(soul.NewContent), "REPO_ONLY_SENTINEL") {
		t.Fatalf("repo-only rule leaked into Hermes SOUL.md:\n%s", string(soul.NewContent))
	}
	agents := findChange(t, changes, "AGENTS.md")
	if !strings.Contains(string(agents.NewContent), "REPO_ONLY_SENTINEL") {
		t.Fatalf("expected repo-only rule in repo AGENTS.md:\n%s", string(agents.NewContent))
	}
}

func findChange(t *testing.T, changes []harness.PlannedChange, lockKey string) harness.PlannedChange {
	t.Helper()
	for _, ch := range changes {
		if ch.LockKey == lockKey {
			return ch
		}
	}
	t.Fatalf("change %q not found", lockKey)
	return harness.PlannedChange{}
}

func toStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
