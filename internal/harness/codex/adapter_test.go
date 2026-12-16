package codex_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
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

func buildMessyCodexTOML() string {
	var b strings.Builder
	b.WriteString(`# Codex user configuration header — must survive verbatim
model = "gpt-5"
approval_policy = "on-request"
sandbox_mode = "workspace-write"
notes = """
[mcp_servers.not_a_real_table]
command = "inside-multiline-string"
"""

`)
	// Generate 25+ foreign project sections (>100 lines total) with comments above foreign tables.
	for i := 1; i <= 26; i++ {
		fmt.Fprintf(&b, "# Project trust rule %02d — comment above foreign table MUST survive\n", i)
		fmt.Fprintf(&b, "[projects.\"/Users/example/work/repo-%02d\"]\n", i)
		fmt.Fprintf(&b, "trust_level = \"trusted\"\n")
		fmt.Fprintf(&b, "model_reasoning_effort = \"high\"\n\n")
	}

	b.WriteString(`# Foreign MCP server comment directly above user_custom MUST survive
[mcp_servers.user_custom]
command = "custom-tool"
args = ["--port", "8080"]

[mcp_servers.opskit]
command = "legacy-opskit"

[mcp_servers.opskit.env]
STALE_KEY = "remove-on-replace"

# Trailing foreign section comment MUST survive
[tui]
animations = false
`)
	return b.String()
}

func sampleBundle() harness.IRBundle {
	disabled := false
	return harness.IRBundle{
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
					"GITHUB_TOKEN": "env.GITHUB_TOKEN",
				},
			},
			"vault.mcp": {
				Command: "vault-mcp",
				Args:    []string{"serve"},
				EnvRefs: map[string]string{
					"BWS_KEY":      "bws:11111111-2222-3333-4444-555555555555",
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

func makeCodexFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		codexDir := filepath.Join(home, ".codex")
		agentsDir := filepath.Join(codexDir, "agents")
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		seedTOML := buildMessyCodexTOML()
		if strings.Count(seedTOML, "\n") < 100 {
			return harness.FixtureSetup{}, fmt.Errorf("fixture too short: %d lines", strings.Count(seedTOML, "\n"))
		}
		cfgPath := filepath.Join(codexDir, "config.toml")
		if err := os.WriteFile(cfgPath, []byte(seedTOML), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}
		agentFile := filepath.Join(agentsDir, "reviewer.md")
		if err := os.WriteFile(agentFile, []byte("# User custom codex agent\n"), 0o644); err != nil {
			return harness.FixtureSetup{}, err
		}

		return harness.FixtureSetup{
			Adapter:          codex.New(),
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
					LockKey:     "~/.codex/config.toml",
					Mode:        harness.ModeSubtree,
					ManagedKeys: []string{"mcp_servers.github", "mcp_servers.opskit", "mcp_servers.remote", `mcp_servers."vault.mcp"`},
				},
				{
					Scope:   harness.ScopeMachine,
					LockKey: "~/.codex/skills/triage/SKILL.md",
					Mode:    harness.ModeFile,
				},
				{
					Scope:   harness.ScopeRepo,
					LockKey: "AGENTS.md",
					Mode:    harness.ModeFile,
				},
			},
			CheckForeignSurvive: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".codex", "config.toml"))
				if err != nil {
					return err
				}
				s := string(raw)
				mustContain := []string{
					"# Codex user configuration header — must survive verbatim",
					`[mcp_servers.not_a_real_table]`,
					"# Project trust rule 01 — comment above foreign table MUST survive",
					"# Project trust rule 26 — comment above foreign table MUST survive",
					"# Foreign MCP server comment directly above user_custom MUST survive",
					"[mcp_servers.user_custom]",
					"# Trailing foreign section comment MUST survive",
					"[tui]",
				}
				for _, needle := range mustContain {
					if !strings.Contains(s, needle) {
						return fmt.Errorf("missing foreign TOML content %q", needle)
					}
				}
				if strings.Contains(s, "# START") || strings.Contains(s, "# END") {
					return fmt.Errorf("forbidden comment marker found in config.toml")
				}
				if strings.Contains(s, "STALE_KEY") {
					return fmt.Errorf("stale child table [mcp_servers.opskit.env] survived")
				}
				if strings.Contains(s, "disabled_srv") {
					return fmt.Errorf("disabled server was written to config.toml")
				}
				agentBytes, err := os.ReadFile(filepath.Join(r, "home", ".codex", "agents", "reviewer.md"))
				if err != nil || string(agentBytes) != "# User custom codex agent\n" {
					return fmt.Errorf("~/.codex/agents/reviewer.md was modified or lost: %v", err)
				}
				var parsed map[string]any
				if err := toml.Unmarshal(raw, &parsed); err != nil {
					return fmt.Errorf("config.toml invalid after patch: %w", err)
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".codex", "config.toml"))
				if err != nil {
					return err
				}
				var parsed map[string]any
				if err := toml.Unmarshal(raw, &parsed); err != nil {
					return err
				}
				servers, _ := parsed["mcp_servers"].(map[string]any)
				for _, removed := range []string{"opskit", "github", "remote", "vault.mcp"} {
					if _, exists := servers[removed]; exists {
						return fmt.Errorf("pruned table %q still exists in config.toml", removed)
					}
				}
				if _, err := os.Stat(filepath.Join(r, "home", ".codex", "skills", "triage", "SKILL.md")); !os.IsNotExist(err) {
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

func TestCodexConformanceSuite(t *testing.T) {
	harness.RunConformanceSuite(t, makeCodexFactory())
}

func TestCodexSecretRefWrappingAndZeroPlaintext(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	// Synthetic env value to prove zero-plaintext-write invariant.
	syntheticSecret := "ghp_" + "synthetic0123456789abcdef"
	t.Setenv("GITHUB_TOKEN", syntheticSecret)

	ad := codex.New()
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

	cfgPath := filepath.Join(home, ".codex", "config.toml")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config.toml perm = %o, want 0600", info.Mode().Perm())
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), syntheticSecret) {
		t.Fatal("plaintext secret leaked into ~/.codex/config.toml")
	}

	var doc map[string]any
	if err := toml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal config.toml: %v\n%s", err, string(raw))
	}
	servers := doc["mcp_servers"].(map[string]any)

	// github uses env_vars passthrough without exec-env wrapping.
	gh := servers["github"].(map[string]any)
	if gh["command"] != "npx" {
		t.Fatalf("github command = %v, want npx", gh["command"])
	}
	if !slices.Equal(toStringSlice(gh["env_vars"]), []string{"GITHUB_TOKEN"}) {
		t.Fatalf("github env_vars = %v, want [GITHUB_TOKEN]", gh["env_vars"])
	}
	if _, hasEnv := gh["env"]; hasEnv {
		t.Fatal("github must not emit plaintext env map")
	}

	// vault.mcp mixes env.GITHUB_TOKEN (env_vars) and bws:... (exec-env wrapper).
	vault := servers["vault.mcp"].(map[string]any)
	if vault["command"] != "opskit" {
		t.Fatalf("vault.mcp command = %v, want opskit", vault["command"])
	}
	wantVaultArgs := []string{"exec-env", "--secret", "BWS_KEY", "--", "vault-mcp", "serve"}
	if !slices.Equal(toStringSlice(vault["args"]), wantVaultArgs) {
		t.Fatalf("vault.mcp args = %v, want %v", vault["args"], wantVaultArgs)
	}
	if !slices.Equal(toStringSlice(vault["env_vars"]), []string{"GITHUB_TOKEN"}) {
		t.Fatalf("vault.mcp env_vars = %v, want [GITHUB_TOKEN]", vault["env_vars"])
	}

	// remote emits url only.
	remote := servers["remote"].(map[string]any)
	if remote["url"] != "https://mcp.example.com/sse" {
		t.Fatalf("remote url = %v", remote["url"])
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

func TestCodexCurrentDigestIgnoresForeignChangesAndDetectsOwnedChanges(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, ".codex", "config.toml")
	if err := os.WriteFile(cfgPath, []byte(buildMessyCodexTOML()), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := codex.New()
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

	// Mutate ONLY a foreign table; CurrentDigest must remain identical and NoOp=true.
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	mutatedForeign := strings.Replace(string(data), `command = "custom-tool"`, `command = "updated-custom-tool"`, 1)
	if err := os.WriteFile(cfgPath, []byte(mutatedForeign), 0o600); err != nil {
		t.Fatal(err)
	}

	changes2, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	cfgChange2 := findChange(t, changes2, "~/.codex/config.toml")
	if !cfgChange2.NoOp {
		t.Fatalf("expected NoOp=true after foreign edit; CurrentDigest=%s NewDigest=%s", cfgChange2.CurrentDigest, cfgChange2.NewDigest)
	}
	if cfgChange2.CurrentDigest != cfgChange2.NewDigest {
		t.Fatalf("CurrentDigest changed on foreign edit: %s != %s", cfgChange2.CurrentDigest, cfgChange2.NewDigest)
	}

	// Mutate a kit-owned table; CurrentDigest must change and NoOp=false.
	mutatedOwned := strings.Replace(mutatedForeign, "command = 'opskit'", "command = 'tampered-opskit'", 1)
	if mutatedOwned == mutatedForeign {
		mutatedOwned = strings.Replace(mutatedForeign, `command = "opskit"`, `command = "tampered-opskit"`, 1)
	}
	if err := os.WriteFile(cfgPath, []byte(mutatedOwned), 0o600); err != nil {
		t.Fatal(err)
	}

	changes3, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	cfgChange3 := findChange(t, changes3, "~/.codex/config.toml")
	if cfgChange3.NoOp {
		t.Fatal("expected NoOp=false after kit-owned table mutation")
	}
	if cfgChange3.CurrentDigest == cfgChange3.NewDigest {
		t.Fatal("expected CurrentDigest != NewDigest after kit-owned table mutation")
	}
}

func TestCodexScopeFilterAndDetectAndCapabilities(t *testing.T) {
	ad := codex.New()
	if ad.Name() != "codex" {
		t.Fatalf("Name = %q, want codex", ad.Name())
	}
	caps := ad.Capabilities()
	if !caps.Rules || !caps.Skills || !caps.MCP || caps.Hooks || caps.ReadOnly != harness.ReadOnlyProseOnly {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := ad.Detect(context.Background(), harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
	if !res.Installed || res.ConfigPath != filepath.Join(home, ".codex") {
		t.Fatalf("unexpected Detect result: %+v", res)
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

	machineOnly, err := ad.Plan(context.Background(), sampleBundle(), harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeMachine,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range machineOnly {
		if ch.Scope != harness.ScopeMachine {
			t.Fatalf("ScopeMachine returned non-machine change: %+v", ch)
		}
	}
}

func TestCodexAliasedEnvRefUsesExecEnvAndStalePrune(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(home, ".codex", "config.toml")
	seed := `[mcp_servers.foreign]
command = "keep"

[mcp_servers.stale]
command = "old"
`
	if err := os.WriteFile(cfgPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := codex.New()
	bundle := harness.IRBundle{
		UserMCPs: map[string]formats.MCPServerSpec{
			"aliased": {
				Command: "tool-mcp",
				Args:    []string{"--stdio"},
				EnvRefs: map[string]string{
					"GITHUB_TOKEN": "env.PERSONAL_GH_TOKEN",
					"DIRECT_KEY":   "env.DIRECT_KEY",
				},
			},
		},
	}
	target := harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
		Paths:    isolatedResolver(home),
		PreviousManagedKeys: map[string][]string{
			harness.PreviousKeysLockKey(harness.ScopeMachine, "~/.codex/config.toml"): {"mcp_servers.aliased", "mcp_servers.stale"},
		},
	}

	changes, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if ch.NoOp {
			t.Fatalf("expected non-noop when stale key exists: %+v", ch)
		}
		if err := ad.Apply(context.Background(), ch); err != nil {
			t.Fatalf("Apply %s: %v", ch.Path, err)
		}
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := toml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcp_servers"].(map[string]any)
	if _, ok := servers["foreign"]; !ok {
		t.Fatalf("foreign table lost:\n%s", string(raw))
	}
	if _, ok := servers["stale"]; ok {
		t.Fatalf("stale table remained:\n%s", string(raw))
	}
	aliased := servers["aliased"].(map[string]any)
	if aliased["command"] != "opskit" {
		t.Fatalf("aliased command = %v, want opskit", aliased["command"])
	}
	wantArgs := []string{"exec-env", "--secret", "GITHUB_TOKEN", "--", "tool-mcp", "--stdio"}
	if !slices.Equal(toStringSlice(aliased["args"]), wantArgs) {
		t.Fatalf("aliased args = %v, want %v", aliased["args"], wantArgs)
	}
	if !slices.Equal(toStringSlice(aliased["env_vars"]), []string{"DIRECT_KEY"}) {
		t.Fatalf("aliased env_vars = %v, want [DIRECT_KEY]", aliased["env_vars"])
	}
}

func findChange(t *testing.T, changes []harness.PlannedChange, lockKey string) harness.PlannedChange {
	t.Helper()
	for _, ch := range changes {
		if ch.LockKey == lockKey {
			return ch
		}
	}
	t.Fatalf("change %q not found in %+v", lockKey, changes)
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

func TestCodexRepoSkillsAndRepoMCPsPlanApplyAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoTOMLPath := filepath.Join(repo, ".codex", "config.toml")
	if err := os.WriteFile(repoTOMLPath, []byte("# Foreign repo comment\n[mcp_servers.user_repo_tool]\ncommand = \"custom-repo\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := codex.New()
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	bundle := harness.IRBundle{
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-codex", Description: "Repo codex skill", Content: "---\nname: repo-codex\ndescription: Repo codex skill\n---\n# Codex Repo\n"},
		},
		RepoMCPs: map[string]formats.MCPServerSpec{
			"kit_repo_mcp": {Command: "repo-mcp", Args: []string{"serve"}},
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
	rawTOML, err := os.ReadFile(repoTOMLPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawTOML), "# Foreign repo comment") || !strings.Contains(string(rawTOML), "user_repo_tool") || !strings.Contains(string(rawTOML), "[mcp_servers.kit_repo_mcp]") {
		t.Fatalf("unexpected repo .codex/config.toml:\n%s", string(rawTOML))
	}
	skillPath := filepath.Join(repo, ".codex", "skills", "repo-codex", "SKILL.md")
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
		{Scope: harness.ScopeRepo, LockKey: ".codex/config.toml", Mode: harness.ModeSubtree, ManagedKeys: []string{"mcp_servers.kit_repo_mcp"}},
		{Scope: harness.ScopeRepo, LockKey: ".codex/skills/repo-codex/SKILL.md", Mode: harness.ModeFile},
	}, target)
	if err != nil || len(pruneCh) != 2 {
		t.Fatalf("Prune failed: len=%d err=%v", len(pruneCh), err)
	}
	for _, ch := range pruneCh {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply prune: %v", err)
		}
	}
	prunedTOML, _ := os.ReadFile(repoTOMLPath)
	if !strings.Contains(string(prunedTOML), "# Foreign repo comment") || !strings.Contains(string(prunedTOML), "user_repo_tool") || strings.Contains(string(prunedTOML), "kit_repo_mcp") {
		t.Fatalf("unexpected repo .codex/config.toml after prune:\n%s", string(prunedTOML))
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("expected repo skill pruned, err=%v", err)
	}

	// Backslash lock key and nested skill asset keys prune cleanly; traversal, hidden, and top-level keys are ignored safely.
	backSkill := filepath.Join(repo, ".codex", "skills", "back-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(backSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backSkill, []byte("---\nname: back-skill\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(repo, ".codex", "skills", "keep", "README.md")
	if err := os.MkdirAll(filepath.Dir(otherFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherFile, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hiddenFile := filepath.Join(repo, ".codex", "skills", "keep", ".hidden")
	if err := os.WriteFile(hiddenFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prune2, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: `.codex\skills\back-skill\SKILL.md`, Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: `.codex/skills/keep/README.md`, Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: `.codex/skills/keep/.hidden`, Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: `.codex/skills/../escape/SKILL.md`, Mode: harness.ModeFile},
	}, target)
	if err != nil || len(prune2) != 2 || prune2[0].Path != backSkill || prune2[1].Path != otherFile {
		t.Fatalf("unexpected strict prune result: len=%d err=%v changes=%+v", len(prune2), err, prune2)
	}
}

func TestCodexInspectOnlyHookSurfaces(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	ad := codex.New()
	if ad.Capabilities().Hooks {
		t.Fatal("codex Capabilities().Hooks must remain false")
	}

	surfs := ad.Surfaces(harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)})
	want := map[string]string{
		".codex/config.toml":   "codex_toml",
		"~/.codex/config.toml": "codex_toml",
		".codex/hooks.json":    "claude_json",
		"~/.codex/hooks.json":  "claude_json",
	}
	got := map[string]harness.HookSurface{}
	for _, hs := range surfs.Hooks {
		if !hs.InspectOnly {
			t.Fatalf("codex hook surface %s must have InspectOnly=true", hs.LockKey)
		}
		got[hs.LockKey] = hs
	}
	for lk, kind := range want {
		hs, ok := got[lk]
		if !ok || hs.Kind != kind {
			t.Fatalf("missing or mismatched codex hook surface %s (want kind %s), got=%+v", lk, kind, got)
		}
	}
}
