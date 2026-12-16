package grok_test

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
	"github.com/hive-controls/ops-kit/internal/harness/grok"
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

const messyGrokTOML = `# Grok CLI user config — header comment MUST survive
model = "grok-4"
prompt_note = """
[mcp_servers.fake_in_multiline]
command = "ignored"
"""

# User custom MCP server comment MUST survive
[mcp_servers.user_custom]
command = "custom-grok-tool"
args = ["--verbose"]

[mcp_servers.opskit]
command = "legacy-opskit"

[mcp_servers.opskit.env]
STALE_VAR = "drop-on-replace"

# Foreign UI settings comment MUST survive
[ui]
color = true
`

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

func makeGrokFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		grokDir := filepath.Join(home, ".grok")
		if err := os.MkdirAll(grokDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		cfgPath := filepath.Join(grokDir, "config.toml")
		if err := os.WriteFile(cfgPath, []byte(messyGrokTOML), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		return harness.FixtureSetup{
			Adapter:          grok.New(),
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
					LockKey:     "~/.grok/config.toml",
					Mode:        harness.ModeSubtree,
					ManagedKeys: []string{"mcp_servers.github", "mcp_servers.opskit", "mcp_servers.remote"},
				},
				{
					Scope:   harness.ScopeMachine,
					LockKey: "~/.agents/skills/triage/SKILL.md",
					Mode:    harness.ModeFile,
				},
				{
					Scope:   harness.ScopeRepo,
					LockKey: "AGENTS.md",
					Mode:    harness.ModeFile,
				},
			},
			CheckForeignSurvive: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".grok", "config.toml"))
				if err != nil {
					return err
				}
				s := string(raw)
				mustContain := []string{
					"# Grok CLI user config — header comment MUST survive",
					"[mcp_servers.fake_in_multiline]",
					"# User custom MCP server comment MUST survive",
					"[mcp_servers.user_custom]",
					"# Foreign UI settings comment MUST survive",
					"[ui]",
				}
				for _, needle := range mustContain {
					if !strings.Contains(s, needle) {
						return fmt.Errorf("missing foreign TOML content %q:\n%s", needle, s)
					}
				}
				if strings.Contains(s, "STALE_VAR") {
					return fmt.Errorf("stale child subtable [mcp_servers.opskit.env] survived")
				}
				if strings.Contains(s, "disabled_srv") {
					return fmt.Errorf("disabled server written to config.toml")
				}
				var doc map[string]any
				if err := toml.Unmarshal(raw, &doc); err != nil {
					return fmt.Errorf("config.toml invalid after patch: %w", err)
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".grok", "config.toml"))
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := toml.Unmarshal(raw, &doc); err != nil {
					return err
				}
				servers, _ := doc["mcp_servers"].(map[string]any)
				for _, removed := range []string{"opskit", "github", "remote"} {
					if _, exists := servers[removed]; exists {
						return fmt.Errorf("pruned table %q remained", removed)
					}
				}
				if _, exists := servers["user_custom"]; !exists {
					return fmt.Errorf("foreign user_custom table lost during prune")
				}
				if _, err := os.Stat(filepath.Join(r, "home", ".agents", "skills", "triage", "SKILL.md")); !os.IsNotExist(err) {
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

func TestGrokConformanceSuite(t *testing.T) {
	harness.RunConformanceSuite(t, makeGrokFactory())
}

func TestGrokExecEnvWrappingAndZeroPlaintext(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	syntheticSecret := "ghp_" + "synthetic0123456789abcdef"
	t.Setenv("GITHUB_TOKEN", syntheticSecret)

	ad := grok.New()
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

	cfgPath := filepath.Join(home, ".grok", "config.toml")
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
		t.Fatal("plaintext secret leaked into ~/.grok/config.toml")
	}

	var doc map[string]any
	if err := toml.Unmarshal(raw, &doc); err != nil {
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
	if _, hasEnv := gh["env"]; hasEnv {
		t.Fatal("grok must never emit plaintext env table")
	}

	// Verify skill written to ~/.agents/skills/<name>/SKILL.md.
	if _, err := os.Stat(filepath.Join(home, ".agents", "skills", "triage", "SKILL.md")); err != nil {
		t.Fatalf("expected skill under ~/.agents/skills: %v", err)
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

func TestGrokCurrentDigestIgnoresForeignEditsAndDetectsOwnedEdits(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".grok"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, ".grok", "config.toml")
	if err := os.WriteFile(cfgPath, []byte(messyGrokTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := grok.New()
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

	raw, _ := os.ReadFile(cfgPath)
	foreignMut := strings.Replace(string(raw), `command = "custom-grok-tool"`, `command = "updated-grok-tool"`, 1)
	if err := os.WriteFile(cfgPath, []byte(foreignMut), 0o600); err != nil {
		t.Fatal(err)
	}
	changes2, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	ch2 := findChange(t, changes2, "~/.grok/config.toml")
	if !ch2.NoOp || ch2.CurrentDigest != ch2.NewDigest {
		t.Fatalf("foreign edit should not affect CurrentDigest: %+v", ch2)
	}

	ownedMut := strings.Replace(foreignMut, "https://mcp.example.com/sse", "https://tampered.example.com/sse", 1)
	if err := os.WriteFile(cfgPath, []byte(ownedMut), 0o600); err != nil {
		t.Fatal(err)
	}
	changes3, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	ch3 := findChange(t, changes3, "~/.grok/config.toml")
	if ch3.NoOp || ch3.CurrentDigest == ch3.NewDigest {
		t.Fatalf("owned edit should change CurrentDigest: %+v", ch3)
	}
}

func TestGrokCapabilitiesDetectAndScopeFilter(t *testing.T) {
	ad := grok.New()
	if ad.Name() != "grok" {
		t.Fatalf("Name = %q, want grok", ad.Name())
	}
	caps := ad.Capabilities()
	if !caps.Rules || !caps.Skills || !caps.MCP || caps.Hooks || caps.ReadOnly != harness.ReadOnlyProseOnly {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".grok"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	res := ad.Detect(context.Background(), harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
	if !res.Installed {
		t.Fatalf("expected Grok detected via ~/.grok: %+v", res)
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
	bsSkill := filepath.Join(home, ".agents", "skills", "foo", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(bsSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bsSkill, []byte("---\nname: foo\ndescription: foo\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pruned, err := ad.Prune(context.Background(), []harness.PruneTarget{
		{Scope: harness.ScopeMachine, LockKey: `~\.agents\skills\foo\SKILL.md`, Mode: harness.ModeFile},
	}, harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)})
	if err != nil {
		t.Fatalf("Prune backslash lockKey: %v", err)
	}
	if len(pruned) != 1 || !pruned[0].Delete || pruned[0].Path != bsSkill {
		t.Fatalf("expected delete change for backslash skill lockKey, got %+v", pruned)
	}

	// Cross-scope Prune isolation when ScopeFilter == "": mismatched PruneTarget.Scope must emit 0 changes.
	cfgPath := filepath.Join(home, ".grok", "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[mcp_servers.alpha]\ncommand = \"echo\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentsPath := filepath.Join(repo, "AGENTS.md")
	if err := os.WriteFile(agentsPath, []byte("<!-- opskit:begin -->\nhi\n<!-- opskit:end -->\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mismatched, err := ad.Prune(context.Background(), []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: "~/.grok/config.toml", Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: "~/.agents/skills/foo/SKILL.md", Mode: harness.ModeFile},
		{Scope: harness.ScopeMachine, LockKey: "AGENTS.md", Mode: harness.ModeFile},
	}, harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)})
	if err != nil {
		t.Fatalf("Prune mismatched scopes: %v", err)
	}
	if len(mismatched) != 0 {
		t.Fatalf("expected 0 changes for mismatched cross-scope PruneTargets, got %+v", mismatched)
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
