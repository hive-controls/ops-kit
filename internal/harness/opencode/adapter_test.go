package opencode_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/tailscale/hujson"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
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

const messyOpenCodeJSONC = `{
  // User theme preference comment MUST survive
  "theme": "catppuccin",
  /* Multi-line block comment for provider config */
  "provider": {
    "anthropic": {
      "models": ["claude-sonnet-4"]
    }
  },
  "mcp": {
    // OpenCode v2.3.0 servers block
    "servers": {
      // User custom MCP server comment MUST survive
      "user-local": {
        "type": "local",
        "command": ["python3", "-m", "my_mcp"]
      },
      "opskit": {
        "type": "local",
        "command": ["legacy-opskit"]
      }
    }
  }
}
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

func makeOpenCodeFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		cfgDir := filepath.Join(home, ".config", "opencode")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		cfgPath := filepath.Join(cfgDir, "opencode.jsonc")
		if err := os.WriteFile(cfgPath, []byte(messyOpenCodeJSONC), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		return harness.FixtureSetup{
			Adapter:          opencode.New(),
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
					LockKey:     "~/.config/opencode/opencode.jsonc",
					Mode:        harness.ModeSubtree,
					ManagedKeys: []string{"github", "opskit", "remote"},
				},
				{
					Scope:   harness.ScopeMachine,
					LockKey: "~/.config/opencode/skills/triage/SKILL.md",
					Mode:    harness.ModeFile,
				},
				{
					Scope:   harness.ScopeRepo,
					LockKey: "AGENTS.md",
					Mode:    harness.ModeFile,
				},
			},
			CheckForeignSurvive: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".config", "opencode", "opencode.jsonc"))
				if err != nil {
					return err
				}
				s := string(raw)
				mustContain := []string{
					"// User theme preference comment MUST survive",
					"/* Multi-line block comment for provider config */",
					"// OpenCode v2.3.0 servers block",
					"// User custom MCP server comment MUST survive",
					`"user-local"`,
					`"catppuccin"`,
				}
				for _, needle := range mustContain {
					if !strings.Contains(s, needle) {
						return fmt.Errorf("foreign JSONC content/comment lost: %q\n%s", needle, s)
					}
				}
				if strings.Contains(s, "disabled_srv") {
					return fmt.Errorf("disabled server written to opencode.jsonc")
				}
				std, err := hujson.Standardize(raw)
				if err != nil {
					return fmt.Errorf("invalid JSONC after patch: %w", err)
				}
				var doc map[string]any
				if err := json.Unmarshal(std, &doc); err != nil {
					return err
				}
				mcpObj := doc["mcp"].(map[string]any)
				for _, flatName := range []string{"opskit", "github", "remote"} {
					if _, flatExists := mcpObj[flatName]; flatExists {
						return fmt.Errorf("forbidden flat mcp.%s key emitted", flatName)
					}
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".config", "opencode", "opencode.jsonc"))
				if err != nil {
					return err
				}
				std, err := hujson.Standardize(raw)
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := json.Unmarshal(std, &doc); err != nil {
					return err
				}
				servers := doc["mcp"].(map[string]any)["servers"].(map[string]any)
				for _, removed := range []string{"opskit", "github", "remote"} {
					if _, exists := servers[removed]; exists {
						return fmt.Errorf("pruned key %q remained in mcp.servers", removed)
					}
				}
				if _, exists := servers["user-local"]; !exists {
					return fmt.Errorf("foreign user-local server lost during prune")
				}
				if _, err := os.Stat(filepath.Join(r, "home", ".config", "opencode", "skills", "triage", "SKILL.md")); !os.IsNotExist(err) {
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

func TestOpenCodeConformanceSuite(t *testing.T) {
	harness.RunConformanceSuite(t, makeOpenCodeFactory())
}

func TestOpenCodeV230SchemaAndExecEnvWrapping(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	syntheticSecret := "ghp_" + "synthetic0123456789abcdef"
	t.Setenv("GITHUB_TOKEN", syntheticSecret)

	ad := opencode.New()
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

	cfgPath := filepath.Join(home, ".config", "opencode", "opencode.jsonc")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("opencode.jsonc perm = %o, want 0600", info.Mode().Perm())
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), syntheticSecret) {
		t.Fatal("plaintext secret leaked into opencode.jsonc")
	}
	if strings.Contains(string(raw), `"env"`) {
		t.Fatal("opencode.jsonc must never emit an env field")
	}

	std, err := hujson.Standardize(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(std, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcp"].(map[string]any)["servers"].(map[string]any)

	// Plain stdio server: {"type": "local", "command": ["opskit", "mcp"]}
	op := servers["opskit"].(map[string]any)
	if op["type"] != "local" {
		t.Fatalf("opskit type = %v, want local", op["type"])
	}
	if !slices.Equal(toStringSlice(op["command"]), []string{"opskit", "mcp"}) {
		t.Fatalf("opskit command = %v", op["command"])
	}

	// Secret-bearing stdio server wrapped with sorted keys.
	gh := servers["github"].(map[string]any)
	if gh["type"] != "local" {
		t.Fatalf("github type = %v, want local", gh["type"])
	}
	wantGH := []string{"opskit", "exec-env", "--secret", "GITHUB_TOKEN", "--secret", "Z_KEY", "--", "npx", "-y", "@modelcontextprotocol/server-github"}
	if !slices.Equal(toStringSlice(gh["command"]), wantGH) {
		t.Fatalf("github command = %v, want %v", gh["command"], wantGH)
	}

	// Remote server: {"type": "remote", "url": "..."}
	rem := servers["remote"].(map[string]any)
	if rem["type"] != "remote" || rem["url"] != "https://mcp.example.com/sse" {
		t.Fatalf("unexpected remote server: %+v", rem)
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

func TestOpenCodeCurrentDigestIgnoresForeignEditsAndDetectsOwnedEdits(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "opencode.jsonc")
	if err := os.WriteFile(cfgPath, []byte(messyOpenCodeJSONC), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := opencode.New()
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

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	foreignMut := strings.Replace(string(raw), `"catppuccin"`, `"nord"`, 1)
	if err := os.WriteFile(cfgPath, []byte(foreignMut), 0o600); err != nil {
		t.Fatal(err)
	}

	changes2, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	ch2 := findChange(t, changes2, "~/.config/opencode/opencode.jsonc")
	if !ch2.NoOp || ch2.CurrentDigest != ch2.NewDigest {
		t.Fatalf("foreign edit should not affect CurrentDigest: NoOp=%v cur=%s new=%s", ch2.NoOp, ch2.CurrentDigest, ch2.NewDigest)
	}

	ownedMut := strings.Replace(foreignMut, `"https://mcp.example.com/sse"`, `"https://tampered.example.com/sse"`, 1)
	if err := os.WriteFile(cfgPath, []byte(ownedMut), 0o600); err != nil {
		t.Fatal(err)
	}

	changes3, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	ch3 := findChange(t, changes3, "~/.config/opencode/opencode.jsonc")
	if ch3.NoOp || ch3.CurrentDigest == ch3.NewDigest {
		t.Fatalf("owned edit should change CurrentDigest: NoOp=%v cur=%s new=%s", ch3.NoOp, ch3.CurrentDigest, ch3.NewDigest)
	}
}

func TestOpenCodeCapabilitiesDetectAndScopeFilter(t *testing.T) {
	ad := opencode.New()
	if ad.Name() != "opencode" {
		t.Fatalf("Name = %q, want opencode", ad.Name())
	}
	caps := ad.Capabilities()
	if !caps.Rules || !caps.Skills || !caps.MCP || caps.Hooks || caps.ReadOnly != harness.ReadOnlyProseOnly {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgPath := filepath.Join(home, ".config", "opencode", "opencode.jsonc")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	res := ad.Detect(context.Background(), harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
	if !res.Installed || res.ConfigPath != cfgPath {
		t.Fatalf("unexpected Detect: %+v", res)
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

func TestOpenCodeRepoSkillsAndRepoMCPsPlanApplyAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	repoJSONC := filepath.Join(repo, "opencode.jsonc")
	if err := os.WriteFile(repoJSONC, []byte("{\n  // keep repo jsonc comment\n  \"mcp\": {\"servers\": {\"foreign_srv\": {\"type\": \"local\", \"command\": [\"f\"]}}}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := opencode.New()
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	bundle := harness.IRBundle{
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-oc", Description: "Repo opencode skill", Content: "---\nname: repo-oc\ndescription: Repo opencode skill\n---\n# OC Repo\n"},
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
	raw, _ := os.ReadFile(repoJSONC)
	if !strings.Contains(string(raw), "// keep repo jsonc comment") || !strings.Contains(string(raw), "foreign_srv") || !strings.Contains(string(raw), "kit_repo_mcp") {
		t.Fatalf("unexpected repo opencode.jsonc:\n%s", string(raw))
	}
	skillPath := filepath.Join(repo, ".opencode", "skills", "repo-oc", "SKILL.md")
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
		{Scope: harness.ScopeRepo, LockKey: "opencode.jsonc", Mode: harness.ModeSubtree, ManagedKeys: []string{"kit_repo_mcp"}},
		{Scope: harness.ScopeRepo, LockKey: ".opencode/skills/repo-oc/SKILL.md", Mode: harness.ModeFile},
	}, target)
	if err != nil || len(pruneCh) != 2 {
		t.Fatalf("Prune failed: len=%d err=%v", len(pruneCh), err)
	}
	for _, ch := range pruneCh {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply prune: %v", err)
		}
	}
	pruned, _ := os.ReadFile(repoJSONC)
	if !strings.Contains(string(pruned), "// keep repo jsonc comment") || !strings.Contains(string(pruned), "foreign_srv") || strings.Contains(string(pruned), "kit_repo_mcp") {
		t.Fatalf("unexpected repo opencode.jsonc after prune:\n%s", string(pruned))
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("expected repo skill pruned, err=%v", err)
	}

	backSkill := filepath.Join(repo, ".opencode", "skills", "back-oc", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(backSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backSkill, []byte("---\nname: back-oc\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prune2, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: `.opencode\skills\back-oc\SKILL.md`, Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: `.opencode/skills/keep/README.md`, Mode: harness.ModeFile},
	}, target)
	if err != nil || len(prune2) != 1 || prune2[0].Path != backSkill {
		t.Fatalf("unexpected strict prune result: len=%d err=%v changes=%+v", len(prune2), err, prune2)
	}
}

func TestOpenCodeInspectOnlyAndLegacyMCPSurfaces(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	ad := opencode.New()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)}
	surfs := ad.Surfaces(target)

	want := map[string]struct {
		format      string
		inspectOnly bool
	}{
		"opencode.jsonc":                    {format: "jsonc", inspectOnly: false},
		"~/.config/opencode/opencode.jsonc": {format: "jsonc", inspectOnly: false},
		"opencode.json":                     {format: "json", inspectOnly: true},
		"~/.config/opencode/opencode.json":  {format: "json", inspectOnly: true},
	}
	seen := map[string]bool{}
	for _, ms := range surfs.MCPs {
		spec, ok := want[ms.LockKey]
		if !ok {
			t.Fatalf("unexpected OpenCode MCP surface: %+v", ms)
		}
		if ms.Format != spec.format || ms.InspectOnly != spec.inspectOnly {
			t.Fatalf("OpenCode MCP surface %s mismatch: %+v", ms.LockKey, ms)
		}
		if len(ms.LegacySectionPaths) != 1 || len(ms.LegacySectionPaths[0]) != 1 || ms.LegacySectionPaths[0][0] != "mcp" {
			t.Fatalf("OpenCode MCP surface %s missing LegacySectionPaths [mcp]: %+v", ms.LockKey, ms)
		}
		if len(ms.SkipContainerKeys) != 1 || ms.SkipContainerKeys[0] != "servers" {
			t.Fatalf("OpenCode MCP surface %s missing SkipContainerKeys [servers]: %+v", ms.LockKey, ms)
		}
		seen[ms.LockKey] = true
	}
	for k := range want {
		if !seen[k] {
			t.Fatalf("missing OpenCode MCP surface %s", k)
		}
	}

	// Plan must write only opencode.jsonc, never opencode.json.
	changes, err := ad.Plan(context.Background(), sampleBundle(), target)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, ch := range changes {
		if strings.HasSuffix(ch.LockKey, "opencode.json") {
			t.Fatalf("Plan must never write InspectOnly opencode.json: %+v", ch)
		}
	}
}
