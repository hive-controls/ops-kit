package kimi_test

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

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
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

const messyKimiJSON = `{
  "foreignPreference": "enabled",
  "largeUserId": 9007199254740993,
  "mcpServers": {
    "user_tool": {
      "command": "python3",
      "args": ["-m", "user_mcp"]
    },
    "opskit": {
      "command": "legacy-opskit"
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

func makeKimiFactory() harness.AdapterFactory {
	return func(root string) (harness.FixtureSetup, error) {
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		kimiDir := filepath.Join(home, ".kimi-code")
		if err := os.MkdirAll(kimiDir, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			return harness.FixtureSetup{}, err
		}
		cfgPath := filepath.Join(kimiDir, "mcp.json")
		if err := os.WriteFile(cfgPath, []byte(messyKimiJSON), 0o600); err != nil {
			return harness.FixtureSetup{}, err
		}

		return harness.FixtureSetup{
			Adapter:          kimi.New(),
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
					LockKey:     "~/.kimi-code/mcp.json",
					Mode:        harness.ModeSubtree,
					ManagedKeys: []string{"github", "opskit", "remote"},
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
				raw, err := os.ReadFile(filepath.Join(r, "home", ".kimi-code", "mcp.json"))
				if err != nil {
					return err
				}
				s := string(raw)
				if !strings.Contains(s, `"foreignPreference": "enabled"`) || !strings.Contains(s, `9007199254740993`) || !strings.Contains(s, `"user_tool"`) {
					return fmt.Errorf("foreign JSON keys or int64 precision lost:\n%s", s)
				}
				if strings.Contains(s, "disabled_srv") {
					return fmt.Errorf("disabled server written to mcp.json")
				}
				return nil
			},
			CheckPrunedClean: func(r string) error {
				raw, err := os.ReadFile(filepath.Join(r, "home", ".kimi-code", "mcp.json"))
				if err != nil {
					return err
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					return err
				}
				servers := doc["mcpServers"].(map[string]any)
				for _, removed := range []string{"opskit", "github", "remote"} {
					if _, exists := servers[removed]; exists {
						return fmt.Errorf("pruned key %q remained in mcpServers", removed)
					}
				}
				if _, exists := servers["user_tool"]; !exists {
					return fmt.Errorf("foreign user_tool lost during prune")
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

func TestKimiConformanceSuite(t *testing.T) {
	harness.RunConformanceSuite(t, makeKimiFactory())
}

func TestKimiExecEnvWrappingAndZeroPlaintext(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	syntheticSecret := "ghp_" + "synthetic0123456789abcdef"
	t.Setenv("GITHUB_TOKEN", syntheticSecret)

	ad := kimi.New()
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

	cfgPath := filepath.Join(home, ".kimi-code", "mcp.json")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mcp.json perm = %o, want 0600", info.Mode().Perm())
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), syntheticSecret) {
		t.Fatal("plaintext secret leaked into ~/.kimi-code/mcp.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcpServers"].(map[string]any)
	gh := servers["github"].(map[string]any)
	if gh["command"] != "opskit" {
		t.Fatalf("github command = %v, want opskit", gh["command"])
	}
	wantArgs := []string{"exec-env", "--secret", "GITHUB_TOKEN", "--secret", "Z_KEY", "--", "npx", "-y", "@modelcontextprotocol/server-github"}
	if !slices.Equal(toStringSlice(gh["args"]), wantArgs) {
		t.Fatalf("github args = %v, want %v", gh["args"], wantArgs)
	}
	if _, hasEnv := gh["env"]; hasEnv {
		t.Fatal("kimi must never emit plaintext env map")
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

func TestKimiCurrentDigestIgnoresForeignEditsAndDetectsOwnedEdits(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".kimi-code"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, ".kimi-code", "mcp.json")
	if err := os.WriteFile(cfgPath, []byte(messyKimiJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ad := kimi.New()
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
	foreignMut := strings.Replace(string(raw), `"enabled"`, `"custom-changed"`, 1)
	if err := os.WriteFile(cfgPath, []byte(foreignMut), 0o600); err != nil {
		t.Fatal(err)
	}
	changes2, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	ch2 := findChange(t, changes2, "~/.kimi-code/mcp.json")
	if !ch2.NoOp || ch2.CurrentDigest != ch2.NewDigest {
		t.Fatalf("foreign edit should not change CurrentDigest: %+v", ch2)
	}

	ownedMut := strings.Replace(foreignMut, `"https://mcp.example.com/sse"`, `"https://tampered.example.com/sse"`, 1)
	if err := os.WriteFile(cfgPath, []byte(ownedMut), 0o600); err != nil {
		t.Fatal(err)
	}
	changes3, err := ad.Plan(context.Background(), bundle, target)
	if err != nil {
		t.Fatal(err)
	}
	ch3 := findChange(t, changes3, "~/.kimi-code/mcp.json")
	if ch3.NoOp || ch3.CurrentDigest == ch3.NewDigest {
		t.Fatalf("owned edit should change CurrentDigest: %+v", ch3)
	}
}

func TestKimiCapabilitiesDetectAndScopeFilter(t *testing.T) {
	ad := kimi.New()
	if ad.Name() != "kimi" {
		t.Fatalf("Name = %q, want kimi", ad.Name())
	}
	caps := ad.Capabilities()
	if !caps.Rules || !caps.Skills || !caps.MCP || caps.Hooks || caps.ReadOnly != harness.ReadOnlyProseOnly {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".kimi-code"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	res := ad.Detect(context.Background(), harness.Target{HomeDir: home, Paths: isolatedResolver(home)})
	if !res.Installed {
		t.Fatalf("expected Kimi detected via ~/.kimi-code: %+v", res)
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

func TestKimiRepoSkillsAndRepoMCPsPlanApplyAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".kimi-code"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoMCP := filepath.Join(repo, ".kimi-code", "mcp.json")
	if err := os.WriteFile(repoMCP, []byte("{\"mcpServers\": {\"foreign_kimi\": {\"command\": \"fk\"}}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad := kimi.New()
	target := harness.Target{
		RepoRoot:    repo,
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeRepo,
	}
	bundle := harness.IRBundle{
		RepoSkills: []harness.SkillDoc{
			{Name: "repo-kimi", Description: "Repo kimi skill", Content: "---\nname: repo-kimi\ndescription: Repo kimi skill\n---\n# Kimi Repo\n"},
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
	raw, _ := os.ReadFile(repoMCP)
	if !strings.Contains(string(raw), "foreign_kimi") || !strings.Contains(string(raw), "kit_repo_mcp") {
		t.Fatalf("unexpected repo .kimi-code/mcp.json:\n%s", string(raw))
	}
	skillPath := filepath.Join(repo, ".agents", "skills", "repo-kimi", "SKILL.md")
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
		{Scope: harness.ScopeRepo, LockKey: ".kimi-code/mcp.json", Mode: harness.ModeSubtree, ManagedKeys: []string{"kit_repo_mcp"}},
		{Scope: harness.ScopeRepo, LockKey: ".agents/skills/repo-kimi/SKILL.md", Mode: harness.ModeFile},
	}, target)
	if err != nil || len(pruneCh) != 2 {
		t.Fatalf("Prune failed: len=%d err=%v", len(pruneCh), err)
	}
	for _, ch := range pruneCh {
		if err := ad.Apply(ctx, ch); err != nil {
			t.Fatalf("Apply prune: %v", err)
		}
	}
	pruned, _ := os.ReadFile(repoMCP)
	if !strings.Contains(string(pruned), "foreign_kimi") || strings.Contains(string(pruned), "kit_repo_mcp") {
		t.Fatalf("unexpected repo .kimi-code/mcp.json after prune:\n%s", string(pruned))
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("expected repo skill pruned, err=%v", err)
	}

	backSkill := filepath.Join(repo, ".agents", "skills", "back-kimi", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(backSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backSkill, []byte("---\nname: back-kimi\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prune2, err := ad.Prune(ctx, []harness.PruneTarget{
		{Scope: harness.ScopeRepo, LockKey: `.agents\skills\back-kimi\SKILL.md`, Mode: harness.ModeFile},
		{Scope: harness.ScopeRepo, LockKey: `.agents/skills/keep/README.md`, Mode: harness.ModeFile},
	}, target)
	if err != nil || len(prune2) != 1 || prune2[0].Path != backSkill {
		t.Fatalf("unexpected strict prune result: len=%d err=%v changes=%+v", len(prune2), err, prune2)
	}
}

func TestKimiInspectOnlyHookAndSkillSurfaces(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	ad := kimi.New()
	if ad.Capabilities().Hooks {
		t.Fatal("kimi Capabilities().Hooks must remain false")
	}

	surfs := ad.Surfaces(harness.Target{RepoRoot: repo, HomeDir: home, Paths: isolatedResolver(home)})
	wantHooks := map[string]bool{
		".kimi-code/config.toml":   false,
		"~/.kimi-code/config.toml": false,
		".kimi/config.toml":        false,
		"~/.kimi/config.toml":      false,
	}
	for _, hs := range surfs.Hooks {
		if !hs.InspectOnly || hs.Kind != "kimi_toml" {
			t.Fatalf("unexpected kimi hook surface: %+v", hs)
		}
		wantHooks[hs.LockKey] = true
	}
	for k, seen := range wantHooks {
		if !seen {
			t.Fatalf("missing kimi InspectOnly hook surface %s", k)
		}
	}

	wantSkills := map[string]bool{
		".agents/skills/":      false,
		"~/.agents/skills/":    false,
		".kimi-code/skills/":   true,
		".kimi/skills/":        true,
		"~/.kimi-code/skills/": true,
		"~/.kimi/skills/":      true,
	}
	seenSkills := map[string]bool{}
	for _, ss := range surfs.Skills {
		wantInspect, ok := wantSkills[ss.LockPrefix]
		if !ok {
			t.Fatalf("unexpected kimi skill surface: %+v", ss)
		}
		if ss.InspectOnly != wantInspect {
			t.Fatalf("kimi skill surface %s InspectOnly=%v, want %v", ss.LockPrefix, ss.InspectOnly, wantInspect)
		}
		seenSkills[ss.LockPrefix] = true
	}
	for k := range wantSkills {
		if !seenSkills[k] {
			t.Fatalf("missing kimi skill surface %s", k)
		}
	}
}
