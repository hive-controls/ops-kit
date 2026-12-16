package harness_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

func TestOpenCodeExtractAndStripMCPWithoutClobberingServersContainer(t *testing.T) {
	jsonSurf := harness.MCPSurface{
		Scope:              harness.ScopeRepo,
		LockKey:            "opencode.json",
		Format:             "json",
		SectionPath:        []string{"mcp", "servers"},
		LegacySectionPaths: [][]string{{"mcp"}},
		SkipContainerKeys:  []string{"servers"},
		InspectOnly:        true,
	}

	rawJSON := []byte(`{
  "mcp": {
    "servers": {
      "opskit": { "type": "local", "command": ["opskit", "mcp"] },
      "ctx": { "type": "local", "command": ["npx", "-y", "@example/ctx"], "environment": { "API_KEY": "plain" } }
    }
  }
}
`)
	extracted, err := harness.ExtractMCPSurface(rawJSON, jsonSurf)
	if err != nil {
		t.Fatalf("ExtractMCPSurface(opencode.json): %v", err)
	}
	if len(extracted) != 2 {
		t.Fatalf("extracted %d MCPs, want 2 (must NOT extract 'servers'): %+v", len(extracted), extracted)
	}
	for _, srv := range extracted {
		if srv.Name == "servers" {
			t.Fatalf("extracted container key 'servers' as an MCP server: %+v", extracted)
		}
		if !slices.Equal(srv.SectionPath, []string{"mcp", "servers"}) {
			t.Fatalf("expected SectionPath [mcp servers] on %s, got %v", srv.Name, srv.SectionPath)
		}
	}

	// Stripping "servers" must NOT clobber mcp.servers!
	afterSkip, err := harness.StripMCPSurfaceKeys(rawJSON, jsonSurf, "", []string{"servers"})
	if err != nil {
		t.Fatalf("StripMCPSurfaceKeys('servers'): %v", err)
	}
	if !strings.Contains(string(afterSkip), `"ctx"`) || !strings.Contains(string(afterSkip), `"opskit"`) {
		t.Fatalf("StripMCPSurfaceKeys('servers') clobbered mcp.servers:\n%s", string(afterSkip))
	}

	// Stripping "ctx" removes only mcp.servers.ctx.
	afterCtx, err := harness.StripMCPSurfaceKeys(rawJSON, jsonSurf, "", []string{"ctx"})
	if err != nil {
		t.Fatalf("StripMCPSurfaceKeys('ctx'): %v", err)
	}
	if strings.Contains(string(afterCtx), `"ctx"`) || !strings.Contains(string(afterCtx), `"opskit"`) {
		t.Fatalf("unexpected opencode.json after stripping ctx:\n%s", string(afterCtx))
	}

	// Legacy opencode.jsonc with mcp.<name> AND mcp.servers.<name> plus comments.
	jsoncSurf := harness.MCPSurface{
		Scope:              harness.ScopeRepo,
		LockKey:            "opencode.jsonc",
		Format:             "jsonc",
		SectionPath:        []string{"mcp", "servers"},
		LegacySectionPaths: [][]string{{"mcp"}},
		SkipContainerKeys:  []string{"servers"},
	}
	rawJSONC := []byte(`{
  // Top comment kept
  "mcp": {
    "servers": {
      "opskit": { "type": "local", "command": ["opskit", "mcp"] }
    },
    // Legacy flat entry
    "legacy_srv": { "type": "local", "command": ["legacy-bin"] }
  }
}
`)
	extJSONC, err := harness.ExtractMCPSurface(rawJSONC, jsoncSurf)
	if err != nil {
		t.Fatalf("ExtractMCPSurface(opencode.jsonc): %v", err)
	}
	if len(extJSONC) != 2 {
		t.Fatalf("extracted %d MCPs from jsonc, want 2: %+v", len(extJSONC), extJSONC)
	}
	byName := map[string]harness.ExtractedMCP{}
	for _, e := range extJSONC {
		byName[e.Name] = e
	}
	if _, hasServers := byName["servers"]; hasServers {
		t.Fatalf("extracted container key 'servers' from legacy jsonc: %+v", extJSONC)
	}
	if !slices.Equal(byName["opskit"].SectionPath, []string{"mcp", "servers"}) {
		t.Fatalf("expected opskit SectionPath [mcp servers], got %v", byName["opskit"].SectionPath)
	}
	if !slices.Equal(byName["legacy_srv"].SectionPath, []string{"mcp"}) {
		t.Fatalf("expected legacy_srv SectionPath [mcp], got %v", byName["legacy_srv"].SectionPath)
	}

	strippedJSONC, err := harness.StripMCPSurfaceKeys(rawJSONC, jsoncSurf, "", []string{"legacy_srv"})
	if err != nil {
		t.Fatalf("StripMCPSurfaceKeys(legacy_srv): %v", err)
	}
	s := string(strippedJSONC)
	if strings.Contains(s, `"legacy_srv"`) {
		t.Fatalf("legacy_srv survived strip:\n%s", s)
	}
	if !strings.Contains(s, `"opskit"`) || !strings.Contains(s, "// Top comment kept") {
		t.Fatalf("mcp.servers.opskit or comment lost:\n%s", s)
	}
}

func TestExtractAndStripTOMLHookSurfaces(t *testing.T) {
	codexSurf := harness.HookSurface{
		Scope:       harness.ScopeMachine,
		LockKey:     "~/.codex/config.toml",
		Kind:        "codex_toml",
		InspectOnly: true,
	}
	codexTOML := []byte(`[features]
codex_hooks = true

[[hooks.PreToolUse]]
matcher = "Bash"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "bad-hook.sh"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "keep-hook.sh"
`)
	hooks, err := harness.ExtractHookSurface(codexTOML, codexSurf)
	if err != nil {
		t.Fatalf("ExtractHookSurface(codex_toml): %v", err)
	}
	if len(hooks) != 2 || hooks[0].Command != "bad-hook.sh" || hooks[1].Command != "keep-hook.sh" {
		t.Fatalf("unexpected codex hooks: %+v", hooks)
	}
	patched, err := harness.StripHookEntries(codexTOML, codexSurf, func(g, ev, cmd string) bool {
		return g == "" && ev == "PreToolUse" && cmd == "bad-hook.sh"
	})
	if err != nil {
		t.Fatalf("StripHookEntries(codex_toml): %v", err)
	}
	if strings.Contains(string(patched), "bad-hook.sh") || !strings.Contains(string(patched), "keep-hook.sh") || !strings.Contains(string(patched), "codex_hooks = true") {
		t.Fatalf("unexpected codex TOML after strip:\n%s", string(patched))
	}

	kimiSurf := harness.HookSurface{
		Scope:       harness.ScopeRepo,
		LockKey:     ".kimi-code/config.toml",
		Kind:        "kimi_toml",
		InspectOnly: true,
	}
	kimiTOML := []byte(`[[hooks]]
event = "Stop"
command = "bad-kimi.sh"

[[hooks]]
event = "Stop"
command = "good-kimi.sh"
`)
	kHooks, err := harness.ExtractHookSurface(kimiTOML, kimiSurf)
	if err != nil {
		t.Fatalf("ExtractHookSurface(kimi_toml): %v", err)
	}
	if len(kHooks) != 2 {
		t.Fatalf("unexpected kimi hooks: %+v", kHooks)
	}
	kPatched, err := harness.StripHookEntries(kimiTOML, kimiSurf, func(g, ev, cmd string) bool {
		return g == "" && ev == "Stop" && cmd == "bad-kimi.sh"
	})
	if err != nil {
		t.Fatalf("StripHookEntries(kimi_toml): %v", err)
	}
	if strings.Contains(string(kPatched), "bad-kimi.sh") || !strings.Contains(string(kPatched), "good-kimi.sh") {
		t.Fatalf("unexpected kimi TOML after strip:\n%s", string(kPatched))
	}
}

func TestMatchesChangeRejectsInspectOnlySurfaces(t *testing.T) {
	surfs := harness.HarnessSurfaces{
		Hooks: []harness.HookSurface{
			{Scope: harness.ScopeRepo, Path: "/repo/.claude/settings.json", LockKey: ".claude/settings.json"},
			{Scope: harness.ScopeRepo, Path: "/repo/.claude/settings.local.json", LockKey: ".claude/settings.local.json", InspectOnly: true},
		},
		MCPs: []harness.MCPSurface{
			{Scope: harness.ScopeRepo, Path: "/repo/opencode.jsonc", LockKey: "opencode.jsonc"},
			{Scope: harness.ScopeRepo, Path: "/repo/opencode.json", LockKey: "opencode.json", InspectOnly: true},
		},
		Skills: []harness.SkillSurface{
			{Scope: harness.ScopeRepo, Dir: "/repo/.agents/skills", LockPrefix: ".agents/skills/"},
			{Scope: harness.ScopeRepo, Dir: "/repo/.kimi-code/skills", LockPrefix: ".kimi-code/skills/", InspectOnly: true},
		},
	}

	if !surfs.MatchesChange(harness.PlannedChange{Scope: harness.ScopeRepo, Path: "/repo/.claude/settings.json", LockKey: ".claude/settings.json"}) {
		t.Fatal("expected writable hook surface to match")
	}
	if surfs.MatchesChange(harness.PlannedChange{Scope: harness.ScopeRepo, Path: "/repo/.claude/settings.local.json", LockKey: ".claude/settings.local.json"}) {
		t.Fatal("expected InspectOnly hook surface to be rejected by MatchesChange")
	}
	if !surfs.MatchesChange(harness.PlannedChange{Scope: harness.ScopeRepo, Path: "/repo/opencode.jsonc", LockKey: "opencode.jsonc"}) {
		t.Fatal("expected writable MCP surface to match")
	}
	if surfs.MatchesChange(harness.PlannedChange{Scope: harness.ScopeRepo, Path: "/repo/opencode.json", LockKey: "opencode.json"}) {
		t.Fatal("expected InspectOnly MCP surface to be rejected by MatchesChange")
	}
	if !surfs.MatchesChange(harness.PlannedChange{Scope: harness.ScopeRepo, Path: "/repo/.agents/skills/foo/SKILL.md", LockKey: ".agents/skills/foo/SKILL.md"}) {
		t.Fatal("expected writable skill surface to match")
	}
	if surfs.MatchesChange(harness.PlannedChange{Scope: harness.ScopeRepo, Path: "/repo/.kimi-code/skills/foo/SKILL.md", LockKey: ".kimi-code/skills/foo/SKILL.md"}) {
		t.Fatal("expected InspectOnly skill surface to be rejected by MatchesChange")
	}
}

type stubSkillAdapter struct {
	name     string
	surfaces harness.HarnessSurfaces
}

func (s stubSkillAdapter) Name() string { return s.name }
func (s stubSkillAdapter) Detect(context.Context, harness.Target) harness.DetectResult {
	return harness.DetectResult{}
}
func (s stubSkillAdapter) Capabilities() harness.Capabilities { return harness.Capabilities{} }
func (s stubSkillAdapter) Surfaces(target harness.Target) harness.HarnessSurfaces {
	if strings.TrimSpace(target.RepoRoot) == "" {
		return harness.HarnessSurfaces{}
	}
	return s.surfaces
}
func (s stubSkillAdapter) Plan(context.Context, harness.IRBundle, harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}
func (s stubSkillAdapter) Apply(context.Context, harness.PlannedChange) error { return nil }
func (s stubSkillAdapter) Prune(context.Context, []harness.PruneTarget, harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}

func TestRepoSkillLockPrefixes(t *testing.T) {
	adapters := []harness.HarnessAdapter{
		nil,
		stubSkillAdapter{
			name: "claude",
			surfaces: harness.HarnessSurfaces{
				Skills: []harness.SkillSurface{
					{Scope: harness.ScopeRepo, Dir: "/repo/.claude/skills", LockPrefix: ".claude/skills/"},
					{Scope: harness.ScopeMachine, Dir: "/home/example/.claude/skills", LockPrefix: "~/.claude/skills/"},
				},
			},
		},
		stubSkillAdapter{
			name: "kimi",
			surfaces: harness.HarnessSurfaces{
				Skills: []harness.SkillSurface{
					{Scope: harness.ScopeRepo, Dir: "/repo/.agents/skills", LockPrefix: ".agents/skills/"},
					{Scope: harness.ScopeRepo, Dir: "/repo/.kimi-code/skills", LockPrefix: ".kimi-code/skills/", InspectOnly: true},
				},
			},
		},
		stubSkillAdapter{
			name: "antigravity",
			surfaces: harness.HarnessSurfaces{
				Skills: []harness.SkillSurface{
					{Scope: harness.ScopeRepo, Dir: "/repo/.agents/skills", LockPrefix: ".agents/skills"},
				},
			},
		},
		stubSkillAdapter{
			name: "opencode",
			surfaces: harness.HarnessSurfaces{
				Skills: []harness.SkillSurface{
					{Scope: harness.ScopeRepo, Dir: "/repo/.opencode/skills", LockPrefix: `.opencode\skills\`},
				},
			},
		},
	}

	got := harness.RepoSkillLockPrefixes(adapters)
	want := []string{".agents/skills/", ".claude/skills/", ".opencode/skills/"}
	if !slices.Equal(got, want) {
		t.Fatalf("RepoSkillLockPrefixes() = %v, want %v", got, want)
	}
}
