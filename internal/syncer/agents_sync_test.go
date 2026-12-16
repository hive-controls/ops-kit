package syncer_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

func TestAgentsEndToEndAllNineAdaptersAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	ovDir := filepath.Join(root, "overlay")

	for _, d := range []string{
		home,
		gitInfoDir(t, repo),
		filepath.Join(repo, ".opskit", "local-agents"),
		cfgDir,
		dataDir,
		filepath.Join(ovDir, "agents"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Overlay global agent (machine scope).
	ovAgent := "---\nname: fleet-reviewer\ndescription: Machine-scoped overlay reviewer.\nmode: subagent\nread_only: true\ntools:\n  - read\n  - search\nmodel_tier: medium\n---\n\n# Fleet Reviewer\n\nReview changes read-only.\n"
	if err := os.WriteFile(filepath.Join(ovDir, "agents", "fleet-reviewer.md"), []byte(ovAgent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Repo-local authored agent.
	localAgent := "---\nname: local-checker\ndescription: Repo-local helper with edit access.\nmode: subagent\nread_only: false\n---\n\n# Local Checker\n\nCheck repo invariants.\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit", "local-agents", "local-checker.md"), []byte(localAgent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Enable all 9 adapters + overlay in profile.yaml.
	profileYAML := "version: 1\nharnesses:\n" +
		"  antigravity: { enabled: true }\n" +
		"  claude: { enabled: true }\n" +
		"  codex: { enabled: true }\n" +
		"  gemini: { enabled: true }\n" +
		"  grok: { enabled: true }\n" +
		"  hermes: { enabled: true }\n" +
		"  kimi: { enabled: true }\n" +
		"  opencode: { enabled: true }\n" +
		"  t3: { enabled: true }\n" +
		"overlays:\n" +
		"  - name: test-ov\n" +
		"    path: " + filepath.ToSlash(ovDir) + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Enable design-review pack in .opskit.yaml with projection: local + public_repo: true.
	opskitYAML := "version: 1\nprofile: standard\npublic_repo: true\nprojection: local\npacks:\n  - design-review\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-seed a foreign hand-authored agent in .codex/agents/ that must survive sync and prune.
	foreignCodexPath := filepath.Join(repo, ".codex", "agents", "user-custom.toml")
	if err := os.MkdirAll(filepath.Dir(foreignCodexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreignCodexPath, []byte("name = \"user-custom\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolver := paths.Resolver{
		GOOS:    "linux",
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}

	adapters := []harness.HarnessAdapter{
		antigravity.New(),
		claude.New(),
		codex.New(),
		gemini.New(),
		grok.New(),
		hermes.New(),
		kimi.New(),
		opencode.New(),
		t3.New(),
	}
	engine := syncer.NewEngine(adapters, resolver, syncer.NewFileLedgerStore())

	res1, err := engine.Apply(ctx, syncer.Options{RepoRoot: repo, HomeDir: home})
	if err != nil {
		t.Fatalf("Apply 1: %v", err)
	}
	if res1.Applied == 0 {
		t.Fatalf("expected non-zero applied changes, got %+v", res1)
	}

	// 1. Verify Claude repo read-only agent format.
	claudeAuditor, err := os.ReadFile(filepath.Join(repo, ".claude", "agents", "design-auditor.md"))
	if err != nil {
		t.Fatalf("read claude design-auditor: %v", err)
	}
	sClaude := string(claudeAuditor)
	if !strings.Contains(sClaude, "disallowedTools:") || !strings.Contains(sClaude, "- Write") || !strings.Contains(sClaude, "effort: high") || !strings.Contains(sClaude, "maxTurns: 25") {
		t.Fatalf("unexpected claude design-auditor:\n%s", sClaude)
	}

	// 2. Verify Codex repo read-only agent TOML validity.
	codexAuditor, err := os.ReadFile(filepath.Join(repo, ".codex", "agents", "design-auditor.toml"))
	if err != nil {
		t.Fatalf("read codex design-auditor: %v", err)
	}
	var parsedCodex map[string]any
	if err := toml.Unmarshal(codexAuditor, &parsedCodex); err != nil {
		t.Fatalf("parse codex TOML: %v\n%s", err, string(codexAuditor))
	}
	if parsedCodex["sandbox_mode"] != "read-only" || parsedCodex["model_reasoning_effort"] != "high" || parsedCodex["name"] != "design-auditor" {
		t.Fatalf("unexpected codex TOML fields: %+v", parsedCodex)
	}

	// 3. Verify Gemini repo agent.
	geminiAuditor, err := os.ReadFile(filepath.Join(repo, ".gemini", "agents", "design-auditor.md"))
	if err != nil {
		t.Fatalf("read gemini design-auditor: %v", err)
	}
	if !strings.Contains(string(geminiAuditor), "kind: local") || !strings.Contains(string(geminiAuditor), "- read_file") {
		t.Fatalf("unexpected gemini design-auditor:\n%s", string(geminiAuditor))
	}

	// 4. Verify OpenCode repo agent permission deny map.
	ocAuditor, err := os.ReadFile(filepath.Join(repo, ".opencode", "agents", "design-auditor.md"))
	if err != nil {
		t.Fatalf("read opencode design-auditor: %v", err)
	}
	if !strings.Contains(string(ocAuditor), "edit: deny") || !strings.Contains(string(ocAuditor), "bash: deny") {
		t.Fatalf("unexpected opencode design-auditor:\n%s", string(ocAuditor))
	}

	// 5. Verify Kimi repo agent.
	kimiAuditor, err := os.ReadFile(filepath.Join(repo, ".agents", "agents", "design-auditor.md"))
	if err != nil {
		t.Fatalf("read kimi design-auditor: %v", err)
	}
	if !strings.Contains(string(kimiAuditor), "- read_file") || !strings.Contains(string(kimiAuditor), "- search_code") {
		t.Fatalf("unexpected kimi design-auditor:\n%s", string(kimiAuditor))
	}

	// 6. Verify Antigravity repo & machine plugin bundles (distinct plugin names + explicit tools).
	repoManifestRaw, err := os.ReadFile(filepath.Join(repo, ".agents", "plugins", "opskit-agents", "plugin.json"))
	if err != nil {
		t.Fatalf("read antigravity repo plugin.json: %v", err)
	}
	var repoManifest map[string]any
	if err := json.Unmarshal(repoManifestRaw, &repoManifest); err != nil {
		t.Fatalf("parse repo plugin.json: %v", err)
	}
	machineManifestRaw, err := os.ReadFile(filepath.Join(home, ".gemini", "config", "plugins", "opskit-agents", "plugin.json"))
	if err != nil {
		t.Fatalf("read antigravity machine plugin.json: %v", err)
	}
	var machineManifest map[string]any
	if err := json.Unmarshal(machineManifestRaw, &machineManifest); err != nil {
		t.Fatalf("parse machine plugin.json: %v", err)
	}
	if repoManifest["name"] == machineManifest["name"] {
		t.Fatalf("antigravity repo and machine plugin.json names must differ to avoid global namespace collision: %q", repoManifest["name"])
	}
	agyLocalChecker, err := os.ReadFile(filepath.Join(repo, ".agents", "plugins", "opskit-agents", "agents", "local-checker.md"))
	if err != nil {
		t.Fatalf("read antigravity local-checker: %v", err)
	}
	if !strings.Contains(string(agyLocalChecker), "- run_command") || !strings.Contains(string(agyLocalChecker), "subagent: true") || !strings.Contains(string(agyLocalChecker), "mainAgent: false") {
		t.Fatalf("expected explicit full tools on antigravity non-read_only agent:\n%s", string(agyLocalChecker))
	}
	agyAuditor, err := os.ReadFile(filepath.Join(repo, ".agents", "plugins", "opskit-agents", "agents", "design-auditor.md"))
	if err != nil {
		t.Fatalf("read antigravity design-auditor: %v", err)
	}
	if !strings.Contains(string(agyAuditor), "- read_file") || strings.Contains(string(agyAuditor), "edit_file") {
		t.Fatalf("expected read-only tools on antigravity design-auditor:\n%s", string(agyAuditor))
	}

	// 7. Verify Hermes and Grok progressive-disclosure SKILL.md fallback (and zero SOUL.md bloat!).
	hermesFallback, err := os.ReadFile(filepath.Join(home, ".hermes", "skills", "agent-fleet-reviewer", "SKILL.md"))
	if err != nil {
		t.Fatalf("read hermes fallback skill: %v", err)
	}
	if !strings.Contains(string(hermesFallback), "name: agent-fleet-reviewer") || !strings.Contains(string(hermesFallback), "Read-only persona") {
		t.Fatalf("unexpected hermes fallback skill:\n%s", string(hermesFallback))
	}
	soulRaw, err := os.ReadFile(filepath.Join(home, ".hermes", "SOUL.md"))
	if err != nil {
		t.Fatalf("read hermes SOUL.md: %v", err)
	}
	if strings.Contains(string(soulRaw), "Fleet Reviewer") {
		t.Fatalf("hermes agent leaked into SOUL.md:\n%s", string(soulRaw))
	}
	grokFallback, err := os.ReadFile(filepath.Join(home, ".agents", "skills", "agent-fleet-reviewer", "SKILL.md"))
	if err != nil {
		t.Fatalf("read grok fallback skill: %v", err)
	}
	if !strings.Contains(string(grokFallback), "name: agent-fleet-reviewer") {
		t.Fatalf("unexpected grok fallback skill:\n%s", string(grokFallback))
	}

	// 8. Verify .git/info/exclude contains .opskit/local-agents/ and projected repo agents.
	exclRaw, err := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude"))
	if err != nil {
		t.Fatalf("read exclude: %v", err)
	}
	excl := string(exclRaw)
	for _, want := range []string{
		".opskit/local-agents/",
		".claude/agents/design-auditor.md",
		".codex/agents/design-auditor.toml",
		".agents/plugins/opskit-agents/plugin.json",
		".agents/plugins/opskit-agents/agents/design-auditor.md",
	} {
		if !strings.Contains(excl, want) {
			t.Fatalf("expected %q in .git/info/exclude:\n%s", want, excl)
		}
	}

	// 9. Idempotent 2nd sync must apply 0 changes.
	plan2, err := engine.Plan(ctx, syncer.Options{RepoRoot: repo, HomeDir: home})
	if err != nil {
		t.Fatalf("Plan 2: %v", err)
	}
	if plan2.NeedsApply {
		t.Fatalf("expected Plan 2 NeedsApply=false, got items: %+v", plan2.Items)
	}

	// 10. Remove design-review pack and local-checker -> verify clean prune including Antigravity plugin.json + foreign Codex survival!
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\nprojection: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, ".opskit", "local-agents", "local-checker.md")); err != nil {
		t.Fatal(err)
	}
	resPrune, err := engine.Apply(ctx, syncer.Options{RepoRoot: repo, HomeDir: home, RepoOnly: true})
	if err != nil {
		t.Fatalf("Apply prune: %v", err)
	}
	if resPrune.Pruned == 0 {
		t.Fatalf("expected pruned repo agent items, got %+v", resPrune)
	}
	if _, err := os.Stat(filepath.Join(repo, ".agents", "plugins", "opskit-agents", "plugin.json")); !os.IsNotExist(err) {
		t.Fatalf("expected antigravity repo plugin.json pruned when last repo agent removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".agents", "plugins", "opskit-agents")); !os.IsNotExist(err) {
		t.Fatalf("expected empty antigravity opskit-agents dir removed, err=%v", err)
	}
	if data, err := os.ReadFile(foreignCodexPath); err != nil || string(data) != "name = \"user-custom\"\n" {
		t.Fatalf("foreign codex agent damaged on prune: err=%v data=%q", err, string(data))
	}
}

func TestSyncerRejectsAgentCollisions(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{home, filepath.Join(repo, ".opskit", "local-agents"), cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude: { enabled: true }\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npacks:\n  - design-review\n"), 0o644)
	dupAgent := "---\nname: design-auditor\ndescription: Colliding local agent.\nread_only: true\n---\n# Dup\n"
	_ = os.WriteFile(filepath.Join(repo, ".opskit", "local-agents", "design-auditor.md"), []byte(dupAgent), 0o644)

	resolver := paths.Resolver{
		GOOS:    "linux",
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
	engine := syncer.NewEngine([]harness.HarnessAdapter{claude.New()}, resolver, syncer.NewFileLedgerStore())
	if _, err := engine.Plan(ctx, syncer.Options{RepoRoot: repo, HomeDir: home, RepoOnly: true}); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected agent collision error, got %v", err)
	}
}
