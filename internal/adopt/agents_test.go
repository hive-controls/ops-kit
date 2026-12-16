package adopt_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func TestAdoptScanMigrateLocalAndStrayCheckForRepoAgents(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")

	for _, d := range []string{
		home,
		cfgDir,
		dataDir,
		filepath.Join(repo, ".claude", "agents"),
		filepath.Join(repo, ".codex", "agents"),
		filepath.Join(repo, ".kimi-code", "agents"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Hand-authored Claude agent with vendor-specific keys (tools: Read, Grep; model: sonnet).
	claudeRaw := "---\nname: legacy-auditor\ndescription: Legacy Claude auditor.\ntools: Read, Grep, Glob\nmodel: sonnet\n---\n\n# Legacy Auditor\n\nAudit carefully.\n"
	claudePath := filepath.Join(repo, ".claude", "agents", "legacy-auditor.md")
	if err := os.WriteFile(claudePath, []byte(claudeRaw), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Hand-authored Codex TOML agent.
	codexRaw := "name = \"codex-reviewer\"\ndescription = \"Legacy Codex reviewer.\"\nsandbox_mode = \"read-only\"\nmodel_reasoning_effort = \"high\"\ndeveloper_instructions = \"Review code strictly read-only.\"\n"
	codexPath := filepath.Join(repo, ".codex", "agents", "codex-reviewer.toml")
	if err := os.WriteFile(codexPath, []byte(codexRaw), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Hand-authored Kimi InspectOnly agent.
	kimiRaw := "---\nname: kimi-helper\ndescription: Legacy Kimi agent.\ntools:\n  - read_file\n---\n\n# Kimi Helper\n"
	kimiPath := filepath.Join(repo, ".kimi-code", "agents", "kimi-helper.md")
	if err := os.WriteFile(kimiPath, []byte(kimiRaw), 0o644); err != nil {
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
			}
			return "", false
		},
	}
	adapters := []harness.HarnessAdapter{claude.New(), codex.New(), kimi.New()}

	// Verify stray.harness_files doctor check flags all 3 unmanaged agents.
	strayRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if strayRes.Status != doctor.StatusWarn {
		t.Fatalf("expected stray.harness_files StatusWarn, got %s (%s)", strayRes.Status, strayRes.Message)
	}
	if !strings.Contains(strayRes.Message, "legacy-auditor.md") || !strings.Contains(strayRes.Message, "codex-reviewer.toml") {
		t.Fatalf("expected stray.harness_files to report unmanaged agents, got %q", strayRes.Message)
	}

	// Scan via adopt.Scan and assert all 3 items are category="agent" with migrate_local allowed.
	plan, err := adopt.Scan(ctx, adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: adapters,
	})
	if err != nil {
		t.Fatalf("adopt.Scan: %v", err)
	}
	foundAgents := map[string]adopt.Item{}
	for i := range plan.Items {
		it := &plan.Items[i]
		if it.Category == "agent" {
			foundAgents[it.SubKey] = *it
			if !slices.Contains(it.AllowedActions, "migrate_local") {
				t.Fatalf("expected migrate_local allowed for agent %s, got %v (hint=%s)", it.SubKey, it.AllowedActions, it.ReplacementHint)
			}
			it.SelectedAction = "migrate_local"
		}
	}
	if len(foundAgents) != 3 {
		t.Fatalf("expected 3 unmanaged repo agents, got %d (%+v)", len(foundAgents), foundAgents)
	}

	// Apply migrate_local in Stage 1 and verify normalized canonical .opskit/local-agents/*.md files.
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: adopt.ScanOptions{
			RepoRoot: repo,
			HomeDir:  home,
			Scope:    adopt.ScopeRepo,
			Resolver: resolver,
			Adapters: adapters,
		},
		DataDir:      dataDir,
		ApprovedPlan: &plan,
	})
	if err != nil {
		t.Fatalf("adopt.Apply migrate_local agents: %v", err)
	}
	if rep.AppliedCount == 0 {
		t.Fatalf("expected applied migrations, got %+v", rep)
	}

	loaded, err := content.LoadAgentTreeOS(repo, filepath.Join(repo, ".opskit", "local-agents"))
	if err != nil {
		t.Fatalf("LoadAgentTreeOS after migrate_local: %v", err)
	}
	if len(loaded) != 3 {
		t.Fatalf("expected 3 canonical migrated agents in .opskit/local-agents, got %d (%+v)", len(loaded), loaded)
	}
	byName := map[string]content.Agent{}
	for _, ag := range loaded {
		byName[ag.Name] = ag
	}
	if ag := byName["legacy-auditor"]; !ag.ReadOnly || len(ag.Tools) != 2 {
		t.Fatalf("unexpected normalized legacy-auditor: %+v", ag)
	}
	if ag := byName["codex-reviewer"]; !ag.ReadOnly || ag.ModelTier != "high" {
		t.Fatalf("unexpected normalized codex-reviewer: %+v", ag)
	}

	// Original unmanaged files should be quarantined, so stray.harness_files is now clean.
	strayAfter := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if strayAfter.Status != doctor.StatusPass {
		t.Fatalf("expected stray.harness_files StatusPass after migrate_local, got %s (%s)", strayAfter.Status, strayAfter.Message)
	}
}

func TestAdoptAgentCategoryFilterInvalidStrayAndCollisions(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")

	for _, d := range []string{
		home,
		cfgDir,
		dataDir,
		filepath.Join(repo, ".claude", "agents"),
		filepath.Join(repo, ".claude", "rules"),
		filepath.Join(repo, ".codex", "agents"),
		filepath.Join(repo, ".opskit", "local-agents"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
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
			}
			return "", false
		},
	}
	adapters := []harness.HarnessAdapter{claude.New(), codex.New()}

	// 1. ParseCategoryFilter("agent") and FilterPlanSelection(plan, []string{"agent"}).
	cats, err := adopt.ParseCategoryFilter("agent")
	if err != nil || !slices.Equal(cats, []string{"agent"}) {
		t.Fatalf("ParseCategoryFilter(\"agent\") = %v, err=%v", cats, err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "rules", "stray-rule.md"), []byte("# Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	validAgent := "---\nname: valid-agent\ndescription: Valid agent.\nread_only: true\n---\n\n# Valid\n"
	if err := os.WriteFile(filepath.Join(repo, ".claude", "agents", "valid-agent.md"), []byte(validAgent), 0o644); err != nil {
		t.Fatal(err)
	}
	// Invalid stray agents: missing description in .md and malformed TOML in .codex/agents.
	badMD := "---\nname: bad-md-agent\n---\n\n# No description\n"
	if err := os.WriteFile(filepath.Join(repo, ".claude", "agents", "bad-md-agent.md"), []byte(badMD), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".codex", "agents", "bad-toml-agent.toml"), []byte("not = [valid toml\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: adapters,
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("adopt.Scan: %v", err)
	}
	for i := range plan.Items {
		it := &plan.Items[i]
		if it.Category == "rule" {
			it.SelectedAction = "quarantine"
		}
		if it.Category == "agent" && it.SubKey == "valid-agent.md" {
			it.SelectedAction = "migrate_local"
		}
		if it.Category == "agent" && (it.SubKey == "bad-md-agent.md" || it.SubKey == "bad-toml-agent.toml") {
			if slices.Contains(it.AllowedActions, "migrate_local") {
				t.Fatalf("did not expect migrate_local allowed for invalid stray agent %s: %+v", it.SubKey, it)
			}
		}
	}

	filtered, err := adopt.FilterPlanSelection(plan, cats)
	if err != nil {
		t.Fatalf("FilterPlanSelection(agent): %v", err)
	}
	for _, it := range filtered.Items {
		if it.Category == "rule" && it.SelectedAction != "keep" {
			t.Fatalf("expected non-agent rule item narrowed to keep, got %+v", it)
		}
		if it.Category == "agent" && it.SubKey == "valid-agent.md" && it.SelectedAction != "migrate_local" {
			t.Fatalf("expected agent item to retain migrate_local after FilterPlanSelection, got %+v", it)
		}
	}

	// 2. Verify stray.harness_files reports accurate agent frontmatter hint (never SKILL.md).
	strayRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if strayRes.Status != doctor.StatusWarn {
		t.Fatalf("expected StatusWarn, got %s (%s)", strayRes.Status, strayRes.Message)
	}
	if strayRes.Details["needs_frontmatter"] != 2 {
		t.Fatalf("expected needs_frontmatter=2 for invalid agents, got %+v", strayRes.Details)
	}
	if !strings.Contains(strayRes.Hint, "2 agent(s) require valid agent frontmatter before migrate_local") {
		t.Fatalf("expected agent-specific frontmatter hint, got %q", strayRes.Hint)
	}
	if strings.Contains(strayRes.Hint, "SKILL.md") {
		t.Fatalf("stray agent hint must not mention SKILL.md: %q", strayRes.Hint)
	}

	// 3. Forged migrate_local on invalid agent fails pre-flight cleanly.
	forgedPlan := plan
	forgedPlan.Items = append([]adopt.Item(nil), plan.Items...)
	for i := range forgedPlan.Items {
		if forgedPlan.Items[i].SubKey == "bad-md-agent.md" {
			forgedPlan.Items[i].SelectedAction = "migrate_local"
		} else {
			forgedPlan.Items[i].SelectedAction = "keep"
		}
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &forgedPlan,
	}); err == nil || !strings.Contains(err.Error(), "not in locally allowed actions") {
		t.Fatalf("expected forged migrate_local refusal, got %v", err)
	}

	// 4. Destination collision when .opskit/local-agents/valid-agent.md already exists.
	existingLocal := filepath.Join(repo, ".opskit", "local-agents", "valid-agent.md")
	if err := os.WriteFile(existingLocal, []byte(validAgent), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &filtered,
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected destination collision refusal when local-agent already exists, got %v", err)
	}
	_ = os.Remove(existingLocal)

	// 5. Name collision when two stray agents in different files resolve to the same canonical name.
	dupOne := "---\nname: shared-agent\ndescription: First copy.\n---\n"
	dupTwo := "name = \"shared-agent\"\ndescription = \"Second copy.\"\nsandbox_mode = \"read-only\"\ndeveloper_instructions = \"Second\"\n"
	if err := os.WriteFile(filepath.Join(repo, ".claude", "agents", "dup-one.md"), []byte(dupOne), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".codex", "agents", "dup-two.toml"), []byte(dupTwo), 0o644); err != nil {
		t.Fatal(err)
	}
	dupPlan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("adopt.Scan dup: %v", err)
	}
	for i := range dupPlan.Items {
		if dupPlan.Items[i].SubKey == "dup-one.md" || dupPlan.Items[i].SubKey == "dup-two.toml" {
			dupPlan.Items[i].SelectedAction = "migrate_local"
		}
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &dupPlan,
	}); err == nil || !strings.Contains(err.Error(), "already exists or collides") {
		t.Fatalf("expected canonical agent name collision refusal, got %v", err)
	}
}
