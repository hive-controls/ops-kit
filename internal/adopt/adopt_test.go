package adopt_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

func TestAdoptScanApplyAndRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{
		home, repo, dataDir, cfgDir,
		filepath.Join(repo, ".claude"),
		filepath.Join(repo, ".githooks"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Broken Claude repo hook (missing script -> exit 127) alongside a healthy foreign hook.
	brokenSettings := `{
  "foreignKey": true,
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "bash scripts/nonexistent-hook.sh"}]},
      {"matcher": "Read", "hooks": [{"type": "command", "command": "opskit hook claude PreToolUse"}]}
    ]
  }
}
`
	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(brokenSettings), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Repo .mcp.json with one split-brain memory MCP and one plaintext-env MCP (canary must not leak!).
	const canarySecret = "adopt-secret-canary-987654"
	mcpJSON := `{
  "mcpServers": {
    "legacy-memory": {"command": "sh", "args": ["-c", "echo hi"]},
    "custom-api": {"command": "sh", "args": ["-c", "echo hi"], "env": {"MY_API_KEY": "` + canarySecret + `"}}
  }
}
`
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(mcpJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Hand-authored CLAUDE.md + pyproject.toml + custom pre-commit hook running ruff.
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("# My Project Rules\nKeep it clean.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pyproject.toml"), []byte("[project]\nname = \"demo\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "pre-commit"), []byte("#!/bin/sh\nruff check .\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	resolver := paths.Resolver{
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
	adapters := []harness.HarnessAdapter{claude.New(), antigravity.New()}

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: adapters,
	}

	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	// Plan JSON must validate against adopt-plan.schema.json and NEVER leak plaintext MCP env values.
	planJSON, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(planJSON); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON failed: %v\n%s", err, string(planJSON))
	}
	if strings.Contains(string(planJSON), canarySecret) {
		t.Fatalf("AdoptionPlan leaked plaintext MCP secret!\n%s", string(planJSON))
	}

	var sawBrokenHook, sawPreserveClaude, sawChainRuff, sawPlainMCP bool
	for _, it := range plan.Items {
		switch {
		case it.Category == "hook" && it.Severity == "broken" && it.SelectedAction == "strip":
			sawBrokenHook = true
		case it.Category == "instruction" && strings.HasSuffix(it.Target, "CLAUDE.md") && it.SelectedAction == "preserve":
			sawPreserveClaude = true
		case it.Category == "git_hook" && it.SelectedAction == "chain" && it.PreCommitCommand != nil && it.PreCommitCommand.Name == "ruff":
			sawChainRuff = true
		case it.Category == "mcp" && it.Severity == "security":
			sawPlainMCP = true
			if it.SelectedAction != "keep" {
				t.Fatalf("plaintext MCP must default to conservative keep, got %q", it.SelectedAction)
			}
		}
	}
	if !sawBrokenHook || !sawPreserveClaude || !sawChainRuff || !sawPlainMCP {
		t.Fatalf("missing expected findings: hook=%v claude=%v ruff=%v plainMCP=%v\nplan=%s",
			sawBrokenHook, sawPreserveClaude, sawChainRuff, sawPlainMCP, string(planJSON))
	}
	if len(plan.RecommendedPacks) != 1 || plan.RecommendedPacks[0].Pack != "python" {
		t.Fatalf("expected python pack recommendation, got %+v", plan.RecommendedPacks)
	}

	// Apply Stage 1 consolidation + trust hooks.
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
		TrustHooks:  true,
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if rep.QuarantineID == "" || rep.AppliedCount == 0 {
		t.Fatalf("unexpected ApplyReport: %+v", rep)
	}

	// Verify broken hook stripped while foreignKey and opskit hook survived!
	afterSettings, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterSettings), "nonexistent-hook.sh") {
		t.Fatalf("broken hook was not stripped:\n%s", string(afterSettings))
	}
	if !strings.Contains(string(afterSettings), "foreignKey") || !strings.Contains(string(afterSettings), "opskit hook claude PreToolUse") {
		t.Fatalf("foreign key or opskit hook lost:\n%s", string(afterSettings))
	}

	// Verify .opskit.yaml has CLAUDE.md in preserve_paths, python pack, and ruff in pre_commit_commands,
	// and trusted-hooks.json pinned the digest!
	opskitBytes, err := os.ReadFile(filepath.Join(repo, ".opskit.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := formats.LoadOpskitYAML(opskitBytes)
	if err != nil {
		t.Fatalf("LoadOpskitYAML failed: %v\n%s", err, string(opskitBytes))
	}
	if cfg.Policy == nil || len(cfg.Policy.PreCommitCommands) != 1 || cfg.Policy.PreCommitCommands[0].Name != "ruff" {
		t.Fatalf("expected ruff in policy.pre_commit_commands, got %+v", cfg.Policy)
	}
	trusted, _, err := gitgate.VerifyTrustedHooks(dataDir, repo, cfg.Policy.PreCommitCommands)
	if err != nil || !trusted {
		t.Fatalf("expected trusted-hooks.json pinned after Apply, trusted=%v err=%v", trusted, err)
	}

	// List & restore quarantine cleanly back to original bytes!
	listed, err := adopt.ListQuarantine(dataDir)
	if err != nil || len(listed) != 1 || listed[0].ID != rep.QuarantineID {
		t.Fatalf("ListQuarantine = (%+v, %v)", listed, err)
	}
	restored, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{})
	if err != nil {
		t.Fatalf("RestoreQuarantine failed: %v", err)
	}
	if restored.RestoredCount == 0 {
		t.Fatalf("expected restored entries, got %+v", restored)
	}
	restoredSettings, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restoredSettings), "nonexistent-hook.sh") {
		t.Fatalf("settings.json was not restored to pre-adopt contents:\n%s", string(restoredSettings))
	}
}

func TestMergeApprovedPlanUntrustedValidation(t *testing.T) {
	fresh := adopt.Plan{
		Version: 1,
		Scope:   "repo",
		Items: []adopt.Item{{
			ID:                "item-1",
			Scope:             "repo",
			Category:          "hook",
			Target:            "/tmp/fake",
			Severity:          "broken",
			Source:            "builtin",
			SHA256:            "aaa",
			RecommendedAction: "strip",
			AllowedActions:    []string{"strip", "keep"},
			SelectedAction:    "strip",
		}},
	}

	// Unknown item ID must fail.
	badID := fresh
	badID.Items = []adopt.Item{{ID: "unknown-999", SelectedAction: "strip"}}
	if _, err := adopt.MergeApprovedPlan(fresh, badID); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("expected unknown ID error, got %v", err)
	}

	// Disallowed action must fail.
	badAct := fresh
	badAct.Items = []adopt.Item{{ID: "item-1", SelectedAction: "quarantine"}}
	if _, err := adopt.MergeApprovedPlan(fresh, badAct); err == nil || !strings.Contains(err.Error(), "not in locally allowed") {
		t.Fatalf("expected disallowed action error, got %v", err)
	}

	// CAS SHA-256 mismatch must fail.
	badCAS := fresh
	badCAS.Items = []adopt.Item{{ID: "item-1", SelectedAction: "keep", SHA256: "bbb"}}
	if _, err := adopt.MergeApprovedPlan(fresh, badCAS); err == nil || !strings.Contains(err.Error(), "CAS mismatch") {
		t.Fatalf("expected CAS mismatch error, got %v", err)
	}

	// Scope mismatch must fail closed.
	badScope := fresh
	badScope.Scope = "machine"
	if _, err := adopt.MergeApprovedPlan(fresh, badScope); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("expected scope mismatch error, got %v", err)
	}

	// Omitted items in approved plan MUST default safely to "keep" and NEVER mutate `fresh`.
	emptyApproved := adopt.Plan{Version: 1, Scope: "repo", Items: []adopt.Item{}}
	merged, err := adopt.MergeApprovedPlan(fresh, emptyApproved)
	if err != nil {
		t.Fatalf("MergeApprovedPlan empty items: %v", err)
	}
	if merged.Items[0].SelectedAction != "keep" {
		t.Fatalf("expected omitted item defaulted to keep, got %q", merged.Items[0].SelectedAction)
	}
	if fresh.Items[0].SelectedAction != "strip" {
		t.Fatalf("MergeApprovedPlan mutated fresh input slice!")
	}
}

func TestAdoptStage2SyncAndGitGateWithChainedDuplicatePreCommit(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{home, repo, dataDir, cfgDir, filepath.Join(repo, ".githooks")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}

	// Duplicate command basenames (`ruff check .` + `ruff format --check .`) in .githooks/pre-commit.
	origHook := "#!/bin/sh\nruff check .\nruff format --check .\n"
	hookPath := filepath.Join(repo, ".githooks", "pre-commit")
	if err := os.WriteFile(hookPath, []byte(origHook), 0o755); err != nil {
		t.Fatal(err)
	}

	resolver := paths.Resolver{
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
	adapters := []harness.HarnessAdapter{claude.New()}
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: adapters,
	}

	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
		RunSync:     true,
		RunGitGate:  true,
		TrustHooks:  true,
	})
	if err != nil {
		t.Fatalf("Apply Stage 1+2 failed: %v", err)
	}
	if !rep.Stage2Ran || rep.Stage2Error != "" {
		t.Fatalf("expected Stage 2 sync + git-gate to succeed seamlessly, got %+v", rep)
	}

	// Verify BOTH duplicate-basename commands survived into .opskit.yaml with distinct names!
	rawCfg, err := os.ReadFile(filepath.Join(repo, ".opskit.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := formats.LoadOpskitYAML(rawCfg)
	if err != nil {
		t.Fatalf("LoadOpskitYAML: %v", err)
	}
	if cfg.Policy == nil || len(cfg.Policy.PreCommitCommands) != 2 {
		t.Fatalf("expected 2 chained pre_commit_commands, got %+v", cfg.Policy)
	}
	if cfg.Policy.PreCommitCommands[0].Name == cfg.Policy.PreCommitCommands[1].Name {
		t.Fatalf("duplicate command names were not disambiguated: %+v", cfg.Policy.PreCommitCommands)
	}

	// Verify RestoreQuarantine restores original custom .githooks/pre-commit (with exec bit)!
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine: %v", err)
	}
	restoredHook, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredHook) != origHook {
		t.Fatalf("expected original pre-commit restored, got %q", string(restoredHook))
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(hookPath); err != nil || info.Mode()&0o111 == 0 {
			t.Fatalf("restored pre-commit lost execute permission: %v", info.Mode())
		}
	}
}

func TestAdoptSiblingHookPreservationBuiltinsAndScopeIsolation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{
		filepath.Join(repo, ".claude"),
		filepath.Join(home, ".claude"),
		dataDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Shared matcher block contains BOTH broken hooks AND healthy siblings (builtin + inline `-c` code)!
	repoSettings := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "bash scripts/deleted-legacy.sh"},
          {"type": "command", "command": "set -e; bash scripts/missing-second.sh"},
          {"type": "command", "command": "echo healthy-sibling"},
          {"type": "command", "command": "set -e; echo builtin-ok"},
          {"type": "command", "command": "sh -c \"mkdir -p /tmp/opskit-test-dir\""},
          {"type": "command", "command": "bash -lc \"./scripts/ok.sh && true\""}
        ]
      }
    ]
  }
}`
	repoSettingsPath := filepath.Join(repo, ".claude", "settings.json")
	if err := os.WriteFile(repoSettingsPath, []byte(repoSettings), 0o644); err != nil {
		t.Fatal(err)
	}
	// Machine scope also has a broken hook; ScopeRepo MUST NOT touch it!
	machineSettings := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash /nonexistent/machine-hook.sh"}]}]}}`
	machineSettingsPath := filepath.Join(home, ".claude", "settings.json")
	if err := os.WriteFile(machineSettingsPath, []byte(machineSettings), 0o600); err != nil {
		t.Fatal(err)
	}

	resolver := paths.Resolver{HomeDir: func() (string, error) { return home, nil }}
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: []harness.HarnessAdapter{claude.New()},
	}

	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(plan.Items) != 2 {
		t.Fatalf("expected ONLY 2 broken repo hooks (no inline -c / builtin false positives, no machine leak), got %+v", plan.Items)
	}

	// ExpectedPlanSHA256 mismatch must fail closed without mutating disk!
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:        scanOpts,
		DataDir:            dataDir,
		ExpectedPlanSHA256: "00000000deadbeef",
	}); err == nil || !strings.Contains(err.Error(), "plan SHA-256 mismatch") {
		t.Fatalf("expected plan SHA-256 mismatch error, got %v", err)
	}

	// Exact ExpectedPlanSHA256 succeeds and preserves ALL healthy siblings (including inline -c hooks) while leaving machine settings untouched!
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:        scanOpts,
		DataDir:            dataDir,
		ExpectedPlanSHA256: plan.PlanSHA256,
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	gotRepo, _ := os.ReadFile(repoSettingsPath)
	if strings.Contains(string(gotRepo), "deleted-legacy.sh") || strings.Contains(string(gotRepo), "missing-second.sh") {
		t.Fatalf("broken hook survived:\n%s", string(gotRepo))
	}
	if !strings.Contains(string(gotRepo), "echo healthy-sibling") ||
		!strings.Contains(string(gotRepo), "set -e; echo builtin-ok") ||
		!strings.Contains(string(gotRepo), "mkdir -p /tmp/opskit-test-dir") ||
		!strings.Contains(string(gotRepo), "./scripts/ok.sh") {
		t.Fatalf("healthy sibling, builtin, or inline -c hook clobbered inside shared matcher:\n%s", string(gotRepo))
	}
	gotMachine, _ := os.ReadFile(machineSettingsPath)
	if string(gotMachine) != machineSettings {
		t.Fatalf("ScopeRepo mutated machine settings.json!")
	}
}

func TestAdoptMigrateLocalGuardsAndRestoreCASAndModes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	skillDir := filepath.Join(repo, ".claude", "skills", "custom-helper")
	for _, d := range []string{home, repo, dataDir, skillDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Invalid skill frontmatter must fail migrate_local cleanly before touching disk!
	skillMD := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillMD, []byte("# no frontmatter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scriptInSkill := filepath.Join(skillDir, "run.sh")
	if err := os.WriteFile(scriptInSkill, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	resolver := paths.Resolver{HomeDir: func() (string, error) { return home, nil }}
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: []harness.HarnessAdapter{claude.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(plan.Items) != 1 || plan.Items[0].Category != "skill" {
		t.Fatalf("expected 1 skill item, got %+v", plan.Items)
	}
	for _, a := range plan.Items[0].AllowedActions {
		if a == "migrate_local" {
			t.Fatalf("did not expect migrate_local allowed for missing-frontmatter skill: %+v", plan.Items[0])
		}
	}
	approved := plan
	approved.Items = append([]adopt.Item(nil), plan.Items...)
	approved.Items[0].SelectedAction = "migrate_local"
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &approved,
	}); err == nil || (!strings.Contains(err.Error(), "not in locally allowed actions") && !strings.Contains(err.Error(), "invalid skill frontmatter")) {
		t.Fatalf("expected missing-frontmatter migrate_local refusal, got %v", err)
	}

	// 2. Fix frontmatter, then test destination collision refusal!
	validSkill := "---\nname: custom-helper\ndescription: Custom helper skill.\n---\n# Helper\n"
	if err := os.WriteFile(skillMD, []byte(validSkill), 0o644); err != nil {
		t.Fatal(err)
	}
	existingDst := filepath.Join(repo, ".opskit", "local-skills", "custom-helper")
	if err := os.MkdirAll(existingDst, 0o755); err != nil {
		t.Fatal(err)
	}
	plan2, _ := adopt.Scan(ctx, scanOpts)
	approved2 := plan2
	approved2.Items[0].SelectedAction = "migrate_local"
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &approved2,
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected migrate_local destination collision refusal, got %v", err)
	}
	_ = os.RemoveAll(existingDst)

	// 3. migrate_local MUST preserve execute bit on run.sh at destination `.opskit/local-skills/custom-helper/run.sh`,
	// AND RestoreQuarantine MUST restore the original skill dir with execute bit intact!
	approvedMig := plan2
	approvedMig.Items[0].SelectedAction = "migrate_local"
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &approvedMig,
	})
	if err != nil {
		t.Fatalf("Apply migrate_local: %v", err)
	}
	migratedScript := filepath.Join(repo, ".opskit", "local-skills", "custom-helper", "run.sh")
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(migratedScript); err != nil || info.Mode()&0o111 == 0 {
			t.Fatalf("migrate_local stripped execute permission at destination: err=%v mode=%v", err, info.Mode())
		}
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(scriptInSkill); err != nil || info.Mode()&0o111 == 0 {
			t.Fatalf("restored move_dir script lost execute permission: %v", info.Mode())
		}
	}

	// 4. RestoreQuarantine must refuse to delete a created file modified after adopt unless Force: true!
	if err := os.WriteFile(filepath.Join(repo, "pyproject.toml"), []byte("[project]\nname='x'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep2, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOpts, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Apply .opskit.yaml create: %v", err)
	}
	opskitPath := filepath.Join(repo, ".opskit.yaml")
	if err := os.WriteFile(opskitPath, []byte("version: 1\nprofile: team\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep2.QuarantineID, adopt.RestoreOptions{Force: false}); err == nil || !strings.Contains(err.Error(), "modified after adopt") {
		t.Fatalf("expected CAS refusal on post-adopt modified created file, got %v", err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep2.QuarantineID, adopt.RestoreOptions{Force: true}); err != nil {
		t.Fatalf("expected Force restore to succeed, got %v", err)
	}
}

func TestAdoptDeduplicatesMultiMatcherHooksAndRoundTripsEditedPlanSHA(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{home, filepath.Join(repo, ".claude"), dataDir, cfgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Same broken hook command registered under two matchers in .claude/settings.json.
	settings := `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "bash .claude/hooks/missing-guard.sh"}]
      },
      {
        "matcher": "Edit|Write",
        "hooks": [
          {"type": "command", "command": "bash .claude/hooks/missing-guard.sh"},
          {"type": "command", "command": "echo healthy-sibling"}
        ]
      }
    ]
  }
}
`
	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pyproject.toml"), []byte("[project]\nname='x'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		GOOS:    runtime.GOOS,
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(plan.Items) != 1 {
		t.Fatalf("expected 1 deduplicated hook item across 2 matchers, got %d: %+v", len(plan.Items), plan.Items)
	}
	if !strings.Contains(plan.Items[0].Evidence, "2 matchers") {
		t.Fatalf("expected matcher count in Evidence, got %q", plan.Items[0].Evidence)
	}

	// Round-trip through JSON schema validation + user edit (deselect pack) + DryRun SHA discovery.
	rawPlan, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := adopt.ParseApprovedPlanJSON(rawPlan)
	if err != nil {
		t.Fatalf("ParseApprovedPlanJSON: %v", err)
	}
	for i := range parsed.RecommendedPacks {
		parsed.RecommendedPacks[i].Selected = false
	}

	dryRep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		DryRun:       true,
		ApprovedPlan: &parsed,
	})
	if err != nil {
		t.Fatalf("Apply DryRun: %v", err)
	}
	if dryRep.PlanSHA256 == "" || dryRep.PlanSHA256 == plan.PlanSHA256 {
		t.Fatalf("expected updated post-merge PlanSHA256 on DryRun, got %q (orig=%q)", dryRep.PlanSHA256, plan.PlanSHA256)
	}

	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:        scanOpts,
		DataDir:            dataDir,
		ApprovedPlan:       &parsed,
		ExpectedPlanSHA256: dryRep.PlanSHA256,
	})
	if err != nil {
		t.Fatalf("Apply with DryRun PlanSHA256: %v", err)
	}
	if rep.PlanSHA256 != dryRep.PlanSHA256 {
		t.Fatalf("Apply PlanSHA256 mismatch: got %q want %q", rep.PlanSHA256, dryRep.PlanSHA256)
	}
	after, _ := os.ReadFile(settingsPath)
	if strings.Contains(string(after), "missing-guard.sh") || !strings.Contains(string(after), "echo healthy-sibling") {
		t.Fatalf("unexpected settings.json after stripping multi-matcher hook:\n%s", string(after))
	}
}

func TestAdoptDetectsUnlinksAndRestoresLegacySkillSymlinks(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	skillDir := filepath.Join(repo, ".claude", "skills", "hunt-scan")
	for _, d := range []string{
		home,
		filepath.Join(repo, ".agents"),
		filepath.Join(repo, ".codex"),
		skillDir,
		dataDir,
		cfgDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: hunt-scan\ndescription: Hunt.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	agentsSkills := filepath.Join(repo, ".agents", "skills")
	codexSkills := filepath.Join(repo, ".codex", "skills")
	if err := os.Symlink("../.claude/skills", agentsSkills); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("os.Symlink unavailable on Windows without developer mode: %v", err)
		}
		t.Fatalf("Symlink .agents/skills: %v", err)
	}
	if err := os.Symlink("../.claude/skills", codexSkills); err != nil {
		t.Fatalf("Symlink .codex/skills: %v", err)
	}

	res := paths.Resolver{
		GOOS:    runtime.GOOS,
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New(), antigravity.New(), codex.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	symlinkCount := 0
	skillCount := 0
	for _, it := range plan.Items {
		switch it.Category {
		case "symlink":
			symlinkCount++
			if it.SelectedAction != "unlink" || filepath.ToSlash(it.SymlinkTarget) != "../.claude/skills" {
				t.Fatalf("unexpected symlink item: %+v", it)
			}
		case "skill":
			skillCount++
			if filepath.Dir(it.Target) != filepath.Join(repo, ".claude", "skills") {
				t.Fatalf("scan traversed symlinked skill surface: %+v", it)
			}
		}
	}
	if symlinkCount != 2 || skillCount != 1 {
		t.Fatalf("expected 2 symlink items + 1 real .claude/skills item, got symlinks=%d skills=%d items=%+v", symlinkCount, skillCount, plan.Items)
	}

	// Negative controls:
	// 1. Swapping symlink to a real directory after scan is refused by MergeApprovedPlan.
	tampered := plan
	_ = os.Remove(codexSkills)
	_ = os.MkdirAll(codexSkills, 0o755)
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &tampered,
	}); err == nil || !strings.Contains(err.Error(), "stale item ID") {
		t.Fatalf("expected refusal when symlink replaced by real dir, got %v", err)
	}
	_ = os.RemoveAll(codexSkills)

	// 2. Retargeting symlink after scan is refused by CAS mismatch.
	if err := os.Symlink("../other", codexSkills); err != nil {
		t.Fatal(err)
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &tampered,
	}); err == nil || !strings.Contains(err.Error(), "CAS mismatch") {
		t.Fatalf("expected CAS mismatch refusal when symlink target changed, got %v", err)
	}
	_ = os.Remove(codexSkills)
	if err := os.Symlink("../.claude/skills", codexSkills); err != nil {
		t.Fatal(err)
	}

	// 3. Forging "unlink" on a real skill directory is refused by AllowedActions.
	forged := plan
	forged.Items = append([]adopt.Item(nil), plan.Items...)
	for i := range forged.Items {
		if forged.Items[i].Category == "skill" {
			forged.Items[i].SelectedAction = "unlink"
		}
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &forged,
	}); err == nil || !strings.Contains(err.Error(), "not in locally allowed actions") {
		t.Fatalf("expected AllowedActions refusal for forged unlink, got %v", err)
	}

	// Real Apply unlinks both symlinks without touching .claude/skills/hunt-scan, logs unlink_symlink in manifest, and restores cleanly!
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOpts, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Apply unlink: %v", err)
	}
	if rep.AppliedCount != 2 {
		t.Fatalf("expected AppliedCount=2, got %d (%+v)", rep.AppliedCount, rep)
	}
	for _, p := range []string{agentsSkills, codexSkills} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected symlink %s unlinked, err=%v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
		t.Fatalf("real .claude/skills/hunt-scan must remain intact: %v", err)
	}

	rawManifest, err := os.ReadFile(rep.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest adopt.QuarantineManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Entries) != 2 || manifest.Entries[0].Kind != "unlink_symlink" || filepath.ToSlash(manifest.Entries[0].SymlinkTarget) != "../.claude/skills" {
		t.Fatalf("unexpected quarantine manifest entries: %+v", manifest.Entries)
	}

	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine symlink: %v", err)
	}
	for _, p := range []string{agentsSkills, codexSkills} {
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected restored symlink at %s, err=%v", p, err)
		}
		gotTarget, err := os.Readlink(p)
		if err != nil || filepath.ToSlash(gotTarget) != "../.claude/skills" {
			t.Fatalf("unexpected restored symlink target at %s: %q err=%v", p, gotTarget, err)
		}
	}
}

func TestAdoptSymlinksCrossRootDanglingStage2SyncAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink fixture")
	}
	ctx := context.Background()

	// Part A: cross-root escaping & dangling symlinks scan/validate/unlink/restore cleanly,
	// and Stage 1 unlink + Stage 2 RunSync reconciles cleanly.
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{
		home, repo, outsideDir, dataDir, cfgDir,
		filepath.Join(repo, ".claude", "skills"),
		filepath.Join(repo, ".opskit", "local-skills", "local-guide"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit", "local-skills", "local-guide", "SKILL.md"), []byte("---\nname: local-guide\ndescription: Local repo skill.\n---\n# Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	escapeLink := filepath.Join(repo, ".claude", "skills", "local-guide")
	danglingLink := filepath.Join(repo, ".claude", "skills", "dangling")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatalf("symlink escape: %v", err)
	}
	if err := os.Symlink("../nonexistent-target", danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}

	resolver := paths.Resolver{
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: resolver,
		Adapters: []harness.HarnessAdapter{claude.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan symlinks: %v", err)
	}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON symlink plan: %v", err)
	}
	targetsByPath := map[string]string{}
	for _, it := range plan.Items {
		if it.Category == "symlink" && it.SelectedAction == "unlink" {
			targetsByPath[it.Target] = it.SymlinkTarget
		}
	}
	if targetsByPath[escapeLink] != outsideDir {
		t.Fatalf("expected escape symlink target %q, got %+v", outsideDir, targetsByPath)
	}
	if targetsByPath[danglingLink] != "../nonexistent-target" {
		t.Fatalf("expected dangling symlink target ../nonexistent-target, got %+v", targetsByPath)
	}

	// Stage 1 unlink + Stage 2 RunSync replaces .claude/skills/orient with a real regular directory/file.
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
		RunSync:     true,
	})
	if err != nil {
		t.Fatalf("Apply Stage 1+2 with symlink unlink: %v", err)
	}
	if !rep.Stage2Ran || rep.Stage2Error != "" {
		t.Fatalf("expected Stage 2 sync success, got %+v", rep)
	}
	if _, err := os.ReadFile(outsideFile); err != nil {
		t.Fatalf("outside symlink target file must remain intact: %v", err)
	}
	if _, err := os.Lstat(danglingLink); !os.IsNotExist(err) {
		t.Fatalf("expected dangling symlink removed, err=%v", err)
	}
	syncedSkill := filepath.Join(repo, ".claude", "skills", "local-guide", "SKILL.md")
	if info, err := os.Lstat(syncedSkill); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("expected regular synced SKILL.md at %s after Stage 1+2, err=%v", syncedSkill, err)
	}

	// Verify restore works on a pure unlink quarantine (without Stage 2 recreating a dir at the same path).
	repo2 := filepath.Join(root, "repo2")
	if err := os.MkdirAll(filepath.Join(repo2, ".claude", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	esc2 := filepath.Join(repo2, ".claude", "skills", "escape")
	dang2 := filepath.Join(repo2, ".claude", "skills", "dangling")
	if err := os.Symlink(outsideDir, esc2); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../nonexistent-target", dang2); err != nil {
		t.Fatal(err)
	}
	scanOpts2 := scanOpts
	scanOpts2.RepoRoot = repo2
	rep2, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOpts2, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Apply pure unlink: %v", err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep2.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine pure unlink: %v", err)
	}
	if got, err := os.Readlink(esc2); err != nil || got != outsideDir {
		t.Fatalf("expected restored escape symlink -> %q, got %q err=%v", outsideDir, got, err)
	}
	if got, err := os.Readlink(dang2); err != nil || got != "../nonexistent-target" {
		t.Fatalf("expected restored dangling symlink -> ../nonexistent-target, got %q err=%v", got, err)
	}

	// Part B: Mid-batch failure rolls back unlink_symlink cleanly.
	if os.Geteuid() != 0 {
		repoRB := filepath.Join(root, "repo-rollback")
		claudeDir := filepath.Join(repoRB, ".claude")
		roSkillsDir := filepath.Join(claudeDir, "skills")
		if err := os.MkdirAll(roSkillsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		rbLink := filepath.Join(claudeDir, "rules")
		roLink := filepath.Join(roSkillsDir, "z-link")
		if err := os.Symlink("../other-rules", rbLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../missing", roLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roSkillsDir, 0o555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roSkillsDir, 0o755) }()

		scanOptsRB := scanOpts
		scanOptsRB.RepoRoot = repoRB
		repRB, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOptsRB, DataDir: dataDir})
		if err == nil {
			t.Fatalf("expected Apply mid-batch failure when parent dir is read-only")
		}
		if got, err := os.Readlink(rbLink); err != nil || got != "../other-rules" {
			t.Fatalf("expected unlink_symlink rolled back to ../other-rules, got %q err=%v", got, err)
		}
		if got, err := os.Readlink(roLink); err != nil || got != "../missing" {
			t.Fatalf("expected second symlink intact at ../missing, got %q err=%v", got, err)
		}
		if repRB.ManifestPath != "" {
			rawM, merr := os.ReadFile(repRB.ManifestPath)
			if merr != nil {
				t.Fatal(merr)
			}
			var m adopt.QuarantineManifest
			if merr := json.Unmarshal(rawM, &m); merr != nil {
				t.Fatal(merr)
			}
			if m.Status != "rolled_back" || len(m.Entries) != 2 || m.Entries[0].State != "rolled_back" || m.Entries[1].State != "failed" {
				t.Fatalf("unexpected rollback manifest state: %+v", m)
			}
		}
	}

	// Part C: migrate_local rejects core skill collision (orient), path traversal frontmatter (../bad),
	// missing frontmatter, and duplicate frontmatter names across differently-named directories.
	repoML := filepath.Join(root, "repo-ml")
	for _, d := range []string{
		filepath.Join(repoML, ".claude", "skills", "orient"),
		filepath.Join(repoML, ".claude", "skills", "evil-skill"),
		filepath.Join(repoML, ".claude", "skills", "no-fm"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repoML, ".claude", "skills", "orient", "SKILL.md"), []byte("---\nname: orient\ndescription: collide\n---\n# collide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoML, ".claude", "skills", "evil-skill", "SKILL.md"), []byte("---\nname: ../bad\ndescription: evil\n---\n# evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoML, ".claude", "skills", "no-fm", "SKILL.md"), []byte("# Plain markdown without frontmatter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scanOptsML := scanOpts
	scanOptsML.RepoRoot = repoML
	planML, err := adopt.Scan(ctx, scanOptsML)
	if err != nil {
		t.Fatalf("Scan migrate_local negatives: %v", err)
	}
	if len(planML.Items) != 3 {
		t.Fatalf("expected 3 scanned skill items, got %d (%+v)", len(planML.Items), planML.Items)
	}
	for _, it := range planML.Items {
		for _, allowed := range it.AllowedActions {
			if allowed == "migrate_local" {
				t.Fatalf("did not expect migrate_local allowed for item %+v", it)
			}
		}
		forged := planML
		forged.Items = append([]adopt.Item(nil), planML.Items...)
		for i := range forged.Items {
			if forged.Items[i].ID == it.ID {
				forged.Items[i].SelectedAction = "migrate_local"
			}
		}
		if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
			ScanOptions:  scanOptsML,
			DataDir:      dataDir,
			ApprovedPlan: &forged,
		}); err == nil {
			t.Fatalf("expected forged migrate_local refusal for item %+v", it)
		}
	}

	// Differently-named dirs sharing the same frontmatter name fail pre-flight migrate_local.
	repoDup := filepath.Join(root, "repo-dup-fm")
	for _, d := range []string{
		filepath.Join(repoDup, ".claude", "skills", "dir-a"),
		filepath.Join(repoDup, ".claude", "skills", "dir-b"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "SKILL.md"), []byte("---\nname: dup-skill\ndescription: duplicate\n---\n# dup\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scanOptsDup := scanOpts
	scanOptsDup.RepoRoot = repoDup
	planDup, err := adopt.Scan(ctx, scanOptsDup)
	if err != nil {
		t.Fatalf("Scan dup frontmatter: %v", err)
	}
	for i := range planDup.Items {
		if planDup.Items[i].Category == "skill" {
			planDup.Items[i].SelectedAction = "migrate_local"
		}
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOptsDup,
		DataDir:      dataDir,
		ApprovedPlan: &planDup,
	}); err == nil || !strings.Contains(err.Error(), "share frontmatter name") {
		t.Fatalf("expected duplicate frontmatter name pre-flight refusal, got %v", err)
	}

	// Pre-existing .opskit/local-skills/existing-dir sharing frontmatter name with differently-named .claude/skills/other-dir fails pre-flight.
	repoExistDup := filepath.Join(root, "repo-exist-dup-fm")
	for _, d := range []string{
		filepath.Join(repoExistDup, ".opskit", "local-skills", "existing-dir"),
		filepath.Join(repoExistDup, ".claude", "skills", "other-dir"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "SKILL.md"), []byte("---\nname: dup-existing\ndescription: dup existing\n---\n# dup\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scanOptsExistDup := scanOpts
	scanOptsExistDup.RepoRoot = repoExistDup
	planExistDup, err := adopt.Scan(ctx, scanOptsExistDup)
	if err != nil {
		t.Fatalf("Scan exist dup frontmatter: %v", err)
	}
	for i := range planExistDup.Items {
		if planExistDup.Items[i].Category == "skill" {
			planExistDup.Items[i].SelectedAction = "migrate_local"
		}
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOptsExistDup,
		DataDir:      dataDir,
		ApprovedPlan: &planExistDup,
	}); err == nil || !strings.Contains(err.Error(), "share frontmatter name") {
		t.Fatalf("expected existing local-skills frontmatter collision refusal, got %v", err)
	}

	// Part D: Nested symlink inside unmanaged skill bundle surfaces during Scan, unlinks cleanly on Apply, and restores.
	repoNested := filepath.Join(root, "repo-nested-symlink")
	bundleRefs := filepath.Join(repoNested, ".claude", "skills", "bundle-link", "references")
	if err := os.MkdirAll(bundleRefs, 0o755); err != nil {
		t.Fatal(err)
	}
	bundleSkillMD := filepath.Join(repoNested, ".claude", "skills", "bundle-link", "SKILL.md")
	if err := os.WriteFile(bundleSkillMD, []byte("---\nname: bundle-link\ndescription: bundle with link\n---\n# bundle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nestedLink := filepath.Join(bundleRefs, "link.md")
	if err := os.Symlink(outsideFile, nestedLink); err != nil {
		t.Fatal(err)
	}
	scanOptsNested := scanOpts
	scanOptsNested.RepoRoot = repoNested
	planNested, err := adopt.Scan(ctx, scanOptsNested)
	if err != nil {
		t.Fatalf("Scan nested symlink: %v", err)
	}
	foundNested := false
	for _, it := range planNested.Items {
		if it.Category == "symlink" && it.SelectedAction == "unlink" && it.Target == nestedLink && it.SymlinkTarget == outsideFile {
			foundNested = true
		}
	}
	if !foundNested {
		t.Fatalf("expected nested symlink item surfaced in Scan, got %+v", planNested.Items)
	}
	repNested, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOptsNested, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Apply nested symlink unlink: %v", err)
	}
	if _, err := os.Lstat(nestedLink); !os.IsNotExist(err) {
		t.Fatalf("expected nested symlink unlinked, err=%v", err)
	}
	if _, err := os.Stat(bundleSkillMD); err != nil {
		t.Fatalf("expected SKILL.md preserved: %v", err)
	}
	if _, err := os.ReadFile(outsideFile); err != nil {
		t.Fatalf("expected outside target preserved: %v", err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, repNested.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine nested symlink: %v", err)
	}
	if got, err := os.Readlink(nestedLink); err != nil || got != outsideFile {
		t.Fatalf("expected restored nested symlink -> %q, got %q err=%v", outsideFile, got, err)
	}
}

func TestAdoptApplyWithoutSyncRegistersRepoInReposJSON(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "adopted-service")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{home, repo, dataDir, cfgDir, filepath.Join(repo, ".claude")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: local\npublic_repo: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Legacy broken hook gives Stage 1 an item to quarantine and commit without --sync.
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"bash scripts/missing.sh"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		GOOS:    "darwin",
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

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New(), codex.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for i := range plan.Items {
		if plan.Items[i].Category == "hook" {
			plan.Items[i].SelectedAction = "strip"
		}
	}

	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &plan,
		RunSync:      false,
	})
	if err != nil {
		t.Fatalf("Apply without sync: %v", err)
	}
	if rep.Stage2Ran {
		t.Fatal("expected Stage2Ran=false when RunSync=false")
	}

	reg, err := repos.Load(dataDir)
	if err != nil {
		t.Fatalf("repos.Load: %v", err)
	}
	if len(reg.Repos) != 1 {
		t.Fatalf("expected 1 repo in repos.json after adopt without --sync, got %+v", reg.Repos)
	}
	if reg.Repos[0].Slug != "adopted-service" || reg.Repos[0].Projection != "local" || !reg.Repos[0].PublicRepo {
		t.Fatalf("unexpected repos.json entry: %+v", reg.Repos[0])
	}
}

func testResolver(home, cfgDir, dataDir string) paths.Resolver {
	return paths.Resolver{
		GOOS:    runtime.GOOS,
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
}

func setupOverlayAdoptRule(t *testing.T, cfgDir, overlayRoot, overlayName, ruleYAML string, trusted bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(overlayRoot, "adopt-rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overlayRoot, "adopt-rules", "rules.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	prof := fmt.Sprintf("version: 1\noverlays:\n  - name: %s\n    path: %s\n    trusted_adopt_rules: %t\n", overlayName, overlayRoot, trusted)
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(prof), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptMergesDuplicateMCPsAndProtectsPlaintextSecrets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{home, repo, dataDir, cfgDir, overlayDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	const canary = "mcp-secret-canary-424242"
	// .mcp.json: broken+secret server AND overlap server matched by trusted overlay strip.
	mcpJSON := `{
  "mcpServers": {
    "broken-secret": {
      "command": "scripts/deleted-mcp.sh",
      "env": {"API_SECRET": "` + canary + `"}
    },
    "legacy-memory": {
      "command": "sh",
      "args": ["-c", "echo ok"]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(mcpJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// opencode.jsonc with BOTH legacy `mcp` section AND `mcp.servers` section + comment preservation.
	opencodeJSONC := `{
  // preserve user comment
  "mcp": {
    "legacy-memory": {"command": ["sh", "-c", "echo legacy"]},
    "servers": {
      "keep-me": {"command": ["sh", "-c", "echo keep"]}
    }
  }
}`
	if err := os.WriteFile(filepath.Join(repo, "opencode.jsonc"), []byte(opencodeJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
mcp_servers:
  - name: broken-secret
    reason: deprecated secret-bearing MCP
    default_action: strip
  - name: legacy-memory
    reason: replaced by opskit mcp
    default_action: strip
`, true)

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New(), opencode.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON: %v\n%s", err, string(rawPlan))
	}
	if strings.Contains(string(rawPlan), canary) {
		t.Fatalf("AdoptionPlan leaked plaintext MCP secret!")
	}

	// Expect exactly 3 MCP items (no duplicates):
	// 1. .mcp.json broken-secret (merged broken + secret + overlay, forced keep!)
	// 2. .mcp.json legacy-memory (merged overlap + overlay -> strip)
	// 3. opencode.jsonc legacy-memory (merged overlap + overlay -> strip, MCPSectionPath=["mcp"])
	var mcpItems []adopt.Item
	for _, it := range plan.Items {
		if it.Category == "mcp" {
			mcpItems = append(mcpItems, it)
		}
	}
	if len(mcpItems) != 3 {
		t.Fatalf("expected 3 merged MCP items, got %d: %+v", len(mcpItems), mcpItems)
	}
	for _, it := range mcpItems {
		switch {
		case it.MCPName == "broken-secret":
			if it.Severity != "security" || it.SelectedAction != "keep" {
				t.Fatalf("broken-secret MUST remain severity=security and selected_action=keep even with overlay strip, got %+v", it)
			}
			if !strings.Contains(it.Evidence, "target missing") || !strings.Contains(it.Evidence, "API_SECRET") || !strings.Contains(it.Evidence, "deprecated secret-bearing MCP") {
				t.Fatalf("expected merged evidence on broken-secret, got %q", it.Evidence)
			}
		case it.MCPName == "legacy-memory" && strings.HasSuffix(it.Target, "opencode.jsonc"):
			if it.SelectedAction != "strip" {
				t.Fatalf("expected opencode legacy-memory upgraded to strip, got %+v", it)
			}
			if !slices.Equal(it.MCPSectionPath, []string{"mcp"}) {
				t.Fatalf("expected MCPSectionPath=[mcp], got %v", it.MCPSectionPath)
			}
		case it.MCPName == "legacy-memory" && strings.HasSuffix(it.Target, ".mcp.json"):
			if it.SelectedAction != "strip" {
				t.Fatalf("expected .mcp.json legacy-memory upgraded to strip, got %+v", it)
			}
			if !slices.Equal(it.MCPSectionPath, []string{"mcpServers"}) {
				t.Fatalf("expected MCPSectionPath=[mcpServers], got %v", it.MCPSectionPath)
			}
		default:
			t.Fatalf("unexpected MCP item: %+v", it)
		}
	}

	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOpts, DataDir: dataDir}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	afterOpenCode, err := os.ReadFile(filepath.Join(repo, "opencode.jsonc"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterOpenCode), "legacy-memory") {
		t.Fatalf("opencode legacy-memory was not stripped:\n%s", string(afterOpenCode))
	}
	if !strings.Contains(string(afterOpenCode), "// preserve user comment") || !strings.Contains(string(afterOpenCode), "keep-me") {
		t.Fatalf("opencode comment or servers.keep-me lost:\n%s", string(afterOpenCode))
	}
	afterMCP, err := os.ReadFile(filepath.Join(repo, ".mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterMCP), "broken-secret") {
		t.Fatalf("secret-bearing MCP was stripped despite safety cap!\n%s", string(afterMCP))
	}
	if strings.Contains(string(afterMCP), "legacy-memory") {
		t.Fatalf(".mcp.json legacy-memory was not stripped:\n%s", string(afterMCP))
	}
}

func TestAdoptOverlayPathsEnrichBuiltinRuleAndSkillPreservingMigrateLocal(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{
		home, dataDir, cfgDir, overlayDir,
		filepath.Join(repo, ".claude", "rules"),
		filepath.Join(repo, ".claude", "skills", "custom-skill"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rulePath := filepath.Join(repo, ".claude", "rules", "legacy.md")
	if err := os.WriteFile(rulePath, []byte("# Legacy Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(repo, ".claude", "skills", "custom-skill")
	if err := os.WriteFile(filepath.Join(skillPath, "SKILL.md"), []byte("---\nname: custom-skill\ndescription: Custom skill.\n---\n# Body\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
paths:
  - path: .claude/rules/legacy.md
    scope: repo
    reason: replaced by opskit go pack
    replacement_pack: go
    default_action: quarantine
  - path: .claude/skills/custom-skill
    scope: repo
    reason: deprecated team skill
    default_action: quarantine
`, true)

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(plan.Items) != 2 {
		t.Fatalf("expected 2 enriched items (no duplicate legacy_path items), got %d: %+v", len(plan.Items), plan.Items)
	}
	for _, it := range plan.Items {
		if it.Source != "overlay:fleet-test" {
			t.Fatalf("expected source=overlay:fleet-test, got %+v", it)
		}
		if it.SelectedAction != "quarantine" {
			t.Fatalf("expected trusted overlay upgrade to SelectedAction=quarantine, got %+v", it)
		}
		if !slices.Contains(it.AllowedActions, "migrate_local") {
			t.Fatalf("expected migrate_local preserved in AllowedActions, got %+v", it.AllowedActions)
		}
		if !strings.Contains(it.Evidence, "; ") {
			t.Fatalf("expected merged evidence, got %q", it.Evidence)
		}
	}
}

func TestAdoptCrossHarnessSkillGroupingApplyAndRestore(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{
		home, dataDir, cfgDir,
		filepath.Join(repo, ".claude", "skills", "shared-skill"),
		filepath.Join(repo, ".codex", "skills", "shared-skill"),
		filepath.Join(repo, ".kimi", "skills", "shared-skill"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	skillBody := "---\nname: shared-skill\ndescription: Shared skill across harnesses.\n---\n# Shared\n"
	claudeSkill := filepath.Join(repo, ".claude", "skills", "shared-skill")
	codexSkill := filepath.Join(repo, ".codex", "skills", "shared-skill")
	kimiSkill := filepath.Join(repo, ".kimi", "skills", "shared-skill")
	for _, dir := range []string{claudeSkill, codexSkill, kimiSkill} {
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(skillBody), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New(), codex.New(), kimi.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON cross-harness skill plan: %v\n%s", err, string(rawPlan))
	}
	if len(plan.Items) != 1 || plan.Items[0].Category != "skill" {
		t.Fatalf("expected 1 grouped skill item, got %+v", plan.Items)
	}
	it := plan.Items[0]
	if it.Target != claudeSkill {
		t.Fatalf("expected .claude/skills/... preferred as primary Target, got %q", it.Target)
	}
	wantDups := []string{codexSkill, kimiSkill}
	if !slices.Equal(it.DuplicatePaths, wantDups) {
		t.Fatalf("expected DuplicatePaths=%v, got %v", wantDups, it.DuplicatePaths)
	}

	// Verify MergeApprovedPlan preserves DuplicatePaths from fresh scan even if omitted in approved.
	strippedApproved := plan
	strippedApproved.Items = []adopt.Item{{
		ID:             it.ID,
		SelectedAction: "quarantine",
	}}
	merged, err := adopt.MergeApprovedPlan(plan, strippedApproved)
	if err != nil {
		t.Fatalf("MergeApprovedPlan: %v", err)
	}
	if !slices.Equal(merged.Items[0].DuplicatePaths, wantDups) {
		t.Fatalf("MergeApprovedPlan lost DuplicatePaths: got %v", merged.Items[0].DuplicatePaths)
	}

	// 1. Quarantine ALL 3 copies and RestoreQuarantine restores ALL 3 copies.
	repQ, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &strippedApproved,
	})
	if err != nil {
		t.Fatalf("Apply quarantine: %v", err)
	}
	if repQ.AppliedCount != 3 {
		t.Fatalf("expected AppliedCount=3 (one per copy), got %d", repQ.AppliedCount)
	}
	for _, dir := range []string{claudeSkill, codexSkill, kimiSkill} {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatalf("expected %s quarantined, err=%v", dir, err)
		}
	}
	if _, err := adopt.RestoreQuarantine(dataDir, repQ.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine quarantine: %v", err)
	}
	for _, dir := range []string{claudeSkill, codexSkill, kimiSkill} {
		if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
			t.Fatalf("expected %s restored, err=%v", dir, err)
		}
	}

	// 2. migrate_local migrates once into .opskit/local-skills/shared-skill, quarantines ALL 3 copies, and restores ALL 3.
	migApproved := plan
	migApproved.Items = []adopt.Item{{ID: it.ID, SelectedAction: "migrate_local"}}
	repM, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &migApproved,
	})
	if err != nil {
		t.Fatalf("Apply migrate_local: %v", err)
	}
	localDest := filepath.Join(repo, ".opskit", "local-skills", "shared-skill")
	if _, err := os.Stat(filepath.Join(localDest, "SKILL.md")); err != nil {
		t.Fatalf("expected migrated local-skill at %s: %v", localDest, err)
	}
	for _, dir := range []string{claudeSkill, codexSkill, kimiSkill} {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatalf("expected %s moved after migrate_local, err=%v", dir, err)
		}
	}
	if _, err := adopt.RestoreQuarantine(dataDir, repM.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine migrate_local: %v", err)
	}
	if _, err := os.Lstat(localDest); !os.IsNotExist(err) {
		t.Fatalf("expected migrated local-skill removed on restore, err=%v", err)
	}
	for _, dir := range []string{claudeSkill, codexSkill, kimiSkill} {
		if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
			t.Fatalf("expected %s restored after migrate_local rollback: %v", dir, err)
		}
	}
}

func TestAdoptFlatAndLowercaseSkillsAndUniformSymlinkSurfacing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink fixture")
	}
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{
		home, dataDir, cfgDir, overlayDir,
		filepath.Join(repo, ".claude", "skills", "lower-skill"),
		filepath.Join(repo, ".claude", "skills", "locked-link-target"),
		filepath.Join(repo, ".claude", "commands"),
		filepath.Join(repo, ".kimi"),
		filepath.Join(repo, ".kimi-code"),
		filepath.Join(repo, ".opskit"),
		filepath.Join(repo, "shared-opencode", "skills"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Flat *.md skills (one without frontmatter, one with valid frontmatter).
	if err := os.WriteFile(filepath.Join(repo, ".claude", "skills", "skill_react-lua.md"), []byte("# React Lua guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "skills", "valid-flat.md"), []byte("---\nname: valid-flat\ndescription: Flat valid skill.\n---\n# Body\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Lowercase skill.md directory.
	if err := os.WriteFile(filepath.Join(repo, ".claude", "skills", "lower-skill", "skill.md"), []byte("---\nname: lower-skill\ndescription: Lower.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Locked skill dir replaced by symlink (must STILL emit symlink unlink item even though SKILL.md is in kit.lock).
	lockedLink := filepath.Join(repo, ".claude", "skills", "locked-skill")
	if err := os.Symlink("locked-link-target", lockedLink); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "skills", "locked-link-target", "SKILL.md"), []byte("---\nname: locked-link-target\ndescription: Target.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lockJSON := `{"version":1,"entries":{".claude/skills/locked-skill/SKILL.md":{"sha256":"abc","adapter":"claude","mode":"file"}}}`
	if err := os.WriteFile(filepath.Join(repo, ".opskit", "kit.lock"), []byte(lockJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlinked surfaces: .mcp.json, .claude/settings.local.json, .kimi/skills, .kimi-code/skills, .opencode ancestor, overlay path symlink.
	if err := os.WriteFile(filepath.Join(repo, ".claude", "mcp.json"), []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".claude/mcp.json", filepath.Join(repo, ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("settings.json", filepath.Join(repo, ".claude", "settings.local.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../.claude/skills", filepath.Join(repo, ".kimi", "skills")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../.claude/skills", filepath.Join(repo, ".kimi-code", "skills")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("shared-opencode", filepath.Join(repo, ".opencode")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside.md", filepath.Join(repo, ".claude", "commands", "old.md")); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
paths:
  - path: .claude/commands/*.md
    scope: repo
    reason: legacy command
`, true)

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New(), kimi.New(), opencode.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, _ := json.Marshal(plan)
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON: %v", err)
	}

	symlinks := map[string]bool{}
	skills := map[string]adopt.Item{}
	for _, it := range plan.Items {
		switch it.Category {
		case "symlink":
			if it.SelectedAction != "unlink" {
				t.Fatalf("expected symlink SelectedAction=unlink, got %+v", it)
			}
			symlinks[filepath.Clean(it.Target)] = true
		case "skill":
			skills[it.SkillName] = it
		}
	}

	wantSymlinks := []string{
		filepath.Join(repo, ".mcp.json"),
		filepath.Join(repo, ".claude", "settings.local.json"),
		filepath.Join(repo, ".kimi", "skills"),
		filepath.Join(repo, ".kimi-code", "skills"),
		filepath.Join(repo, ".opencode"),
		filepath.Join(repo, ".claude", "skills", "locked-skill"),
		filepath.Join(repo, ".claude", "commands", "old.md"),
	}
	for _, want := range wantSymlinks {
		if !symlinks[filepath.Clean(want)] {
			t.Fatalf("expected symlink %s surfaced in plan; got %+v", want, symlinks)
		}
	}

	if flatNoFM, ok := skills["skill_react-lua"]; !ok || slices.Contains(flatNoFM.AllowedActions, "migrate_local") || !slices.Contains(flatNoFM.AllowedActions, "quarantine") {
		t.Fatalf("expected flat skill_react-lua without migrate_local, got %+v", flatNoFM)
	}
	if flatValid, ok := skills["valid-flat"]; !ok || !slices.Contains(flatValid.AllowedActions, "migrate_local") {
		t.Fatalf("expected valid-flat with migrate_local, got %+v", flatValid)
	}
	if lower, ok := skills["lower-skill"]; !ok || slices.Contains(lower.AllowedActions, "migrate_local") || !strings.Contains(lower.ReplacementHint, "SKILL.md") {
		t.Fatalf("expected lower-skill with SKILL.md hint and no migrate_local, got %+v", lower)
	}

	// Test migrate_local on valid-flat.md + RestoreQuarantine round trip.
	migPlan := plan
	migPlan.Items = []adopt.Item{{ID: skills["valid-flat"].ID, SelectedAction: "migrate_local"}}
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &migPlan,
	})
	if err != nil {
		t.Fatalf("Apply flat migrate_local: %v", err)
	}
	migratedMD := filepath.Join(repo, ".opskit", "local-skills", "valid-flat", "SKILL.md")
	if _, err := os.Stat(migratedMD); err != nil {
		t.Fatalf("expected flat skill migrated to %s: %v", migratedMD, err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine flat migrate_local: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(repo, ".opskit", "local-skills", "valid-flat")); !os.IsNotExist(err) {
		t.Fatalf("expected migrated flat skill dir removed on restore, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "skills", "valid-flat.md")); err != nil {
		t.Fatalf("expected original valid-flat.md restored: %v", err)
	}
}

func TestAdoptInboundReferenceGuardAndFileCount(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{
		home, dataDir, cfgDir, overlayDir,
		filepath.Join(repo, ".claude", "memory-sync"),
		filepath.Join(repo, ".claude", "doc-only"),
		filepath.Join(repo, ".claude", "stripped-only"),
		filepath.Join(repo, "scripts"),
		filepath.Join(repo, ".githooks"),
		filepath.Join(repo, ".github", "workflows"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Legacy dirs with files (test FileCount).
	for i := 0; i < 3; i++ {
		p := filepath.Join(repo, ".claude", "memory-sync", fmt.Sprintf("f%d.txt", i))
		if err := os.WriteFile(p, []byte("sync\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "doc-only", "note.txt"), []byte("doc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "stripped-only", "hook.txt"), []byte("hook\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "legacy-manifest.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 10 executable references to .claude/memory-sync wired 1-hop from .github/workflows/ci.yml (tests 8-item cap + "... (+2 more)" and auto-cap to keep).
	var wfSteps strings.Builder
	wfSteps.WriteString("on:\n  push:\njobs:\n  check:\n    steps:\n")
	for i := 0; i < 10; i++ {
		relScript := fmt.Sprintf("scripts/job-%02d.sh", i)
		sp := filepath.Join(repo, filepath.FromSlash(relScript))
		if err := os.WriteFile(sp, []byte("#!/bin/sh\nbash .claude/memory-sync/f0.txt\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&wfSteps, "      - run: bash %s\n", relScript)
	}
	if err := os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte(wfSteps.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	// Unrelated word/suffix in scripts/ should NOT trigger legacy-manifest.json!
	if err := os.WriteFile(filepath.Join(repo, "scripts", "unrelated.sh"), []byte("#!/bin/sh\necho my-legacy-manifest.json legacy-manifest.json.bak\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Doc-only reference in CLAUDE.md to .claude/doc-only (should NOT block quarantine).
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("See `.claude/doc-only/note.txt` for historical notes.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Broken hook marked strip in .claude/settings.json referencing .claude/stripped-only (must NOT block quarantine!).
	settings := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"bash .claude/stripped-only/missing.sh"}]}]}}`
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
paths:
  - path: .claude/memory-sync
    scope: repo
    reason: legacy memory sync
    default_action: quarantine
  - path: .claude/doc-only
    scope: repo
    reason: legacy doc-only dir
    default_action: quarantine
  - path: .claude/stripped-only
    scope: repo
    reason: legacy hook-only dir
    default_action: quarantine
  - path: legacy-manifest.json
    scope: repo
    reason: legacy root config
    default_action: quarantine
`, true)

	plan, err := adopt.Scan(ctx, adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New()},
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, _ := json.Marshal(plan)
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON: %v", err)
	}

	byTarget := map[string]adopt.Item{}
	for _, it := range plan.Items {
		byTarget[filepath.Clean(it.Target)] = it
	}

	memSync := byTarget[filepath.Join(repo, ".claude", "memory-sync")]
	if memSync.FileCount != 3 || !strings.Contains(memSync.Evidence, "3 files") {
		t.Fatalf("expected FileCount=3 and file count in evidence, got %+v", memSync)
	}
	if memSync.SelectedAction != "keep" || !slices.Contains(memSync.AllowedActions, "quarantine") {
		t.Fatalf("expected executable ref to auto-cap SelectedAction=keep while preserving quarantine in AllowedActions, got %+v", memSync)
	}
	if len(memSync.ReferencedBy) != 9 || memSync.ReferencedBy[8] != "... (+2 more)" {
		t.Fatalf("expected 8 refs + '... (+2 more)', got %v", memSync.ReferencedBy)
	}

	docOnly := byTarget[filepath.Join(repo, ".claude", "doc-only")]
	if docOnly.SelectedAction != "quarantine" || !slices.Equal(docOnly.ReferencedBy, []string{"CLAUDE.md"}) {
		t.Fatalf("doc-only ref must not block quarantine, got %+v", docOnly)
	}

	strippedOnly := byTarget[filepath.Join(repo, ".claude", "stripped-only")]
	if strippedOnly.SelectedAction != "quarantine" || len(strippedOnly.ReferencedBy) != 0 {
		t.Fatalf("stripped hook must NOT count as active inbound reference, got %+v", strippedOnly)
	}

	rootOps := byTarget[filepath.Join(repo, "legacy-manifest.json")]
	if rootOps.SelectedAction != "quarantine" || len(rootOps.ReferencedBy) != 0 {
		t.Fatalf("unrelated word/suffix must NOT trigger inbound reference guard, got %+v", rootOps)
	}
}

func TestAdoptFastSameFSQuarantineNestedSymlinkRejectAndRestore(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	legacyDir := filepath.Join(repo, ".claude", "legacy-tree")
	for _, d := range []string{home, dataDir, cfgDir, overlayDir, filepath.Join(legacyDir, "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	scriptFile := filepath.Join(legacyDir, "sub", "tool.sh")
	if err := os.WriteFile(scriptFile, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
paths:
  - path: .claude/legacy-tree
    scope: repo
    reason: legacy tree
    default_action: quarantine
`, true)

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New()},
	}

	// Negative control: nested symlink inside directory MUST be rejected before rename!
	if runtime.GOOS != "windows" {
		badLink := filepath.Join(legacyDir, "sub", "bad-link")
		if err := os.Symlink("/etc/hosts", badLink); err != nil {
			t.Fatal(err)
		}
		if _, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOpts, DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected nested symlink refusal before quarantine, got %v", err)
		}
		_ = os.Remove(badLink)
	}

	// Fast same-FS rename quarantine + symmetric RestoreQuarantine!
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{ScanOptions: scanOpts, DataDir: dataDir})
	if err != nil {
		t.Fatalf("Apply same-FS quarantine: %v", err)
	}
	if _, err := os.Lstat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("expected legacyDir moved to quarantine, err=%v", err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine: %v", err)
	}
	got, err := os.ReadFile(scriptFile)
	if err != nil || string(got) != "#!/bin/sh\necho ok\n" {
		t.Fatalf("expected restored scriptFile intact, got %q err=%v", string(got), err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(scriptFile); err != nil || info.Mode()&0o111 == 0 {
			t.Fatalf("restored scriptFile lost exec perm: %v", info.Mode())
		}
	}
}

func TestAdoptGitHooksPrePushBrokenTargetsAndSettingsLocalPerm(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{
		home, dataDir, cfgDir, overlayDir,
		filepath.Join(repo, ".githooks"),
		filepath.Join(repo, ".git", "hooks"),
		filepath.Join(repo, ".claude"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}

	// Preserve existing YAML comments in .opskit.yaml.
	opskitYAML := "# team header comment\nversion: 1\nprofile: standard\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Healthy strict-argv .githooks/pre-push -> chain into policy.pre_push_commands.
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "pre-push"), []byte("#!/bin/sh\ngo test ./...\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 2. Broken .githooks/pre-commit (references missing legacy/library/check.sh) -> MUST refuse chain!
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "pre-commit"), []byte("#!/bin/sh\nbash legacy/library/check.sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 3. Broken .githooks/post-commit -> Severity: broken, SelectedAction: keep.
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "post-commit"), []byte("#!/bin/sh\npython3 legacy/library/post.py\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 4. Executable .git/hooks/pre-push while core.hooksPath is unset -> informational git_hook item + warning.
	if err := os.WriteFile(filepath.Join(repo, ".git", "hooks", "pre-push"), []byte("#!/bin/sh\necho local\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 5. .claude/settings.local.json (0600, InspectOnly) with broken hook + overlay substring hook + healthy sibling.
	localSecretCanary := "local-secret-canary-777"
	localSettings := `{
  "localCanary": "` + localSecretCanary + `",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [
        {"type": "command", "command": "bash scripts/missing-local.sh"},
        {"type": "command", "command": "legacy-runner check"},
        {"type": "command", "command": "echo keep-local-sibling"}
      ]}
    ]
  }
}`
	localSettingsPath := filepath.Join(repo, ".claude", "settings.local.json")
	if err := os.WriteFile(localSettingsPath, []byte(localSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
hook_substrings:
  - substring: legacy-runner
    reason: deprecated local runner hook
    default_action: strip
`, true)

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON: %v", err)
	}
	if strings.Contains(string(rawPlan), localSecretCanary) {
		t.Fatalf("Plan JSON leaked settings.local.json canary!")
	}

	var sawPrePushChain, sawPreCommitBroken, sawPostCommitBroken, sawGitHooksPrePushInfo bool
	localHookStrips := 0
	for _, it := range plan.Items {
		switch {
		case it.Category == "git_hook" && strings.HasSuffix(it.Target, filepath.Join(".githooks", "pre-push")):
			if it.SelectedAction != "chain" || it.PrePushCommand == nil || it.PreCommitCommand != nil {
				t.Fatalf("expected .githooks/pre-push chain with PrePushCommand, got %+v", it)
			}
			sawPrePushChain = true
		case it.Category == "git_hook" && strings.HasSuffix(it.Target, filepath.Join(".githooks", "pre-commit")):
			if it.Severity != "broken" || it.SelectedAction != "keep" || slices.Contains(it.AllowedActions, "chain") {
				t.Fatalf("expected broken .githooks/pre-commit to refuse chain, got %+v", it)
			}
			sawPreCommitBroken = true
		case it.Category == "git_hook" && strings.HasSuffix(it.Target, filepath.Join(".githooks", "post-commit")):
			if it.Severity != "broken" || it.SelectedAction != "keep" {
				t.Fatalf("expected broken .githooks/post-commit keep, got %+v", it)
			}
			sawPostCommitBroken = true
		case it.Category == "git_hook" && strings.HasSuffix(it.Target, filepath.Join(".git", "hooks", "pre-push")):
			if it.Severity != "info" || it.SelectedAction != "keep" {
				t.Fatalf("expected .git/hooks/pre-push info keep, got %+v", it)
			}
			sawGitHooksPrePushInfo = true
		case it.Category == "hook" && it.Target == localSettingsPath:
			if it.SelectedAction != "strip" || slices.Contains(it.AllowedActions, "quarantine") {
				t.Fatalf("settings.local.json hook must only strip/keep, got %+v", it)
			}
			localHookStrips++
		}
	}
	if !sawPrePushChain || !sawPreCommitBroken || !sawPostCommitBroken || !sawGitHooksPrePushInfo || localHookStrips != 2 {
		t.Fatalf("missing expected findings: prePush=%v preCommitBroken=%v postCommitBroken=%v gitHooksInfo=%v localHooks=%d\nplan=%s",
			sawPrePushChain, sawPreCommitBroken, sawPostCommitBroken, sawGitHooksPrePushInfo, localHookStrips, string(rawPlan))
	}

	// Custom shell logic in .githooks/pre-push must advise policy.pre_push_commands (never pre_commit_commands).
	customRepo := filepath.Join(root, "repo-custom-prepush")
	if err := os.MkdirAll(filepath.Join(customRepo, ".githooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customRepo, ".githooks", "pre-push"), []byte("#!/bin/sh\nif [ -f foo ]; then echo hi; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPlan, err := adopt.Scan(ctx, adopt.ScanOptions{RepoRoot: customRepo, HomeDir: home, Scope: adopt.ScopeRepo, Resolver: scanOpts.Resolver})
	if err != nil {
		t.Fatalf("Scan custom pre-push: %v", err)
	}
	if len(customPlan.Items) != 1 || !strings.Contains(customPlan.Items[0].Evidence, "policy.pre_push_commands") || strings.Contains(customPlan.Items[0].Evidence, "pre_commit_commands") {
		t.Fatalf("custom .githooks/pre-push must advise policy.pre_push_commands, got %+v", customPlan.Items)
	}

	// Apply Stage 1 on main fixture (with TrustHooks=true).
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
		TrustHooks:  true,
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Verify .opskit.yaml preserved header comment and wrote policy.pre_push_commands.
	opskitBytes, err := os.ReadFile(filepath.Join(repo, ".opskit.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(opskitBytes), "# team header comment") {
		t.Fatalf("expected .opskit.yaml comment preserved:\n%s", string(opskitBytes))
	}
	cfg, err := formats.LoadOpskitYAML(opskitBytes)
	if err != nil {
		t.Fatalf("LoadOpskitYAML: %v", err)
	}
	if cfg.Policy == nil || len(cfg.Policy.PrePushCommands) != 1 || cfg.Policy.PrePushCommands[0].Name != "go" {
		t.Fatalf("expected chained pre_push_commands, got %+v", cfg.Policy)
	}
	trusted, _, err := gitgate.VerifyTrustedHooksAll(dataDir, repo, cfg.Policy.PreCommitCommands, cfg.Policy.PrePushCommands)
	if err != nil || !trusted {
		t.Fatalf("expected trusted-hooks.json pinned with pre_push_commands, trusted=%v err=%v", trusted, err)
	}

	// Verify .claude/settings.local.json stripped ONLY the 2 matched hooks, kept sibling & canary, and preserved 0600 perm!
	afterLocal, err := os.ReadFile(localSettingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterLocal), "missing-local.sh") || strings.Contains(string(afterLocal), "legacy-runner") {
		t.Fatalf("settings.local.json matched hooks were not stripped:\n%s", string(afterLocal))
	}
	if !strings.Contains(string(afterLocal), "echo keep-local-sibling") || !strings.Contains(string(afterLocal), localSecretCanary) {
		t.Fatalf("settings.local.json sibling or key lost:\n%s", string(afterLocal))
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(localSettingsPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected settings.local.json perm 0600 preserved, got %v err=%v", info.Mode().Perm(), err)
		}
	}
}

func TestAdoptOpenCodeDualSectionSameServerAndEmptyGitHookArg(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{home, repo, dataDir, cfgDir, filepath.Join(repo, ".githooks")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// OpenCode config defining the SAME overlapping MCP name in BOTH mcp.servers.<name> and mcp.<name>.
	opencodeJSONC := `{
  // Keep user comment
  "mcp": {
    "shared-memory": {"command": ["sh", "-c", "echo legacy"]},
    "servers": {
      "shared-memory": {"command": ["sh", "-c", "echo primary"]},
      "keep-me": {"command": ["sh", "-c", "echo keep"]}
    }
  }
}`
	opencodePath := filepath.Join(repo, "opencode.jsonc")
	if err := os.WriteFile(opencodePath, []byte(opencodeJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	// .githooks/pre-commit with an empty quoted argument `""` must fall back to keep (never emit empty argv item).
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "pre-commit"), []byte("#!/bin/sh\ngrep \"\" README.md\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{opencode.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON failed: %v\n%s", err, string(rawPlan))
	}

	var mcpItems []adopt.Item
	var gitHookItems []adopt.Item
	for _, it := range plan.Items {
		switch it.Category {
		case "mcp":
			mcpItems = append(mcpItems, it)
		case "git_hook":
			gitHookItems = append(gitHookItems, it)
		}
	}
	if len(mcpItems) != 2 {
		t.Fatalf("expected 2 distinct MCP items for dual-section OpenCode server, got %d: %+v", len(mcpItems), mcpItems)
	}
	if mcpItems[0].ID == mcpItems[1].ID {
		t.Fatalf("dual-section OpenCode MCP items collided on ID: %+v", mcpItems)
	}
	if len(gitHookItems) != 1 || gitHookItems[0].SelectedAction != "keep" || slices.Contains(gitHookItems[0].AllowedActions, "chain") || gitHookItems[0].PreCommitCommand != nil {
		t.Fatalf("expected empty-arg pre-commit hook to fall back to keep without chain, got %+v", gitHookItems)
	}

	// Approve stripping both OpenCode dual-section entries and verify mcp.servers.keep-me survives.
	approved := plan
	approved.Items = make([]adopt.Item, len(mcpItems))
	for i, it := range mcpItems {
		approved.Items[i] = adopt.Item{ID: it.ID, SelectedAction: "strip"}
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:  scanOpts,
		DataDir:      dataDir,
		ApprovedPlan: &approved,
	}); err != nil {
		t.Fatalf("Apply dual-section strip: %v", err)
	}
	after, err := os.ReadFile(opencodePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(after), "shared-memory") {
		t.Fatalf("expected both shared-memory entries stripped:\n%s", string(after))
	}
	if !strings.Contains(string(after), "// Keep user comment") || !strings.Contains(string(after), "keep-me") {
		t.Fatalf("expected comment and mcp.servers.keep-me preserved:\n%s", string(after))
	}
}

func TestAdoptOverlayChildBeforeParentCoalescingAndInboundGuardOnRuleSkill(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{
		home, dataDir, cfgDir, overlayDir,
		filepath.Join(repo, ".claude", "legacy", "sub"),
		filepath.Join(repo, ".claude", "rules"),
		filepath.Join(repo, ".claude", "skills", "team-helper"),
		filepath.Join(repo, ".codex", "skills", "team-helper"),
		filepath.Join(repo, ".claude"),
		filepath.Join(repo, "scripts"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(repo, ".claude", "legacy", "sub", "item.txt"), []byte("legacy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rulePath := filepath.Join(repo, ".claude", "rules", "legacy-rule.md")
	if err := os.WriteFile(rulePath, []byte("# Legacy Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillBody := "---\nname: team-helper\ndescription: Team helper.\n---\n# Team\n"
	claudeSkill := filepath.Join(repo, ".claude", "skills", "team-helper")
	codexSkill := filepath.Join(repo, ".codex", "skills", "team-helper")
	for _, dir := range []string{claudeSkill, codexSkill} {
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(skillBody), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Executable script (wired 1-hop via Makefile) references both the rule and the duplicate skill copy (.codex/skills/team-helper).
	if err := os.WriteFile(filepath.Join(repo, "Makefile"), []byte("check:\n\tbash scripts/check.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "scripts", "check.sh"), []byte("#!/bin/sh\ncat .claude/rules/legacy-rule.md .codex/skills/team-helper/SKILL.md\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Multi-matcher broken hook in .claude/settings.json also matched by overlay hook_substrings.
	settingsJSON := `{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "bash .claude/hooks/missing-multi.sh"}]},
      {"matcher": "Edit", "hooks": [{"type": "command", "command": "bash .claude/hooks/missing-multi.sh"}]}
    ]
  }
}`
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(settingsJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
paths:
  - path: .claude/legacy/sub
    scope: repo
    reason: child legacy path
    default_action: quarantine
  - path: .claude/legacy
    scope: repo
    reason: parent legacy dir
    default_action: quarantine
  - path: .claude/rules/legacy-rule.md
    scope: repo
    reason: deprecated rule
    default_action: quarantine
  - path: .claude/skills/team-helper
    scope: repo
    reason: deprecated skill
    default_action: quarantine
hook_substrings:
  - substring: missing-multi.sh
    reason: deprecated multi-matcher hook
    default_action: strip
`, true)

	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New(), codex.New()},
	}
	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON: %v", err)
	}

	var legacyItems []adopt.Item
	var ruleItem, skillItem, hookItem *adopt.Item
	for i := range plan.Items {
		it := &plan.Items[i]
		switch it.Category {
		case "legacy_path":
			legacyItems = append(legacyItems, *it)
		case "rule":
			ruleItem = it
		case "skill":
			skillItem = it
		case "hook":
			hookItem = it
		}
	}

	// Child-before-parent coalesced into .claude/legacy only.
	if len(legacyItems) != 1 || filepath.Clean(legacyItems[0].Target) != filepath.Join(repo, ".claude", "legacy") {
		t.Fatalf("expected child-before-parent coalesced into .claude/legacy, got %+v", legacyItems)
	}

	// Inbound guard fired on overlay-upgraded rule AND skill (including DuplicatePaths!).
	if ruleItem == nil || ruleItem.SelectedAction != "keep" || !slices.Contains(ruleItem.ReferencedBy, "scripts/check.sh") {
		t.Fatalf("expected inbound guard to cap rule quarantine to keep, got %+v", ruleItem)
	}
	if skillItem == nil || skillItem.SelectedAction != "keep" || !slices.Contains(skillItem.ReferencedBy, "scripts/check.sh") {
		t.Fatalf("expected inbound guard to cap skill quarantine to keep via DuplicatePaths, got %+v", skillItem)
	}

	// Multi-matcher hook matched by overlay preserved BOTH "2 matchers" and overlay evidence!
	if hookItem == nil || !strings.Contains(hookItem.Evidence, "2 matchers") || !strings.Contains(hookItem.Evidence, "deprecated multi-matcher hook") {
		t.Fatalf("expected multi-matcher hook to preserve matcher count + overlay evidence, got %+v", hookItem)
	}

	// Apply succeeds cleanly without ENOENT from child-before-parent ordering!
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(repo, ".claude", "legacy")); !os.IsNotExist(err) {
		t.Fatalf("expected .claude/legacy quarantined cleanly, err=%v", err)
	}
}

func TestAdoptKimiTOMLHookWithoutEventSymlinkedOpskitAndMachineKimiSkills(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink fixture")
	}
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	for _, d := range []string{
		home, dataDir, cfgDir,
		filepath.Join(repo, ".kimi"),
		filepath.Join(home, ".agents", "skills"),
		filepath.Join(home, ".kimi-code"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. kimi_toml [[hooks]] without event strips cleanly during Apply.
	kimiCfgPath := filepath.Join(repo, ".kimi", "config.toml")
	kimiTOML := `default_model = "kimi-k2"

[mcp_servers.custom]
command = "sh"

[[hooks]]
command = "bash scripts/missing-kimi.sh"

[[hooks]]
event = "Stop"
command = "echo healthy-kimi"
`
	if err := os.WriteFile(kimiCfgPath, []byte(kimiTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	scanKimiOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{kimi.New()},
	}
	kimiPlan, err := adopt.Scan(ctx, scanKimiOpts)
	if err != nil {
		t.Fatalf("Scan kimi_toml: %v", err)
	}
	rawKimiPlan, err := json.Marshal(kimiPlan)
	if err != nil {
		t.Fatal(err)
	}
	if err := formats.ValidateAdoptPlanJSON(rawKimiPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON kimi_toml: %v", err)
	}
	if len(kimiPlan.Items) != 1 || kimiPlan.Items[0].Category != "hook" || kimiPlan.Items[0].HookEvent != "" {
		t.Fatalf("expected 1 kimi_toml hook item with empty HookEvent, got %+v", kimiPlan.Items)
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanKimiOpts,
		DataDir:     dataDir,
	}); err != nil {
		t.Fatalf("Apply kimi_toml strip without event: %v", err)
	}
	afterKimi, err := os.ReadFile(kimiCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterKimi), "missing-kimi.sh") {
		t.Fatalf("expected kimi_toml hook without event stripped:\n%s", string(afterKimi))
	}
	if !strings.Contains(string(afterKimi), "healthy-kimi") || !strings.Contains(string(afterKimi), "[mcp_servers.custom]") {
		t.Fatalf("expected healthy kimi hook and mcp_servers preserved:\n%s", string(afterKimi))
	}

	// 2. Symlinked .opskit.yaml fails closed in pinRepoTrustedHooks during Apply(..., RunGitGate: true, TrustHooks: true).
	repoGate := filepath.Join(root, "repo-symlink-opskit")
	if err := os.MkdirAll(repoGate, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repoGate}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	realCfg := filepath.Join(repoGate, "real-opskit.yaml")
	if err := os.WriteFile(realCfg, []byte("version: 1\nprofile: standard\npolicy:\n  pre_commit_commands:\n    - name: echo\n      argv: [echo, ok]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real-opskit.yaml", filepath.Join(repoGate, ".opskit.yaml")); err != nil {
		t.Fatal(err)
	}
	gateRep, gateErr := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: adopt.ScanOptions{
			RepoRoot: repoGate,
			HomeDir:  home,
			Scope:    adopt.ScopeRepo,
			Resolver: testResolver(home, cfgDir, dataDir),
		},
		DataDir:    dataDir,
		RunGitGate: true,
		TrustHooks: true,
	})
	if gateErr == nil && gateRep.Stage2Error == "" {
		t.Fatalf("expected symlinked .opskit.yaml to fail closed in pinRepoTrustedHooks, got rep=%+v", gateRep)
	}
	if gateRep.Stage2Error != "" && !strings.Contains(gateRep.Stage2Error, "symlink") {
		t.Fatalf("expected symlink error in Stage2Error, got %q", gateRep.Stage2Error)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "trusted-hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("trusted-hooks.json must NOT be written for symlinked .opskit.yaml, err=%v", err)
	}

	// 3. ~/.kimi-code/skills machine symlink is surfaced by adopt --scope machine.
	kimiMachineSkills := filepath.Join(home, ".kimi-code", "skills")
	if err := os.Symlink("../.agents/skills", kimiMachineSkills); err != nil {
		t.Fatal(err)
	}
	machineOpts := adopt.ScanOptions{
		HomeDir:  home,
		Scope:    adopt.ScopeMachine,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{kimi.New()},
	}
	machinePlan, err := adopt.Scan(ctx, machineOpts)
	if err != nil {
		t.Fatalf("Scan machine kimi skills symlink: %v", err)
	}
	foundMachineSym := false
	for _, it := range machinePlan.Items {
		if it.Category == "symlink" && filepath.Clean(it.Target) == kimiMachineSkills && it.SelectedAction == "unlink" {
			foundMachineSym = true
		}
	}
	if !foundMachineSym {
		t.Fatalf("expected ~/.kimi-code/skills machine symlink surfaced, got %+v", machinePlan.Items)
	}
	machineRep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: machineOpts,
		DataDir:     dataDir,
	})
	if err != nil {
		t.Fatalf("Apply machine symlink unlink: %v", err)
	}
	if _, err := os.Lstat(kimiMachineSkills); !os.IsNotExist(err) {
		t.Fatalf("expected ~/.kimi-code/skills symlink unlinked, err=%v", err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, machineRep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine machine kimi symlink: %v", err)
	}
	if got, err := os.Readlink(kimiMachineSkills); err != nil || got != "../.agents/skills" {
		t.Fatalf("expected restored ~/.kimi-code/skills symlink -> ../.agents/skills, got %q err=%v", got, err)
	}
}

func TestAdoptContentSafetyWorkflowYAMLPacksAndRestoreDryRunParity(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(root, "cfg")
	overlayDir := filepath.Join(root, "ov")
	for _, d := range []string{
		home, dataDir, cfgDir, overlayDir,
		filepath.Join(repo, ".claude", "rules"),
		filepath.Join(repo, ".claude", "skills", "pr"),
		filepath.Join(repo, ".claude", "legacy-unref"),
		filepath.Join(repo, "scripts"),
		filepath.Join(repo, ".github", "workflows"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Plain-JS package.json mentioning "react" in description only, no tsconfig, plus workflow with paths-ignore.
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"js-svc","description":"not a react app","type":"module","scripts":{"lint":"eslint ."}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".github", "workflows", "deploy.yml"), []byte(`name: deploy
on:
  push:
    paths-ignore:
      - ".claude/**"
jobs:
  deploy:
    steps:
      - run: echo deploy
`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Orphaned unreferenced script referencing .claude/legacy-unref/file.txt must NOT block quarantine.
	if err := os.WriteFile(filepath.Join(repo, ".claude", "legacy-unref", "file.txt"), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "scripts", "orphan.sh"), []byte("#!/bin/sh\nbash .claude/legacy-unref/file.txt\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Repo-owned marker inside .claude/skills/pr/SKILL.md and default_action: keep rule + stock_markers mismatch.
	if err := os.WriteFile(filepath.Join(repo, ".claude", "skills", "pr", "SKILL.md"), []byte("---\nname: pr\ndescription: pr\n---\n<!-- PR_REPO_GATES_START -->\nPostgres gate\n<!-- PR_REPO_GATES_END -->\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "rules", "kept-by-default.md"), []byte("# Custom kept\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "rules", "custom-no-marker.md"), []byte("# Project-authored custom rule without markers\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "rules", "true-stock.md"), []byte("<!-- STOCK_V6_HEADER -->\nStock body\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	setupOverlayAdoptRule(t, cfgDir, overlayDir, "fleet-test", `version: 1
preserve_markers:
  - "REPO-OWNED"
  - "PR_REPO_GATES_START"
paths:
  - path: .claude/skills/pr
    scope: repo
    reason: stock pr skill
    default_action: quarantine
  - path: .claude/rules/kept-by-default.md
    scope: repo
    reason: default keep rule
    default_action: keep
  - path: .claude/rules/custom-no-marker.md
    scope: repo
    reason: stock-only if marker present
    stock_markers: ["STOCK_V6_HEADER"]
    default_action: quarantine
  - path: .claude/rules/true-stock.md
    scope: repo
    reason: genuine stock rule
    stock_markers: ["STOCK_V6_HEADER"]
    default_action: quarantine
  - path: .claude/legacy-unref
    scope: repo
    reason: unreferenced legacy dir
    default_action: quarantine
`, true)

	plan, err := adopt.Scan(ctx, adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New()},
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	rawPlan, _ := json.Marshal(plan)
	if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
		t.Fatalf("ValidateAdoptPlanJSON: %v", err)
	}

	// Verify accurate pack detection: ci-light only (no typescript, no react, no ci-full).
	if len(plan.RecommendedPacks) != 1 || plan.RecommendedPacks[0].Pack != "ci-light" {
		t.Fatalf("expected only ci-light recommended for plain JS + workflow, got %+v", plan.RecommendedPacks)
	}

	// Verify workflow paths-ignore warning surfaced.
	sawPathsIgnoreWarn := false
	for _, w := range plan.Warnings {
		if strings.Contains(w, "deploy.yml") && strings.Contains(w, "paths-ignore") {
			sawPathsIgnoreWarn = true
		}
	}
	if !sawPathsIgnoreWarn {
		t.Fatalf("expected workflow paths-ignore warning in plan.Warnings, got %+v", plan.Warnings)
	}

	byTarget := map[string]adopt.Item{}
	for _, it := range plan.Items {
		byTarget[filepath.Clean(it.Target)] = it
	}

	// PR_REPO_GATES_START capped BOTH RecommendedAction and SelectedAction to keep.
	prSkill := byTarget[filepath.Join(repo, ".claude", "skills", "pr")]
	if prSkill.RecommendedAction != "keep" || prSkill.SelectedAction != "keep" || !strings.Contains(prSkill.Evidence, "PR_REPO_GATES_START") {
		t.Fatalf("expected preserve_markers keep cap on pr skill, got %+v", prSkill)
	}

	// default_action: keep sets BOTH RecommendedAction and SelectedAction to keep.
	keptDefault := byTarget[filepath.Join(repo, ".claude", "rules", "kept-by-default.md")]
	if keptDefault.RecommendedAction != "keep" || keptDefault.SelectedAction != "keep" {
		t.Fatalf("expected default_action: keep to set both RecommendedAction and SelectedAction=keep, got %+v", keptDefault)
	}

	// stock_markers mismatch keeps customized rule and preserves migrate_local.
	customNoMarker := byTarget[filepath.Join(repo, ".claude", "rules", "custom-no-marker.md")]
	if customNoMarker.RecommendedAction != "keep" || customNoMarker.SelectedAction != "keep" || !slices.Contains(customNoMarker.AllowedActions, "migrate_local") {
		t.Fatalf("expected stock_markers mismatch to preserve custom rule with migrate_local, got %+v", customNoMarker)
	}

	// Matching stock_markers quarantines genuine stock rule.
	trueStock := byTarget[filepath.Join(repo, ".claude", "rules", "true-stock.md")]
	if trueStock.SelectedAction != "quarantine" {
		t.Fatalf("expected genuine stock rule to quarantine, got %+v", trueStock)
	}

	// Orphaned script reference MUST NOT block quarantine while still appearing in ReferencedBy.
	legacyUnref := byTarget[filepath.Join(repo, ".claude", "legacy-unref")]
	if legacyUnref.SelectedAction != "quarantine" || !slices.Contains(legacyUnref.ReferencedBy, "scripts/orphan.sh") {
		t.Fatalf("expected unreferenced script not to block quarantine while recorded in ReferencedBy, got %+v", legacyUnref)
	}

	// Apply quarantine, recreate true-stock.md to simulate post-adopt conflict, and prove DryRun restore fails preflight.
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: adopt.ScanOptions{
			RepoRoot: repo,
			HomeDir:  home,
			Scope:    adopt.ScopeRepo,
			Resolver: testResolver(home, cfgDir, dataDir),
			Adapters: []harness.HarnessAdapter{claude.New()},
		},
		DataDir:            dataDir,
		ApprovedPlan:       &plan,
		ExpectedPlanSHA256: plan.PlanSHA256,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if rep.QuarantineID == "" {
		t.Fatalf("expected quarantine ID, got %+v", rep)
	}

	// Clean dry-run passes and returns RestoredPaths.
	dryOK, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{DryRun: true})
	if err != nil || dryOK.RestoredCount == 0 || len(dryOK.RestoredPaths) == 0 {
		t.Fatalf("expected clean RestoreQuarantine DryRun to populate RestoredPaths, got rep=%+v err=%v", dryOK, err)
	}

	// Recreate destination -> DryRun preflight MUST fail cleanly unless Force: true.
	if err := os.WriteFile(filepath.Join(repo, ".claude", "rules", "true-stock.md"), []byte("conflict\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{DryRun: true}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected RestoreQuarantine DryRun preflight to detect destination conflict, got %v", err)
	}
	if dryForce, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{DryRun: true, Force: true}); err != nil || dryForce.RestoredCount == 0 {
		t.Fatalf("expected RestoreQuarantine DryRun Force:true to pass preflight, got rep=%+v err=%v", dryForce, err)
	}
}

func TestAdoptTransitiveScriptsEnrolledPacksLegacyMCPAndSelectiveRestore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overlayDir := filepath.Join(cfgDir, "overlays", "private-ops")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{
		home,
		filepath.Join(overlayDir, "adopt-rules"),
		filepath.Join(repo, "scripts", "lib"),
		filepath.Join(repo, ".claude", "legacy"),
		filepath.Join(repo, ".claude", "skills"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Profile with trusted overlay + .opskit.yaml already enrolled in [luau, python] and calling scripts/ci-gate.sh.
	profYAML := "version: 1\noverlays:\n  - name: private-ops\n    path: " + filepath.ToSlash(overlayDir) + "\n    trusted_adopt_rules: true\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	overlayRules := `version: 1
name: legacy-w2
preserve_markers:
  - REPO-OWNED
paths:
  - path: .claude/legacy/needed-by-hop3.txt
    scope: repo
    reason: Legacy file still needed by 3-hop script
    default_action: quarantine
  - path: .claude/legacy/only-in-orphan.txt
    scope: repo
    reason: Legacy file only mentioned in orphan script
    default_action: quarantine
  - path: .claude/legacy/marker-backup.md
    scope: repo
    reason: Legacy file with marker later added or restored
    default_action: quarantine
`
	if err := os.WriteFile(filepath.Join(overlayDir, "adopt-rules", "legacy.yaml"), []byte(overlayRules), 0o644); err != nil {
		t.Fatal(err)
	}
	opskitYAML := `version: 1
profile: standard
public_repo: false
packs:
  - luau
  - python
policy:
  pre_commit_commands:
    - name: ci-gate
      argv: ["bash", "scripts/ci-gate.sh"]
`
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "default.project.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pyproject.toml"), []byte("[project]\nname = \"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Hop 1 (.opskit.yaml) -> Hop 2 (scripts/ci-gate.sh) -> Hop 3 (scripts/lib/validate-requires.sh) -> .claude/legacy/needed-by-hop3.txt.
	// Note comment mentioning scripts/orphan.sh must NOT activate orphan.sh!
	ciGateSH := "#!/bin/sh\n# scripts/orphan.sh is disabled\nbash \"./lib/validate-requires.sh\"\n"
	if err := os.WriteFile(filepath.Join(repo, "scripts", "ci-gate.sh"), []byte(ciGateSH), 0o755); err != nil {
		t.Fatal(err)
	}
	validateSH := "#!/bin/sh\ntest -f .claude/legacy/needed-by-hop3.txt\n"
	if err := os.WriteFile(filepath.Join(repo, "scripts", "lib", "validate-requires.sh"), []byte(validateSH), 0o755); err != nil {
		t.Fatal(err)
	}
	orphanSH := "#!/bin/sh\ncat .claude/legacy/only-in-orphan.txt\n"
	if err := os.WriteFile(filepath.Join(repo, "scripts", "orphan.sh"), []byte(orphanSH), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{".claude/legacy/needed-by-hop3.txt", ".claude/legacy/only-in-orphan.txt", ".claude/legacy/marker-backup.md"} {
		if err := os.WriteFile(filepath.Join(repo, filepath.FromSlash(rel)), []byte("data\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	plan, err := adopt.Scan(ctx, adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: testResolver(home, cfgDir, dataDir),
		Adapters: []harness.HarnessAdapter{claude.New()},
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	// Already-enrolled [luau, python] must NOT appear with selected:false.
	if len(plan.RecommendedPacks) != 0 {
		t.Fatalf("expected enrolled packs to be omitted from RecommendedPacks, got %+v", plan.RecommendedPacks)
	}

	byTarget := map[string]adopt.Item{}
	for _, it := range plan.Items {
		rel, _ := filepath.Rel(repo, it.Target)
		byTarget[filepath.ToSlash(rel)] = it
	}
	if it := byTarget[".claude/legacy/needed-by-hop3.txt"]; it.SelectedAction != "keep" || !strings.Contains(it.Evidence, "scripts/lib/validate-requires.sh") {
		t.Fatalf("expected 3-hop live script chain to cap needed-by-hop3.txt to keep, got %+v", it)
	}
	if it := byTarget[".claude/legacy/only-in-orphan.txt"]; it.SelectedAction != "quarantine" {
		t.Fatalf("expected comment-mentioned orphan.sh NOT to cap only-in-orphan.txt, got %+v", it)
	}

	// Apply quarantine (only only-in-orphan.txt and marker-backup.md have SelectedAction=quarantine).
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: adopt.ScanOptions{
			RepoRoot: repo,
			HomeDir:  home,
			Scope:    adopt.ScopeRepo,
			Resolver: testResolver(home, cfgDir, dataDir),
			Adapters: []harness.HarnessAdapter{claude.New()},
		},
		DataDir:            dataDir,
		ApprovedPlan:       &plan,
		ExpectedPlanSHA256: plan.PlanSHA256,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Annotate the quarantined backup copy of marker-backup.md with a REPO-OWNED marker so ListQuarantineWithMarkers detects it.
	qList, err := adopt.ListQuarantineWithMarkers(dataDir, []string{"REPO-OWNED"})
	if err != nil || len(qList) != 1 {
		t.Fatalf("ListQuarantineWithMarkers initial: len=%d err=%v", len(qList), err)
	}
	for _, ent := range qList[0].Entries {
		if strings.HasSuffix(ent.OriginalPath, "marker-backup.md") {
			if err := os.WriteFile(ent.BackupPath, []byte("# REPO-OWNED custom notes\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	qFlagged, err := adopt.ListQuarantineWithMarkers(dataDir, []string{"REPO-OWNED"})
	if err != nil {
		t.Fatal(err)
	}
	flaggedFound := false
	for _, ent := range qFlagged[0].Entries {
		if strings.HasSuffix(ent.OriginalPath, "marker-backup.md") && len(ent.PreserveMarkers) == 1 && ent.PreserveMarkers[0] == "REPO-OWNED" {
			flaggedFound = true
		}
	}
	if !flaggedFound {
		t.Fatalf("expected marker-backup.md to be flagged with REPO-OWNED in ListQuarantineWithMarkers, got %+v", qFlagged[0].Entries)
	}

	// Collision on only-in-orphan.txt: DryRun without --path must NOT abort before reporting ready marker-backup.md AND conflict only-in-orphan.txt!
	if err := os.WriteFile(filepath.Join(repo, ".claude", "legacy", "only-in-orphan.txt"), []byte("recreated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dryCollision, derr := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{DryRun: true})
	if derr == nil || !strings.Contains(derr.Error(), "already exists") {
		t.Fatalf("expected non-nil conflict error, got %v", derr)
	}
	if dryCollision.RestoredCount != 1 || len(dryCollision.Conflicts) != 1 {
		t.Fatalf("expected 1 ready path + 1 conflict without aborting, got %+v", dryCollision)
	}

	// Unmatched --path must fail closed.
	if _, perr := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{Paths: []string{"does/not/exist.txt"}}); perr == nil {
		t.Fatal("expected unmatched --path to fail closed")
	}

	// Selective --path restore succeeds for marker-backup.md despite collision on only-in-orphan.txt and transitions status to partially_restored.
	selRep, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{
		Paths: []string{".claude/legacy/marker-backup.md"},
	})
	if err != nil || selRep.RestoredCount != 1 {
		t.Fatalf("selective restore failed: rep=%+v err=%v", selRep, err)
	}
	qAfterSel, err := adopt.ListQuarantine(dataDir)
	if err != nil || qAfterSel[0].Status != "partially_restored" {
		t.Fatalf("expected status=partially_restored after partial --path restore, got %+v (err=%v)", qAfterSel[0], err)
	}
	restoredData, err := os.ReadFile(filepath.Join(repo, ".claude", "legacy", "marker-backup.md"))
	if err != nil || !strings.Contains(string(restoredData), "REPO-OWNED") {
		t.Fatalf("expected restored marker-backup.md content, got %q (err=%v)", string(restoredData), err)
	}
}

func TestAdoptEmptyPostStripConfigsQuarantineAndRestoreParity(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{
		home, cfgDir, dataDir,
		filepath.Join(repo, ".claude"),
		filepath.Join(repo, ".codex"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	origSettings := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash scripts/missing.sh"}]}]}}`
	origCodex := "# Legacy codex hook config\n\n[[hooks.PreToolUse]]\ncommand = \"bash scripts/missing.sh\"\n"
	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	codexPath := filepath.Join(repo, ".codex", "config.toml")
	if err := os.WriteFile(settingsPath, []byte(origSettings), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexPath, []byte(origCodex), 0o644); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		GOOS:    runtime.GOOS,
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New(), codex.New()},
	}

	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if rep.QuarantineID == "" {
		t.Fatalf("expected quarantine ID, got %+v", rep)
	}
	// Both files became contentless after strip -> must be quarantined (removed from repo), NOT left as {} or comments-only.
	if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
		t.Fatalf("expected empty post-strip .claude/settings.json to be quarantined, stat err=%v", err)
	}
	if _, err := os.Stat(codexPath); !os.IsNotExist(err) {
		t.Fatalf("expected comments-only post-strip .codex/config.toml to be quarantined, stat err=%v", err)
	}

	listed, err := adopt.ListQuarantine(dataDir)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListQuarantine: %+v err=%v", listed, err)
	}
	moveKinds := map[string]string{}
	for _, ent := range listed[0].Entries {
		moveKinds[filepath.Clean(ent.OriginalPath)] = ent.Kind
	}
	if moveKinds[filepath.Clean(settingsPath)] != "move_file" || moveKinds[filepath.Clean(codexPath)] != "move_file" {
		t.Fatalf("expected reversible move_file entries for both empty post-strip configs, got %+v", moveKinds)
	}

	// RestoreQuarantine must restore BOTH original files byte-for-byte (including TOML comments).
	restored, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{})
	if err != nil || restored.RestoredCount != 2 {
		t.Fatalf("RestoreQuarantine: rep=%+v err=%v", restored, err)
	}
	gotSettings, err := os.ReadFile(settingsPath)
	if err != nil || string(gotSettings) != origSettings {
		t.Fatalf("restored settings.json mismatch: got=%q want=%q err=%v", string(gotSettings), origSettings, err)
	}
	gotCodex, err := os.ReadFile(codexPath)
	if err != nil || string(gotCodex) != origCodex {
		t.Fatalf("restored config.toml mismatch: got=%q want=%q err=%v", string(gotCodex), origCodex, err)
	}

	// Negative control: .codex/config.toml with an active key alongside the broken hook must be PATCHED (not quarantined)
	// and must preserve comments and active keys.
	codexWithKey := "# Keep my comment\nmodel = \"o4-mini\"\n\n[[hooks.PreToolUse]]\ncommand = \"bash scripts/missing.sh\"\n"
	if err := os.WriteFile(codexPath, []byte(codexWithKey), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(settingsPath); err != nil {
		t.Fatal(err)
	}
	if _, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
	}); err != nil {
		t.Fatalf("Apply active-key codex config failed: %v", err)
	}
	afterCodex, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatalf("expected .codex/config.toml with active key to remain on disk: %v", err)
	}
	if !strings.Contains(string(afterCodex), "# Keep my comment") || !strings.Contains(string(afterCodex), `model = "o4-mini"`) || strings.Contains(string(afterCodex), "missing.sh") {
		t.Fatalf("unexpected patched .codex/config.toml:\n%s", string(afterCodex))
	}
}

func TestAdoptDetectsPreExistingEmptyConfigLeftovers(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{
		home, cfgDir, dataDir,
		filepath.Join(repo, ".claude"),
		filepath.Join(repo, ".codex"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	codexPath := filepath.Join(repo, ".codex", "config.toml")
	if err := os.WriteFile(settingsPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexPath, []byte("# comments only\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		GOOS:    runtime.GOOS,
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New(), codex.New()},
	}

	plan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	found := map[string]bool{}
	for _, it := range plan.Items {
		if it.Category == "legacy_path" && it.SelectedAction == "quarantine" {
			found[filepath.Clean(it.Target)] = true
		}
	}
	if !found[filepath.Clean(settingsPath)] || !found[filepath.Clean(codexPath)] {
		t.Fatalf("expected pre-existing empty settings.json and comments-only config.toml to be detected, got %+v", plan.Items)
	}

	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
	})
	if err != nil {
		t.Fatalf("Apply empty leftovers: %v", err)
	}
	if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
		t.Fatalf("expected pre-existing empty settings.json quarantined, err=%v", err)
	}
	if _, err := os.Stat(codexPath); !os.IsNotExist(err) {
		t.Fatalf("expected pre-existing comments-only config.toml quarantined, err=%v", err)
	}

	// Restore parity.
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine: %v", err)
	}
	if _, err := os.Stat(settingsPath); err != nil {
		t.Fatalf("expected settings.json restored: %v", err)
	}
	if _, err := os.Stat(codexPath); err != nil {
		t.Fatalf("expected config.toml restored: %v", err)
	}

	// Negative control: preserve_paths protects empty config files from being flagged.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npreserve_paths:\n  - .claude/settings.json\n  - .codex/config.toml\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	planPreserved, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan preserved: %v", err)
	}
	if len(planPreserved.Items) != 0 {
		t.Fatalf("expected preserve_paths to suppress empty config findings, got %+v", planPreserved.Items)
	}
}

func TestAdoptTrackedGitSymlinkUnlinkWarnsWithoutMutatingIndex(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	skillDir := filepath.Join(repo, ".claude", "skills", "demo-skill")
	for _, d := range []string{home, cfgDir, dataDir, skillDir, filepath.Join(repo, ".codex")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: demo-skill\ndescription: Demo.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}

	codexSkills := filepath.Join(repo, ".codex", "skills")
	if err := os.Symlink("../.claude/skills", codexSkills); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("os.Symlink unavailable on Windows without developer mode: %v", err)
		}
		t.Fatalf("Symlink .codex/skills: %v", err)
	}
	// Stage the symlink in git index as 120000.
	targetTmp := filepath.Join(root, "link-target.txt")
	if err := os.WriteFile(targetTmp, []byte("../.claude/skills"), 0o644); err != nil {
		t.Fatal(err)
	}
	blobOut, err := exec.Command("git", "-C", repo, "hash-object", "-w", targetTmp).Output()
	if err != nil {
		t.Fatalf("git hash-object: %v", err)
	}
	if out, err := exec.Command("git", "-C", repo, "update-index", "--add", "--cacheinfo", "120000,"+strings.TrimSpace(string(blobOut))+",.codex/skills").CombinedOutput(); err != nil {
		t.Fatalf("git update-index: %v (%s)", err, string(out))
	}

	res := paths.Resolver{
		GOOS:    runtime.GOOS,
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New(), codex.New()},
	}

	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions: scanOpts,
		DataDir:     dataDir,
	})
	if err != nil {
		t.Fatalf("Apply symlink unlink failed: %v", err)
	}
	// 1. Symlink unlinked on filesystem.
	if _, err := os.Lstat(codexSkills); !os.IsNotExist(err) {
		t.Fatalf("expected .codex/skills unlinked on disk, err=%v", err)
	}
	// 2. Explicit warning instructs user to run `git rm --cached .codex/skills`.
	sawHint := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "git rm --cached .codex/skills") {
			sawHint = true
		}
	}
	if !sawHint {
		t.Fatalf("expected git rm --cached hint in warnings, got %+v", rep.Warnings)
	}
	// 3. Git index was NOT mutated (preserving RestoreQuarantine parity).
	if err := exec.Command("git", "-C", repo, "ls-files", "--error-unmatch", "--", ".codex/skills").Run(); err != nil {
		t.Fatalf("expected git index entry to remain intact for RestoreQuarantine parity: %v", err)
	}
	// 4. RestoreQuarantine cleanly restores the symlink!
	if _, err := adopt.RestoreQuarantine(dataDir, rep.QuarantineID, adopt.RestoreOptions{}); err != nil {
		t.Fatalf("RestoreQuarantine symlink failed: %v", err)
	}
	gotLink, err := os.Readlink(codexSkills)
	if err != nil || filepath.ToSlash(gotLink) != "../.claude/skills" {
		t.Fatalf("expected restored symlink ../.claude/skills, got %q (err=%v)", gotLink, err)
	}
}

func TestAdoptOnlyCategoryFilterPreservesScanGraph(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{home, cfgDir, dataDir, filepath.Join(repo, ".claude")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"foreignKey":true,"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash scripts/missing.sh"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("# Hand-authored instructions\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/demo\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		GOOS:    runtime.GOOS,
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
	scanOpts := adopt.ScanOptions{
		RepoRoot: repo,
		HomeDir:  home,
		Scope:    adopt.ScopeRepo,
		Resolver: res,
		Adapters: []harness.HarnessAdapter{claude.New()},
	}

	fullPlan, err := adopt.Scan(ctx, scanOpts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(fullPlan.Items) != 2 || len(fullPlan.RecommendedPacks) != 1 {
		t.Fatalf("expected 2 items (hook + instruction) and 1 pack, got items=%d packs=%d", len(fullPlan.Items), len(fullPlan.RecommendedPacks))
	}

	// Unknown category must fail closed.
	if _, err := adopt.ParseCategoryFilter("hook,bogus"); err == nil {
		t.Fatal("expected ParseCategoryFilter to reject unknown category")
	}

	// Filtering to hook keeps all items in graph, sets instruction -> keep, deselects packs, and merges with identical SHA.
	filtered, err := adopt.FilterPlanSelection(fullPlan, []string{"hook"})
	if err != nil {
		t.Fatalf("FilterPlanSelection: %v", err)
	}
	if len(filtered.Items) != len(fullPlan.Items) {
		t.Fatalf("FilterPlanSelection must not mutate item graph size: got %d want %d", len(filtered.Items), len(fullPlan.Items))
	}
	for _, it := range filtered.Items {
		if it.Category == "hook" && it.SelectedAction != "strip" {
			t.Fatalf("expected hook selected_action=strip, got %+v", it)
		}
		if it.Category != "hook" && it.SelectedAction != "keep" {
			t.Fatalf("expected non-hook item capped to keep, got %+v", it)
		}
	}
	if filtered.RecommendedPacks[0].Selected {
		t.Fatalf("expected recommended packs deselected under --only filter")
	}
	merged, err := adopt.MergeApprovedPlan(fullPlan, filtered)
	if err != nil {
		t.Fatalf("MergeApprovedPlan: %v", err)
	}
	if merged.PlanSHA256 != filtered.PlanSHA256 {
		t.Fatalf("expected filtered PlanSHA256 (%s) to match MergeApprovedPlan (%s)", filtered.PlanSHA256, merged.PlanSHA256)
	}

	// Apply with OnlyCategories=["hook"] strips ONLY the hook and does NOT write .opskit.yaml for CLAUDE.md/go pack.
	rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
		ScanOptions:    scanOpts,
		DataDir:        dataDir,
		OnlyCategories: []string{"hook"},
	})
	if err != nil {
		t.Fatalf("Apply --only hook: %v", err)
	}
	if rep.AppliedCount != 1 || rep.SkippedCount != 1 {
		t.Fatalf("expected applied=1 skipped=1, got %+v", rep)
	}
	afterSettings, err := os.ReadFile(settingsPath)
	if err != nil || strings.Contains(string(afterSettings), "missing.sh") || !strings.Contains(string(afterSettings), "foreignKey") {
		t.Fatalf("unexpected settings.json after --only hook apply: %q (err=%v)", string(afterSettings), err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".opskit.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected .opskit.yaml NOT created when instruction/packs filtered out by --only hook, err=%v", err)
	}
}

func TestAdoptRecommendedPacksTauriAndElectron(t *testing.T) {
	ctx := context.Background()

	scanRepo := func(t *testing.T, files map[string]string) []adopt.PackRecommendation {
		t.Helper()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		cfgDir := filepath.Join(tmp, "cfg")
		dataDir := filepath.Join(tmp, "data")
		repo := filepath.Join(tmp, "repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		for rel, body := range files {
			full := filepath.Join(repo, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		plan, err := adopt.Scan(ctx, adopt.ScanOptions{
			RepoRoot: repo,
			HomeDir:  home,
			Scope:    adopt.ScopeRepo,
			Resolver: testResolver(home, cfgDir, dataDir),
			Adapters: []harness.HarnessAdapter{claude.New()},
		})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		return plan.RecommendedPacks
	}

	findRec := func(recs []adopt.PackRecommendation, pack string) (adopt.PackRecommendation, bool) {
		for _, r := range recs {
			if r.Pack == pack {
				return r, true
			}
		}
		return adopt.PackRecommendation{}, false
	}

	t.Run("tauri via src-tauri/tauri.conf.json", func(t *testing.T) {
		recs := scanRepo(t, map[string]string{
			"src-tauri/tauri.conf.json": `{"productName":"demo"}`,
		})
		rec, ok := findRec(recs, "tauri")
		if !ok || !rec.Selected {
			t.Fatalf("expected tauri recommendation, got %+v", recs)
		}
		if len(rec.Evidence) != 1 || rec.Evidence[0] != "src-tauri/tauri.conf.json" {
			t.Fatalf("unexpected tauri evidence: %+v", rec.Evidence)
		}
		if _, hasElectron := findRec(recs, "electron"); hasElectron {
			t.Fatalf("unexpected electron recommendation in tauri repo: %+v", recs)
		}
	})

	t.Run("tauri via root tauri.conf.json and package.json deps", func(t *testing.T) {
		recs := scanRepo(t, map[string]string{
			"tauri.conf.json": `{"productName":"demo"}`,
			"package.json":    `{"dependencies":{"@tauri-apps/api":"^2.0.0"},"devDependencies":{"@tauri-apps/cli":"^2.0.0"}}`,
		})
		rec, ok := findRec(recs, "tauri")
		if !ok || !rec.Selected {
			t.Fatalf("expected tauri recommendation, got %+v", recs)
		}
		if len(rec.Evidence) != 3 {
			t.Fatalf("expected 3 tauri evidence entries, got %+v", rec.Evidence)
		}
	})

	t.Run("electron via package.json devDependencies", func(t *testing.T) {
		recs := scanRepo(t, map[string]string{
			"package.json": `{"name":"desktop-app","devDependencies":{"electron":"^34.0.0"}}`,
		})
		rec, ok := findRec(recs, "electron")
		if !ok || !rec.Selected {
			t.Fatalf("expected electron recommendation, got %+v", recs)
		}
		if len(rec.Evidence) != 1 || rec.Evidence[0] != "package.json (electron dependency)" {
			t.Fatalf("unexpected electron evidence: %+v", rec.Evidence)
		}
		if _, hasTauri := findRec(recs, "tauri"); hasTauri {
			t.Fatalf("unexpected tauri recommendation in electron repo: %+v", recs)
		}
	})

	t.Run("negative control: unrelated Node repo does not recommend tauri or electron", func(t *testing.T) {
		recs := scanRepo(t, map[string]string{
			"package.json": `{"name":"plain-node","dependencies":{"express":"^5.0.0"},"devDependencies":{"vitest":"^3.0.0"}}`,
		})
		if len(recs) != 0 {
			t.Fatalf("expected zero pack recommendations for plain Node repo, got %+v", recs)
		}
	})

	t.Run("already enrolled tauri and electron packs are omitted", func(t *testing.T) {
		recs := scanRepo(t, map[string]string{
			".opskit.yaml":              "version: 1\nprofile: standard\npacks:\n  - tauri\n  - electron\n",
			"src-tauri/tauri.conf.json": `{"productName":"demo"}`,
			"package.json":              `{"devDependencies":{"electron":"^34.0.0","@tauri-apps/api":"^2.0.0"}}`,
		})
		if len(recs) != 0 {
			t.Fatalf("expected already-enrolled tauri/electron packs omitted, got %+v", recs)
		}
	})
}
