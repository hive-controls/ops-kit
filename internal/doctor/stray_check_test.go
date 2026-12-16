package doctor_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func TestStrayHarnessFilesCheck(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{home, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	resolver := paths.Resolver{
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
	adapters := []harness.HarnessAdapter{claude.New(), codex.New()}

	// 1. Outside repo -> pass [absent].
	outsideRes := doctor.NewStrayHarnessFilesCheck(adapters, "  ", resolver).Run(ctx)
	if outsideRes.ID != "stray.harness_files" || outsideRes.Status != doctor.StatusPass || outsideRes.Mechanism != doctor.MechAbsent ||
		!strings.Contains(outsideRes.Message, "skipped outside repo") {
		t.Fatalf("expected pass [absent] outside repo, got %+v", outsideRes)
	}

	// 2. Clean repo -> pass [absent].
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	cleanRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if cleanRes.Status != doctor.StatusPass || cleanRes.Mechanism != doctor.MechAbsent {
		t.Fatalf("expected pass [absent] on clean repo, got %+v", cleanRes)
	}

	// 3. Managed skill in kit.lock, preserved rule in preserve_paths, and core-skill collision
	// (which disallows migrate_local) should NOT trigger stray.harness_files.
	managedSkill := filepath.Join(repo, ".claude", "skills", "managed-helper", "SKILL.md")
	preservedRule := filepath.Join(repo, ".claude", "rules", "kept.md")
	collidingSkill := filepath.Join(repo, ".claude", "skills", "assign", "SKILL.md")
	for _, p := range []string{managedSkill, preservedRule, collidingSkill} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(managedSkill, []byte("---\nname: managed-helper\ndescription: managed\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(preservedRule, []byte("# kept\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(collidingSkill, []byte("---\nname: assign\ndescription: override\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npreserve_paths:\n  - .claude/rules/kept.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := formats.KitLock{
		Version: 1,
		Scope:   "repo",
		Entries: map[string]formats.KitLockEntry{
			".claude/skills/managed-helper/SKILL.md": {
				SHA256:  strings.Repeat("a", 64),
				Mode:    "file",
				Adapter: "claude",
			},
		},
	}
	lockBytes, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".opskit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit", "kit.lock"), lockBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	ignoredRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if ignoredRes.Status != doctor.StatusPass || ignoredRes.Mechanism != doctor.MechAbsent {
		t.Fatalf("expected managed/preserved/non-migratable items not to warn, got %+v", ignoredRes)
	}

	// 4. Stray unmanaged .claude/rules/custom.md and .codex/skills/my-skill/SKILL.md -> warn [armed] with promotion hint.
	strayRule := filepath.Join(repo, ".claude", "rules", "custom.md")
	straySkill := filepath.Join(repo, ".codex", "skills", "my-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(straySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strayRule, []byte("# Custom Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(straySkill, []byte("---\nname: my-skill\ndescription: Custom skill\n---\n\n# my-skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	warnRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if warnRes.Status != doctor.StatusWarn || warnRes.Mechanism != doctor.MechArmed {
		t.Fatalf("expected warn [armed] for stray rule/skill, got %+v", warnRes)
	}
	if !strings.Contains(warnRes.Message, ".claude/rules/custom.md") || !strings.Contains(warnRes.Message, ".codex/skills/my-skill") {
		t.Fatalf("expected stray paths in message, got %q", warnRes.Message)
	}
	wantHint := "run 'opskit adopt --scope repo' to promote into .opskit/local-*, use 'opskit local add', or list the path under preserve_paths in .opskit.yaml"
	if warnRes.Hint != wantHint {
		t.Fatalf("hint = %q, want %q", warnRes.Hint, wantHint)
	}
	if warnRes.Details["count"] != 2 {
		t.Fatalf("expected details.count=2, got %+v", warnRes.Details)
	}

	// 5. Skill lacking valid SKILL.md frontmatter or using lowercase skill.md must STILL be reported as stray
	// (while core-skill collisions remain excluded).
	noFrontmatterSkill := filepath.Join(repo, ".claude", "skills", "colorfix", "SKILL.md")
	lowercaseSkill := filepath.Join(repo, ".codex", "skills", "legacy-lower", "skill.md")
	for _, p := range []string{noFrontmatterSkill, lowercaseSkill} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(noFrontmatterSkill, []byte("# Colorfix without YAML frontmatter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lowercaseSkill, []byte("---\nname: legacy-lower\ndescription: lowercase skill\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillWarnRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(ctx)
	if skillWarnRes.Status != doctor.StatusWarn || skillWarnRes.Details["count"] != 4 || skillWarnRes.Details["needs_frontmatter"] != 2 {
		t.Fatalf("expected 4 stray files with needs_frontmatter=2, got %+v", skillWarnRes)
	}
	if !strings.Contains(skillWarnRes.Hint, "colorfix") || !strings.Contains(skillWarnRes.Hint, "legacy-lower") || skillWarnRes.Details["needs_frontmatter_items"] == nil {
		t.Fatalf("expected failing skill paths and details in hint/Details, got hint=%q details=%+v", skillWarnRes.Hint, skillWarnRes.Details)
	}

	// 6. Cancelled context fails loudly instead of silently passing.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	errRes := doctor.NewStrayHarnessFilesCheck(adapters, repo, resolver).Run(cctx)
	if errRes.Status != doctor.StatusFail || errRes.Mechanism != doctor.MechPresentInert {
		t.Fatalf("expected StatusFail on cancelled scan, got %+v", errRes)
	}

	// 7. Invalid stray agent (e.g. missing description) must report agent-accurate frontmatter guidance without SKILL.md wording.
	agentRepo := filepath.Join(tmp, "agent-only-repo")
	if err := os.MkdirAll(filepath.Join(agentRepo, ".claude", "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	badAgent := filepath.Join(agentRepo, ".claude", "agents", "bad-agent.md")
	if err := os.WriteFile(badAgent, []byte("---\nname: bad-agent\n---\n\n# Missing description\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	agentWarnRes := doctor.NewStrayHarnessFilesCheck(adapters, agentRepo, resolver).Run(ctx)
	if agentWarnRes.Status != doctor.StatusWarn || agentWarnRes.Details["count"] != 1 || agentWarnRes.Details["needs_frontmatter"] != 1 {
		t.Fatalf("expected 1 stray agent with needs_frontmatter=1, got %+v", agentWarnRes)
	}
	if !strings.Contains(agentWarnRes.Hint, "1 agent(s) require valid agent frontmatter before migrate_local") {
		t.Fatalf("expected agent-specific frontmatter hint, got %q", agentWarnRes.Hint)
	}
	if strings.Contains(agentWarnRes.Hint, "SKILL.md") {
		t.Fatalf("invalid stray agent hint must not reference SKILL.md, got %q", agentWarnRes.Hint)
	}
}
