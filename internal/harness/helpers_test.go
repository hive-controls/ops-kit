package harness

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
)

func TestIsOpskitHookCommand(t *testing.T) {
	positives := []string{
		`opskit hook claude PreToolUse`,
		`  opskit hook gemini BeforeTool  `,
		`/opt/homebrew/bin/opskit hook antigravity Stop`,
		`opskit.exe hook claude PreToolUse`,
		`"C:\Users\example user\bin\opskit.exe" hook claude PreToolUse`,
		`"C:\\Users\\example user\\bin\\opskit.exe" hook claude PreToolUse`,
		`/usr/local/bin/opskit hook claude PostToolUse`,
	}
	for _, cmd := range positives {
		if !IsOpskitHookCommand(cmd) {
			t.Errorf("IsOpskitHookCommand(%q) = false, want true", cmd)
		}
	}

	negatives := []string{
		``,
		`   `,
		`opskit sync`,
		`opskit hook`,
		`opskit hook claude "$(id)"`,
		"opskit hook claude PreToolUse `id`",
		`opskit hook claude $VAR`,
		`opskit hook claude *.go`,
		`broken.sh # opskit hook claude PreToolUse`,
		`echo "opskit hook claude PreToolUse"`,
		`bash -c "foo && opskit hook claude PreToolUse"`,
		`opskit hook claude PreToolUse && echo hi`,
		`opskit hook claude PreToolUse; rm -rf /`,
		`FOO=bar opskit hook claude PreToolUse`,
		`! opskit hook claude PreToolUse`,
		`opskit hook claude PreToolUse > /tmp/out`,
		`opskit hook claude PreToolUse &`,
		`"$(which opskit)" hook claude PreToolUse`,
	}
	for _, cmd := range negatives {
		if IsOpskitHookCommand(cmd) {
			t.Errorf("IsOpskitHookCommand(%q) = true, want false", cmd)
		}
	}
}

func TestDecodeJSONObject(t *testing.T) {
	t.Run("empty_and_null_return_non_nil_map", func(t *testing.T) {
		for _, in := range [][]byte{[]byte(""), []byte("   \n\t "), []byte("null")} {
			m, err := DecodeJSONObject(in)
			if err != nil {
				t.Fatalf("DecodeJSONObject(%q) unexpected err: %v", string(in), err)
			}
			if m == nil || len(m) != 0 {
				t.Fatalf("DecodeJSONObject(%q) = %#v, want non-nil empty map", string(in), m)
			}
		}
	})

	t.Run("preserves_large_integers_as_json_number", func(t *testing.T) {
		m, err := DecodeJSONObject([]byte(`{"id": 9007199254740993}`))
		if err != nil {
			t.Fatalf("DecodeJSONObject error: %v", err)
		}
		num, ok := m["id"].(json.Number)
		if !ok || num.String() != "9007199254740993" {
			t.Fatalf("expected json.Number 9007199254740993, got %T %v", m["id"], m["id"])
		}
	})

	t.Run("rejects_trailing_tokens_and_malformed_json", func(t *testing.T) {
		bad := [][]byte{
			[]byte(`{"a":1}{"b":2}`),
			[]byte(`{"a":1} trailing`),
			[]byte(`{"a":`),
			[]byte(`[1, 2, 3]`),
		}
		for _, in := range bad {
			if _, err := DecodeJSONObject(in); err == nil {
				t.Errorf("DecodeJSONObject(%q) succeeded, want error", string(in))
			}
		}
	})
}

func TestEffectiveProjectionAndUsePublicOverrideRules(t *testing.T) {
	if got := EffectiveProjection(formats.OpskitConfig{}); got != "" {
		t.Fatalf("expected empty fallback, got %q", got)
	}
	if got := EffectiveProjection(formats.OpskitConfig{Projection: "local"}); got != "local" {
		t.Fatalf("expected local, got %q", got)
	}
	if got := EffectiveProjection(formats.OpskitConfig{Projection: "committed"}); got != "committed" {
		t.Fatalf("expected committed, got %q", got)
	}

	// projection: local activates override rules even on private repos without preserve_paths.
	if !UsePublicOverrideRules(IRBundle{Opskit: formats.OpskitConfig{Projection: "local", PublicRepo: false}}) {
		t.Fatal("expected projection: local to enable override rules on private repo")
	}
	// projection: committed forces marker-spliced AGENTS.md even if public_repo + preserve_paths are set.
	if UsePublicOverrideRules(IRBundle{Opskit: formats.OpskitConfig{
		Projection:    "committed",
		PublicRepo:    true,
		PreservePaths: []string{"AGENTS.md"},
	}}) {
		t.Fatal("expected projection: committed to disable override rules")
	}
	// Legacy fallback when projection is unset.
	if !UsePublicOverrideRules(IRBundle{Opskit: formats.OpskitConfig{
		PublicRepo:    true,
		PreservePaths: []string{"AGENTS.md"},
	}}) {
		t.Fatal("expected legacy public_repo + preserve_paths AGENTS.md to enable override rules")
	}
	if UsePublicOverrideRules(IRBundle{Opskit: formats.OpskitConfig{PublicRepo: true}}) {
		t.Fatal("expected legacy public_repo without preserve_paths AGENTS.md to remain false")
	}
}

func TestPlanRepoRulesIncludeInstructionsNativeSkipping(t *testing.T) {
	repoRoot := t.TempDir()
	bundle := IRBundle{
		Opskit: formats.OpskitConfig{
			Version:    1,
			Profile:    "standard",
			Projection: "local",
		},
		Rules: []RuleDoc{
			{Name: "01-core.md", Content: "# Core Rule\nStay disciplined.\n"},
		},
		IncludeInstructions: []IncludedInstruction{
			{RelPath: "CLAUDE.md", Content: "# Project Claude Notes\nRun go test.\n"},
			{RelPath: `.claude\CLAUDE.md`, Content: "# Nested Claude Notes\n"},
			{RelPath: "CLAUDE.local.md", Content: "# Should Not Self Include\n"},
			{RelPath: "GEMINI.md", Content: "# Project Gemini Notes\n"},
			{RelPath: "AGENTS.md", Content: "# Contributor Guide\n"},
			{RelPath: "AGENTS.override.md", Content: "# Should Not Self Include Override\n"},
			{RelPath: ".agents/rules/opskit.md", Content: "# Should Not Self Include Antigravity\n"},
			{RelPath: ".github/copilot-instructions.md", Content: "# Copilot Rules\n"},
		},
	}

	// Claude skips CLAUDE.md, .claude/CLAUDE.md, and its own CLAUDE.local.md override;
	// includes GEMINI.md, AGENTS.md, copilot-instructions.md.
	claudeCh, ok, err := PlanRepoRules("claude", bundle, repoRoot, "CLAUDE.local.md")
	if err != nil || !ok {
		t.Fatalf("PlanRepoRules claude: ok=%v err=%v", ok, err)
	}
	claudeBody := string(claudeCh.NewContent)
	for _, skipped := range []string{
		"<!-- opskit:include CLAUDE.md -->",
		"<!-- opskit:include .claude/CLAUDE.md -->",
		"<!-- opskit:include CLAUDE.local.md -->",
	} {
		if strings.Contains(claudeBody, skipped) {
			t.Fatalf("claude must skip %s:\n%s", skipped, claudeBody)
		}
	}
	for _, want := range []string{
		"<!-- opskit:include GEMINI.md -->",
		"<!-- opskit:include AGENTS.md -->",
		"<!-- opskit:include .github/copilot-instructions.md -->",
	} {
		if !strings.Contains(claudeBody, want) {
			t.Errorf("claude missing %q in:\n%s", want, claudeBody)
		}
	}

	// Gemini writes AGENTS.override.md, so target-keyed skipping keeps AGENTS.override.md
	// bit-for-bit identical to codex/opencode/kimi/grok/hermes (skips AGENTS.md & AGENTS.override.md; includes CLAUDE.md & GEMINI.md).
	geminiCh, ok, err := PlanRepoRules("gemini", bundle, repoRoot, "AGENTS.override.md")
	if err != nil || !ok {
		t.Fatalf("PlanRepoRules gemini: ok=%v err=%v", ok, err)
	}
	geminiBody := string(geminiCh.NewContent)
	for _, skipped := range []string{
		"<!-- opskit:include AGENTS.md -->",
		"<!-- opskit:include AGENTS.override.md -->",
	} {
		if strings.Contains(geminiBody, skipped) {
			t.Fatalf("gemini AGENTS.override.md must skip %s:\n%s", skipped, geminiBody)
		}
	}
	for _, want := range []string{
		"<!-- opskit:include CLAUDE.md -->",
		"<!-- opskit:include GEMINI.md -->",
	} {
		if !strings.Contains(geminiBody, want) {
			t.Fatalf("gemini AGENTS.override.md missing %q:\n%s", want, geminiBody)
		}
	}

	// Codex/OpenCode/Kimi/Antigravity/Grok/Hermes all write identical AGENTS.override.md (or opskit.md) content.
	for _, tc := range []struct {
		adapter string
		lockKey string
	}{
		{"codex", "AGENTS.override.md"},
		{"opencode", "AGENTS.override.md"},
		{"kimi", "AGENTS.override.md"},
		{"antigravity", ".agents/rules/opskit.md"},
		{"grok", "AGENTS.override.md"},
		{"hermes", "AGENTS.override.md"},
	} {
		ch, ok, err := PlanRepoRules(tc.adapter, bundle, repoRoot, tc.lockKey)
		if err != nil || !ok {
			t.Fatalf("PlanRepoRules %s: ok=%v err=%v", tc.adapter, ok, err)
		}
		body := string(ch.NewContent)
		if tc.lockKey == "AGENTS.override.md" && ch.NewDigest != geminiCh.NewDigest {
			t.Errorf("%s digest (%s) != gemini digest (%s) for shared AGENTS.override.md", tc.adapter, ch.NewDigest, geminiCh.NewDigest)
		}
		if strings.Contains(body, "<!-- opskit:include AGENTS.md -->") {
			t.Errorf("%s must skip native AGENTS.md:\n%s", tc.adapter, body)
		}
		if strings.Contains(body, "<!-- opskit:include "+tc.lockKey+" -->") {
			t.Errorf("%s must skip own overrideLockKey %s:\n%s", tc.adapter, tc.lockKey, body)
		}
		if !strings.Contains(body, "<!-- opskit:include CLAUDE.md -->") {
			t.Errorf("%s must include CLAUDE.md:\n%s", tc.adapter, body)
		}
	}

	// In committed/default mode (!useOverride), include_instructions renders a deterministic sorted
	// "## Project Instructions" reference list inside AGENTS.md and omits AGENTS.md itself.
	committedBundle := bundle
	committedBundle.Opskit.Projection = "committed"
	committedCh, ok, err := PlanRepoRules("codex", committedBundle, repoRoot, "AGENTS.override.md")
	if err != nil || !ok {
		t.Fatalf("PlanRepoRules committed: ok=%v err=%v", ok, err)
	}
	committedBody := string(committedCh.NewContent)
	if !strings.Contains(committedBody, "## Project Instructions") || !strings.Contains(committedBody, "- `CLAUDE.md`") || !strings.Contains(committedBody, "- `GEMINI.md`") {
		t.Fatalf("committed AGENTS.md missing Project Instructions references:\n%s", committedBody)
	}
	if strings.Contains(committedBody, "- `AGENTS.md`") {
		t.Fatalf("committed AGENTS.md must not self-reference AGENTS.md:\n%s", committedBody)
	}

	// Even when bundle.Rules is empty, non-native included instructions still emit override file cleanly.
	onlyIncludeBundle := IRBundle{
		Opskit: formats.OpskitConfig{Version: 1, Profile: "standard", Projection: "local"},
		IncludeInstructions: []IncludedInstruction{
			{RelPath: "CLAUDE.md", Content: "# Only Claude\n"},
		},
	}
	if _, ok, err := PlanRepoRules("claude", onlyIncludeBundle, repoRoot, "CLAUDE.local.md"); err != nil || ok {
		t.Fatalf("expected claude with empty Rules and only CLAUDE.md include to emit nothing, got ok=%v err=%v", ok, err)
	}
	codexOnlyCh, ok, err := PlanRepoRules("codex", onlyIncludeBundle, repoRoot, "AGENTS.override.md")
	if err != nil || !ok {
		t.Fatalf("expected codex with empty Rules and CLAUDE.md include to emit override, got ok=%v err=%v", ok, err)
	}
	if !strings.Contains(string(codexOnlyCh.NewContent), "<!-- opskit:include CLAUDE.md -->\n# Only Claude") {
		t.Fatalf("unexpected codex override content:\n%s", string(codexOnlyCh.NewContent))
	}
}

func TestRenderSkillStubMDAndPlanSkillTree(t *testing.T) {
	t.Run("preserves_verbatim_frontmatter_and_multiline_yaml", func(t *testing.T) {
		raw := "---\r\n" +
			"name: example-skill\r\n" +
			"description: |\r\n" +
			"  Multi-line description line one.\r\n" +
			"  Multi-line description line two.\r\n" +
			"allowed-tools: Read, Grep, Glob\r\n" +
			"argument-hint: \"<target>\"\r\n" +
			"disable-model-invocation: true\r\n" +
			"user-invocable: true\r\n" +
			"license: MIT\r\n" +
			"compatibility: cross-platform\r\n" +
			"metadata:\r\n" +
			"  owner: team-core\r\n" +
			"  tags:\r\n" +
			"    - workflow\r\n" +
			"---\r\n\r\n# Full Body Should Not Appear\r\nDetailed steps.\r\n"

		sk := SkillDoc{
			Name:         "example-skill",
			Description:  "ignored when verbatim frontmatter exists",
			Content:      raw,
			CanonicalDir: ".opskit/local-skills/custom-dir",
		}
		gotBytes, err := RenderSkillStubMD(sk)
		if err != nil {
			t.Fatalf("RenderSkillStubMD: %v", err)
		}
		got := string(gotBytes)
		if strings.Contains(got, "\r") {
			t.Fatalf("expected LF-only stub output, found CR:\n%q", got)
		}
		want := "---\n" +
			"name: example-skill\n" +
			"description: |\n" +
			"  Multi-line description line one.\n" +
			"  Multi-line description line two.\n" +
			"allowed-tools: Read, Grep, Glob\n" +
			"argument-hint: \"<target>\"\n" +
			"disable-model-invocation: true\n" +
			"user-invocable: true\n" +
			"license: MIT\n" +
			"compatibility: cross-platform\n" +
			"metadata:\n" +
			"  owner: team-core\n" +
			"  tags:\n" +
			"    - workflow\n" +
			"---\n\n" +
			"# example-skill\n\n" +
			"Canonical skill definition: `.opskit/local-skills/custom-dir/SKILL.md`.\n" +
			"Read `.opskit/local-skills/custom-dir/SKILL.md` for full instructions and resolve relative `references/`, `scripts/`, and `assets/` paths under `.opskit/local-skills/custom-dir/`.\n"
		if got != want {
			t.Fatalf("RenderSkillStubMD mismatch:\ngot:\n%s\nwant:\n%s", got, want)
		}
		if strings.Contains(got, "Full Body Should Not Appear") {
			t.Fatalf("stub leaked full skill body:\n%s", got)
		}
	})

	t.Run("fallback_frontmatter_synthesis_when_absent", func(t *testing.T) {
		sk := SkillDoc{
			Name:         "fallback-skill",
			Description:  "Synthesized description.",
			Content:      "# Plain markdown without frontmatter\n",
			CanonicalDir: ".opskit/local-skills/fallback-skill",
		}
		gotBytes, err := RenderSkillStubMD(sk)
		if err != nil {
			t.Fatalf("RenderSkillStubMD fallback: %v", err)
		}
		got := string(gotBytes)
		if !strings.HasPrefix(got, "---\nname: fallback-skill\ndescription: Synthesized description.\n---\n\n# fallback-skill\n") {
			t.Fatalf("unexpected fallback stub:\n%s", got)
		}
		if !strings.Contains(got, "Canonical skill definition: `.opskit/local-skills/fallback-skill/SKILL.md`.") {
			t.Fatalf("missing canonical pointer in fallback stub:\n%s", got)
		}
	})

	t.Run("plan_skill_tree_stub_emits_only_skill_md_and_rejects_bad_scope_or_paths", func(t *testing.T) {
		baseDir := filepath.Join(t.TempDir(), ".claude", "skills")
		stubSkill := SkillDoc{
			Name:         "multi-file-skill",
			Description:  "Repo canonical skill.",
			Content:      "---\nname: multi-file-skill\ndescription: Repo canonical skill.\n---\n# Full Body\n",
			CanonicalDir: ".opskit/local-skills/multi-file-skill",
			Assets: []SkillAsset{
				{RelPath: "references/guide.md", Content: []byte("# Guide\n"), Mode: 0o644},
				{RelPath: "scripts/run.sh", Content: []byte("#!/bin/sh\n"), Mode: 0o755},
			},
		}

		// Valid repo scope with dot-prefixed .opskit/local-skills/... path emits ONLY SKILL.md.
		changes, err := PlanSkillTree("claude", ScopeRepo, baseDir, ".claude/skills/", []SkillDoc{stubSkill})
		if err != nil {
			t.Fatalf("PlanSkillTree stub: %v", err)
		}
		if len(changes) != 1 {
			t.Fatalf("expected 1 PlannedChange (SKILL.md stub only), got %d: %+v", len(changes), changes)
		}
		if changes[0].LockKey != ".claude/skills/multi-file-skill/SKILL.md" {
			t.Fatalf("unexpected LockKey: %q", changes[0].LockKey)
		}
		if strings.Contains(string(changes[0].NewContent), "# Full Body") {
			t.Fatalf("stub must not duplicate full body:\n%s", string(changes[0].NewContent))
		}

		// Negative control: machine scope must fail closed.
		if _, err := PlanSkillTree("claude", ScopeMachine, baseDir, "~/.claude/skills/", []SkillDoc{stubSkill}); err == nil {
			t.Fatal("expected PlanSkillTree to reject CanonicalDir in ScopeMachine")
		}

		// Negative controls: invalid/traversal CanonicalDir values must fail closed.
		badDirs := []string{
			".",
			"..",
			"../escape",
			".opskit/../escape",
			"/etc/passwd",
			`.opskit\local-skills\multi-file-skill`,
			".opskit/local-skills/multi-file-skill/",
			"./.opskit/local-skills/multi-file-skill",
			"C:/Windows/System32",
			" .opskit/local-skills/multi-file-skill",
			".opskit/local-skills/bad`skill",
			".opskit/local-skills/bad\nskill",
			".opskit/local-skills/bad\rskill",
			".opskit/local-skills/bad\tskill",
			".opskit/local-skills/bad\x00skill",
			".opskit/local-skills/bad\x1bskill",
			".opskit/local-skills/bad\x7fskill",
		}
		for _, bad := range badDirs {
			badSkill := stubSkill
			badSkill.CanonicalDir = bad
			if _, err := RenderSkillStubMD(badSkill); err == nil {
				t.Errorf("RenderSkillStubMD accepted invalid CanonicalDir %q", bad)
			}
			if _, err := PlanSkillTree("claude", ScopeRepo, baseDir, ".claude/skills/", []SkillDoc{badSkill}); err == nil {
				t.Errorf("PlanSkillTree accepted invalid CanonicalDir %q", bad)
			}
		}
	})
}

func TestApplyChangePruneDirRootCleanupAndNegativeControls(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	skillsRoot := filepath.Join(root, ".claude", "skills")
	backupDir := filepath.Join(root, "backups")

	// 1. Removing nested skill assets and SKILL.md cleans empty subdirs but NEVER skillsRoot itself.
	refFile := filepath.Join(skillsRoot, "example-skill", "references", "guide.md")
	skillFile := filepath.Join(skillsRoot, "example-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(refFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(refFile, []byte("# Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillFile, []byte("---\nname: example-skill\ndescription: Ex.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	refCh, ok, err := PlanPruneSkillFile("claude", ScopeRepo, PruneTarget{
		Scope:   ScopeRepo,
		LockKey: ".claude/skills/example-skill/references/guide.md",
		Mode:    ModeFile,
	}, skillsRoot, ".claude/skills/")
	if err != nil || !ok {
		t.Fatalf("PlanPruneSkillFile ref: ok=%v err=%v", ok, err)
	}
	if refCh.PruneDirRoot != skillsRoot {
		t.Fatalf("expected PruneDirRoot=%q, got %q", skillsRoot, refCh.PruneDirRoot)
	}
	refCh.BackupDir = backupDir
	if err := ApplyChange(ctx, refCh); err != nil {
		t.Fatalf("ApplyChange prune ref: %v", err)
	}
	if _, err := os.Stat(filepath.Join(skillsRoot, "example-skill", "references")); !os.IsNotExist(err) {
		t.Fatalf("expected empty references/ dir to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(skillFile); err != nil {
		t.Fatalf("expected sibling SKILL.md to survive: %v", err)
	}

	skillCh, ok, err := PlanPruneSkillFile("claude", ScopeRepo, PruneTarget{
		Scope:   ScopeRepo,
		LockKey: ".claude/skills/example-skill/SKILL.md",
		Mode:    ModeFile,
	}, skillsRoot, ".claude/skills/")
	if err != nil || !ok {
		t.Fatalf("PlanPruneSkillFile SKILL.md: ok=%v err=%v", ok, err)
	}
	skillCh.BackupDir = backupDir
	if err := ApplyChange(ctx, skillCh); err != nil {
		t.Fatalf("ApplyChange prune SKILL.md: %v", err)
	}
	if _, err := os.Stat(filepath.Join(skillsRoot, "example-skill")); !os.IsNotExist(err) {
		t.Fatalf("expected empty example-skill/ dir to be removed, stat err=%v", err)
	}
	if info, err := os.Stat(skillsRoot); err != nil || !info.IsDir() {
		t.Fatalf("PruneDirRoot %s must NEVER be removed, err=%v", skillsRoot, err)
	}

	// 2. Negative control: non-empty directory with foreign file must NEVER be removed.
	foreignSkillDir := filepath.Join(skillsRoot, "foreign-skill", "references")
	if err := os.MkdirAll(foreignSkillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	managedAsset := filepath.Join(foreignSkillDir, "managed.md")
	foreignNote := filepath.Join(foreignSkillDir, "user-note.txt")
	if err := os.WriteFile(managedAsset, []byte("# Managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreignNote, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	managedCh, ok, err := PlanPruneSkillFile("claude", ScopeRepo, PruneTarget{
		Scope:   ScopeRepo,
		LockKey: ".claude/skills/foreign-skill/references/managed.md",
		Mode:    ModeFile,
	}, skillsRoot, ".claude/skills/")
	if err != nil || !ok {
		t.Fatalf("PlanPruneSkillFile managed: ok=%v err=%v", ok, err)
	}
	managedCh.BackupDir = backupDir
	if err := ApplyChange(ctx, managedCh); err != nil {
		t.Fatalf("ApplyChange prune managed: %v", err)
	}
	if _, err := os.Stat(managedAsset); !os.IsNotExist(err) {
		t.Fatalf("expected managed.md removed, err=%v", err)
	}
	gotForeign, err := os.ReadFile(foreignNote)
	if err != nil || string(gotForeign) != "keep me\n" {
		t.Fatalf("expected foreign user-note.txt intact, got %q err=%v", string(gotForeign), err)
	}
	if info, err := os.Stat(skillsRoot); err != nil || !info.IsDir() {
		t.Fatalf("PruneDirRoot %s must still exist, err=%v", skillsRoot, err)
	}

	// 3. Negative control: PruneDirRoot containment refuses removing directories outside PruneDirRoot.
	outsideDir := filepath.Join(root, "outside-dir", "nested")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "temp.md")
	if err := os.WriteFile(outsideFile, []byte("tmp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideCh, ok, err := PlanPruneFile("claude", ScopeRepo, outsideFile, "outside/temp.md")
	if err != nil || !ok {
		t.Fatalf("PlanPruneFile outside: ok=%v err=%v", ok, err)
	}
	outsideCh.PruneDirRoot = skillsRoot
	outsideCh.BackupDir = backupDir
	if err := ApplyChange(ctx, outsideCh); err != nil {
		t.Fatalf("ApplyChange outside: %v", err)
	}
	if info, err := os.Stat(outsideDir); err != nil || !info.IsDir() {
		t.Fatalf("directory outside PruneDirRoot must never be removed, err=%v", err)
	}

	// 4. Negative control: symlinked skill subdirectory inside PruneDirRoot must never be removed or traversed.
	realTarget := filepath.Join(root, "real-empty-target")
	if err := os.MkdirAll(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	symLinkDir := filepath.Join(skillsRoot, "sym-skill")
	if err := os.Symlink(realTarget, symLinkDir); err == nil {
		pruneEmptyParentDirs(filepath.Join(symLinkDir, "SKILL.md"), skillsRoot)
		if _, err := os.Lstat(symLinkDir); err != nil {
			t.Fatalf("symlinked skill dir %s must not be removed: %v", symLinkDir, err)
		}
		if info, err := os.Stat(realTarget); err != nil || !info.IsDir() {
			t.Fatalf("symlink target %s must not be removed: %v", realTarget, err)
		}
	}
}

func TestPlanAgentTreeReadOnlyDefaultsAndGuards(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "agents")

	var captured AgentDoc
	changes, err := PlanAgentTree("gemini", ScopeRepo, baseDir, ".gemini/agents/", ".md", []AgentDoc{
		{
			Name:        "ro-default",
			Description: "Directly constructed read-only agent with nil Tools.",
			ReadOnly:    true,
			Tools:       nil,
			Body:        "# Read-only\n",
		},
	}, func(ag AgentDoc) ([]byte, error) {
		captured = ag
		return []byte("rendered"), nil
	})
	if err != nil {
		t.Fatalf("PlanAgentTree read_only with nil Tools: %v", err)
	}
	if len(changes) != 1 {
		t.Fatalf("expected 1 planned change, got %d", len(changes))
	}
	if len(captured.Tools) != 2 || captured.Tools[0] != "read" || captured.Tools[1] != "search" {
		t.Fatalf("expected read_only agent with nil Tools to default to [read search], got %v", captured.Tools)
	}

	for _, mutTool := range []string{"edit", "write", "shell"} {
		_, err := PlanAgentTree("gemini", ScopeRepo, baseDir, ".gemini/agents/", ".md", []AgentDoc{
			{
				Name:        "ro-bad",
				Description: "Mutating tool rejected.",
				ReadOnly:    true,
				Tools:       []string{mutTool},
			},
		}, func(ag AgentDoc) ([]byte, error) {
			return []byte("should-not-render"), nil
		})
		if err == nil || !strings.Contains(err.Error(), "cannot request mutating tool") {
			t.Fatalf("expected mutating tool %q rejection, got %v", mutTool, err)
		}
	}
}
