package content_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/denylist"
)

func TestEmbeddedContentWithinBudget(t *testing.T) {
	rules, err := content.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	ruleItems := make([]budget.Item, 0, len(rules))
	for _, r := range rules {
		ruleItems = append(ruleItems, budget.Item{Name: r.Name, Text: r.Content})
	}
	if _, err := budget.CheckRules(ruleItems); err != nil {
		t.Fatalf("CheckRules: %v", err)
	}

	skills, err := content.LoadSkills()
	if err != nil {
		t.Fatalf("LoadSkills: %v", err)
	}
	skillItems := make([]budget.Item, 0, len(skills))
	for _, s := range skills {
		skillItems = append(skillItems, budget.Item{Name: s.Name, Text: s.Metadata})
	}
	if _, err := budget.CheckSkillMetadata(skillItems); err != nil {
		t.Fatalf("CheckSkillMetadata: %v", err)
	}
}

func TestParseSkillFrontmatterEOF(t *testing.T) {
	doc := "---\nname: demo\ndescription: Frontmatter ending at EOF without trailing newline.\n---"
	name, desc, err := content.ParseSkillFrontmatter(doc)
	if err != nil {
		t.Fatalf("ParseSkillFrontmatter EOF: %v", err)
	}
	if name != "demo" || desc == "" {
		t.Fatalf("unexpected frontmatter: name=%q desc=%q", name, desc)
	}
}

func TestEmbeddedPacksLoadCleanly(t *testing.T) {
	packs, err := content.ListPacks()
	if err != nil {
		t.Fatalf("ListPacks: %v", err)
	}
	wantPacks := []string{
		"async-dispatch",
		"ci-full",
		"ci-light",
		"decide",
		"design-review",
		"design-sprint",
		"electron",
		"go",
		"luau",
		"orchestration-advanced",
		"planning",
		"providers",
		"python",
		"react",
		"rust",
		"swift",
		"tauri",
		"typescript",
		"ui-verify",
	}
	if len(packs) != len(wantPacks) {
		t.Fatalf("expected %d embedded packs, got %d (%v)", len(wantPacks), len(packs), packs)
	}
	for i, name := range wantPacks {
		if packs[i] != name {
			t.Fatalf("pack[%d] = %q, want %q", i, packs[i], name)
		}
		pk, err := content.LoadPack(name)
		if err != nil {
			t.Fatalf("LoadPack(%q): %v", name, err)
		}
		if len(pk.Rules) == 0 && len(pk.Skills) == 0 && len(pk.Agents) == 0 {
			t.Fatalf("pack %q has zero rules, zero skills, and zero agents", name)
		}
		if len(pk.Rules) > 0 {
			items := make([]budget.Item, 0, len(pk.Rules))
			for _, r := range pk.Rules {
				if findings := denylist.ScanBytes(r.Name, []byte(r.Content), true); len(findings) > 0 {
					t.Fatalf("pack %q rule %q triggered denylist: %+v", name, r.Name, findings)
				}
				items = append(items, budget.Item{Name: r.Name, Text: r.Content})
			}
			rep := budget.Measure(items)
			if rep.EstimatedTokens > budget.MaxSinglePackRuleWarnTokens {
				t.Fatalf("pack %q rules estimated %d tokens exceeds MaxSinglePackRuleWarnTokens (%d)", name, rep.EstimatedTokens, budget.MaxSinglePackRuleWarnTokens)
			}
			if rep.TotalBytes > 32*1024 {
				t.Fatalf("pack %q rules %d bytes exceeds 32 KiB cap", name, rep.TotalBytes)
			}
			t.Logf("pack %q rules: %d file(s), %d est. tokens, %d bytes", name, rep.ItemCount, rep.EstimatedTokens, rep.TotalBytes)
		}
		for _, ag := range pk.Agents {
			est := budget.EstimateTokens(ag.Raw)
			if est > budget.MaxSingleAgentWarnTokens {
				t.Fatalf("pack %q agent %q estimated %d tokens exceeds MaxSingleAgentWarnTokens (%d)", name, ag.Name, est, budget.MaxSingleAgentWarnTokens)
			}
			if len(ag.Raw) > budget.MaxSingleAgentWarnBytes {
				t.Fatalf("pack %q agent %q is %d bytes, exceeds MaxSingleAgentWarnBytes (%d)", name, ag.Name, len(ag.Raw), budget.MaxSingleAgentWarnBytes)
			}
			if findings := denylist.ScanBytes(ag.RelPath, []byte(ag.Raw), true); len(findings) > 0 {
				t.Fatalf("pack %q agent %q triggered denylist: %+v", name, ag.Name, findings)
			}
			t.Logf("pack %q agent %q: %d est. tokens, %d bytes", name, ag.Name, est, len(ag.Raw))
		}
	}
	designReviewPack, err := content.LoadPack("design-review")
	if err != nil {
		t.Fatalf("LoadPack(design-review): %v", err)
	}
	if len(designReviewPack.Agents) != 3 {
		t.Fatalf("expected 3 agents in design-review pack, got %d (%+v)", len(designReviewPack.Agents), designReviewPack.Agents)
	}
	if designReviewPack.Agents[0].Name != "chief-designer" || designReviewPack.Agents[1].Name != "design-advisor" || designReviewPack.Agents[2].Name != "design-auditor" {
		t.Fatalf("unexpected design-review agents: %+v", designReviewPack.Agents)
	}
	for _, ag := range designReviewPack.Agents {
		if !ag.ReadOnly || ag.ModelTier != "high" || ag.Mode != "subagent" {
			t.Fatalf("design-review agent %q unexpected metadata: read_only=%t model_tier=%q mode=%q", ag.Name, ag.ReadOnly, ag.ModelTier, ag.Mode)
		}
		if est := budget.EstimateTokens(ag.Raw); est > 1500 {
			t.Fatalf("design-review agent %q estimated %d tokens exceeds 1500-token target", ag.Name, est)
		}
	}
	luauPack, err := content.LoadPack("luau")
	if err != nil {
		t.Fatalf("LoadPack(luau): %v", err)
	}
	if len(luauPack.Rules) != 1 || luauPack.Rules[0].Name != "pack-luau-luau.md" {
		t.Fatalf("unexpected luau pack rules: %+v", luauPack.Rules)
	}
	tauriPack, err := content.LoadPack("tauri")
	if err != nil {
		t.Fatalf("LoadPack(tauri): %v", err)
	}
	if len(tauriPack.Rules) != 1 || tauriPack.Rules[0].Name != "pack-tauri-tauri.md" {
		t.Fatalf("unexpected tauri pack rules: %+v", tauriPack.Rules)
	}
	if !strings.Contains(tauriPack.Rules[0].Content, "src-tauri/capabilities/") || !strings.Contains(tauriPack.Rules[0].Content, "#[tauri::command]") {
		t.Fatalf("tauri pack rule missing expected Tauri v2 guidance")
	}
	electronPack, err := content.LoadPack("electron")
	if err != nil {
		t.Fatalf("LoadPack(electron): %v", err)
	}
	if len(electronPack.Rules) != 1 || electronPack.Rules[0].Name != "pack-electron-electron.md" {
		t.Fatalf("unexpected electron pack rules: %+v", electronPack.Rules)
	}
	if !strings.Contains(electronPack.Rules[0].Content, "contextIsolation: true") || !strings.Contains(electronPack.Rules[0].Content, "contextBridge.exposeInMainWorld") {
		t.Fatalf("electron pack rule missing expected Electron security guidance")
	}
	orchPack, err := content.LoadPack("orchestration-advanced")
	if err != nil {
		t.Fatalf("LoadPack(orchestration-advanced): %v", err)
	}
	if len(orchPack.Rules) != 2 ||
		orchPack.Rules[0].Name != "pack-orchestration-advanced-peer-invalidation.md" ||
		orchPack.Rules[1].Name != "pack-orchestration-advanced-worktree-and-subagent-safety.md" {
		t.Fatalf("unexpected orchestration-advanced pack rules: %+v", orchPack.Rules)
	}
	if est := budget.EstimateTokens(orchPack.Rules[0].Content); est > 500 {
		t.Fatalf("orchestration-advanced peer-invalidation rule estimated %d tokens exceeds 500-token target", est)
	}
	if len(orchPack.Skills) != 1 || orchPack.Skills[0].Name != "orchestrate-only" {
		t.Fatalf("unexpected orchestration-advanced pack skills: %+v", orchPack.Skills)
	}
	if _, err := content.LoadPack("nonexistent-pack"); err == nil {
		t.Fatal("expected LoadPack error for unknown pack")
	}
}

func TestLoadSkillDirFSAndOSMultiFileAndSecurity(t *testing.T) {
	fsys := fstest.MapFS{
		"skills/hunt/SKILL.md":           {Data: []byte("---\nname: hunt\ndescription: Hunt scanner.\n---\n# Hunt\n")},
		"skills/hunt/references/ops.md":  {Data: []byte("# Operations\n")},
		"skills/hunt/scripts/run.sh":     {Data: []byte("#!/bin/sh\necho ok\n")},
		"skills/hunt/.DS_Store":          {Data: []byte("junk")},
		"skills/hunt/.hidden/secret.txt": {Data: []byte("ignored")},
	}
	skFS, err := content.LoadSkillDirFS(fsys, "skills/hunt")
	if err != nil {
		t.Fatalf("LoadSkillDirFS: %v", err)
	}
	if len(skFS.Assets) != 2 {
		t.Fatalf("expected 2 non-hidden assets, got %+v", skFS.Assets)
	}
	if content.IsSafeSkillRelPath("../escape.md") {
		t.Fatalf("expected traversal relpath rejected by IsSafeSkillRelPath")
	}
	symFS := fstest.MapFS{
		"skills/hunt/SKILL.md":          {Data: []byte("---\nname: hunt\ndescription: Hunt scanner.\n---\n# Hunt\n")},
		"skills/hunt/references/sym.md": {Data: []byte("target"), Mode: fs.ModeSymlink | 0o777},
	}
	if _, err := content.LoadSkillDirFS(symFS, "skills/hunt"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected LoadSkillDirFS synthetic symlink rejection, got %v", err)
	}
	if skFS.Assets[0].RelPath != "references/ops.md" || skFS.Assets[0].Mode != 0o644 {
		t.Fatalf("unexpected asset[0]: %+v", skFS.Assets[0])
	}
	if skFS.Assets[1].RelPath != "scripts/run.sh" || skFS.Assets[1].Mode != 0o755 {
		t.Fatalf("unexpected asset[1]: %+v", skFS.Assets[1])
	}

	root := t.TempDir()
	skDir := filepath.Join(root, "hunt-scan")
	if err := os.MkdirAll(filepath.Join(skDir, "references"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(skDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skDir, "SKILL.md"), []byte("---\nname: hunt-scan\ndescription: Hunt scan.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skDir, "references", "operations.md"), []byte("# Ops\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skDir, "scripts", "helper.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skDir, ".DS_Store"), []byte("mac"), 0o644); err != nil {
		t.Fatal(err)
	}
	skOS, err := content.LoadSkillDirOS(root, skDir)
	if err != nil {
		t.Fatalf("LoadSkillDirOS: %v", err)
	}
	if len(skOS.Assets) != 2 || skOS.Assets[0].RelPath != "references/operations.md" || skOS.Assets[1].RelPath != "scripts/helper.sh" {
		t.Fatalf("unexpected OS assets: %+v", skOS.Assets)
	}
	if runtime.GOOS != "windows" && skOS.Assets[1].Mode != 0o755 {
		t.Fatalf("expected 0755 executable asset mode, got %o", skOS.Assets[1].Mode)
	}

	// Negative control: symlink inside skill directory must be rejected.
	outside := filepath.Join(root, "outside.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o644)
	if err := os.Symlink(outside, filepath.Join(skDir, "references", "leak.md")); err == nil {
		if _, err := content.LoadSkillDirOS(root, skDir); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected symlink error from LoadSkillDirOS, got %v", err)
		}
	}

	// Verify `.sh` without 0755 bit still normalizes to 0755 parity in LoadSkillDirOS.
	shPackDir := filepath.Join(root, "sh-skill")
	if err := os.MkdirAll(filepath.Join(shPackDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(shPackDir, "SKILL.md"), []byte("---\nname: sh-skill\ndescription: sh.\n---\n"), 0o644)
	_ = os.WriteFile(filepath.Join(shPackDir, "scripts", "check.sh"), []byte("#!/bin/sh\necho ok\n"), 0o644)
	shSkill, err := content.LoadSkillDirOS(root, shPackDir)
	if err != nil {
		t.Fatalf("LoadSkillDirOS .sh parity: %v", err)
	}
	if len(shSkill.Assets) != 1 || shSkill.Assets[0].Mode != 0o755 {
		t.Fatalf("expected .sh asset normalized to 0755, got %+v", shSkill.Assets)
	}
}

func TestLoadPackDirRejectsOversizedSymlinkAndFIFO(t *testing.T) {
	// 1. Reject symlink inside pack rules/skills.
	rootSym := t.TempDir()
	packSym := filepath.Join(rootSym, "sym-pack")
	if err := os.MkdirAll(filepath.Join(packSym, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(rootSym, "outside.md")
	_ = os.WriteFile(outside, []byte("# outside\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(packSym, "rules", "leak.md")); err == nil {
		if _, err := content.LoadPackDir("sym-pack", packSym); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected LoadPackDir symlink rejection, got %v", err)
		}
	}

	// 2. Reject oversized file (> MaxSkillAssetBytes).
	rootBig := t.TempDir()
	packBig := filepath.Join(rootBig, "big-pack")
	if err := os.MkdirAll(filepath.Join(packBig, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	bigFile := filepath.Join(packBig, "rules", "huge.md")
	f, err := os.Create(bigFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(content.MaxSkillAssetBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := content.LoadPackDir("big-pack", packBig); err == nil || !strings.Contains(err.Error(), "byte cap") {
		t.Fatalf("expected LoadPackDir byte cap rejection, got %v", err)
	}

	// 3. Reject non-regular file (FIFO) on Unix.
	rootFIFO := t.TempDir()
	packFIFO := filepath.Join(rootFIFO, "fifo-pack")
	if err := os.MkdirAll(filepath.Join(packFIFO, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if createTestFIFO(t, filepath.Join(packFIFO, "rules", "pipe.md")) {
		if _, err := content.LoadPackDir("fifo-pack", packFIFO); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected LoadPackDir regular-file rejection on FIFO, got %v", err)
		}
	}

	// 4. Reject oversized asset and FIFO directly through LoadSkillTreeOS / LoadSkillAssetsOS.
	rootSkillBig := t.TempDir()
	skillsBigRoot := filepath.Join(rootSkillBig, "skills")
	badBigRefs := filepath.Join(skillsBigRoot, "bad-skill", "references")
	if err := os.MkdirAll(badBigRefs, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(skillsBigRoot, "bad-skill", "SKILL.md"), []byte("---\nname: bad-skill\ndescription: big\n---\n"), 0o644)
	bf, err := os.Create(filepath.Join(badBigRefs, "huge.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bf.Truncate(content.MaxSkillAssetBytes + 1); err != nil {
		_ = bf.Close()
		t.Fatal(err)
	}
	_ = bf.Close()
	if _, err := content.LoadSkillTreeOS(rootSkillBig, skillsBigRoot); err == nil || !strings.Contains(err.Error(), "byte cap") {
		t.Fatalf("expected LoadSkillTreeOS oversized asset rejection, got %v", err)
	}

	rootSkillFIFO := t.TempDir()
	skillsFIFORoot := filepath.Join(rootSkillFIFO, "skills")
	badFIFORefs := filepath.Join(skillsFIFORoot, "bad-skill", "references")
	if err := os.MkdirAll(badFIFORefs, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(skillsFIFORoot, "bad-skill", "SKILL.md"), []byte("---\nname: bad-skill\ndescription: fifo\n---\n"), 0o644)
	if createTestFIFO(t, filepath.Join(badFIFORefs, "pipe.md")) {
		if _, err := content.LoadSkillTreeOS(rootSkillFIFO, skillsFIFORoot); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected LoadSkillTreeOS FIFO asset rejection, got %v", err)
		}
	}

	// 5. Reject symlinked skills/ dir, direct skills/evil.fifo, stray file, and FIFO/symlink inside orphan & .hidden dirs.
	rootSymSkills := t.TempDir()
	packSymSkills := filepath.Join(rootSymSkills, "sym-skills-pack")
	targetSkills := filepath.Join(rootSymSkills, "external-skills")
	if err := os.MkdirAll(packSymSkills, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetSkills, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetSkills, filepath.Join(packSymSkills, "skills")); err == nil {
		if _, err := content.LoadPackDir("sym-skills-pack", packSymSkills); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected LoadPackDir symlinked skills/ rejection, got %v", err)
		}
	}

	rootDirectFIFO := t.TempDir()
	packDirectFIFO := filepath.Join(rootDirectFIFO, "direct-fifo-pack")
	if err := os.MkdirAll(filepath.Join(packDirectFIFO, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if createTestFIFO(t, filepath.Join(packDirectFIFO, "skills", "evil.fifo")) {
		if _, err := content.LoadPackDir("direct-fifo-pack", packDirectFIFO); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected LoadPackDir rejection on skills/evil.fifo, got %v", err)
		}
	}

	// Non-hidden stray regular file directly under skills/ must be rejected.
	rootStrayFile := t.TempDir()
	packStrayFile := filepath.Join(rootStrayFile, "stray-file-pack")
	if err := os.MkdirAll(filepath.Join(packStrayFile, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(packStrayFile, "skills", "README.md"), []byte("# stray\n"), 0o644)
	if _, err := content.LoadPackDir("stray-file-pack", packStrayFile); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected LoadPackDir rejection on stray skills/README.md, got %v", err)
	}

	rootOrphanFIFO := t.TempDir()
	packOrphanFIFO := filepath.Join(rootOrphanFIFO, "orphan-fifo-pack")
	if err := os.MkdirAll(filepath.Join(packOrphanFIFO, "skills", "orphan-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if createTestFIFO(t, filepath.Join(packOrphanFIFO, "skills", "orphan-dir", "evil.fifo")) {
		if _, err := content.LoadPackDir("orphan-fifo-pack", packOrphanFIFO); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected LoadPackDir rejection on FIFO inside skills/orphan-dir, got %v", err)
		}
	}

	rootHiddenSym := t.TempDir()
	packHiddenSym := filepath.Join(rootHiddenSym, "hidden-sym-pack")
	if err := os.MkdirAll(filepath.Join(packHiddenSym, "skills", ".hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideHidden := filepath.Join(rootHiddenSym, "outside.txt")
	_ = os.WriteFile(outsideHidden, []byte("leak"), 0o644)
	if err := os.Symlink(outsideHidden, filepath.Join(packHiddenSym, "skills", ".hidden", "leak.txt")); err == nil {
		if _, err := content.LoadPackDir("hidden-sym-pack", packHiddenSym); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected LoadPackDir rejection on symlink inside skills/.hidden, got %v", err)
		}
	}

	// Hidden regular dotkeep like skills/.gitkeep must still be allowed cleanly.
	rootDotkeep := t.TempDir()
	packDotkeep := filepath.Join(rootDotkeep, "dotkeep-pack")
	if err := os.MkdirAll(filepath.Join(packDotkeep, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(packDotkeep, "skills", ".gitkeep"), nil, 0o644)
	if _, err := content.LoadPackDir("dotkeep-pack", packDotkeep); err != nil {
		t.Fatalf("expected LoadPackDir to allow skills/.gitkeep, got %v", err)
	}
}

func TestLoadSkillTreeOSSetsDirNameWhenFolderDiffersFromFrontmatterName(t *testing.T) {
	root := t.TempDir()
	skillsDir := filepath.Join(root, ".opskit", "local-skills")
	customDir := filepath.Join(skillsDir, "custom-folder-name")
	matchingDir := filepath.Join(skillsDir, "matching-skill")
	for _, d := range []string{customDir, matchingDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(customDir, "SKILL.md"), []byte("---\nname: example-skill\ndescription: Skill whose folder differs from frontmatter name.\n---\n# Example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(matchingDir, "SKILL.md"), []byte("---\nname: matching-skill\ndescription: Skill whose folder matches frontmatter name.\n---\n# Matching\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := content.LoadSkillTreeOS(root, skillsDir)
	if err != nil {
		t.Fatalf("LoadSkillTreeOS: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 skills, got %d (%+v)", len(got), got)
	}
	byName := make(map[string]content.Skill, len(got))
	for _, sk := range got {
		byName[sk.Name] = sk
	}
	if sk, ok := byName["example-skill"]; !ok || sk.DirName != "custom-folder-name" {
		t.Fatalf("expected example-skill DirName=%q, got %+v", "custom-folder-name", sk)
	}
	if sk, ok := byName["matching-skill"]; !ok || sk.DirName != "matching-skill" {
		t.Fatalf("expected matching-skill DirName=%q, got %+v", "matching-skill", sk)
	}
}
