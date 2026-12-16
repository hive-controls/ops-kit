package overlay_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func testResolver(t *testing.T, home, cfg string) paths.Resolver {
	t.Helper()
	return paths.Resolver{
		GOOS:    "darwin",
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			if k == "OPSKIT_CONFIG_DIR" {
				return cfg, true
			}
			return "", false
		},
	}
}

func TestOverlayPrecedenceRulesSkillsPacksAndDiscovery(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfg := filepath.Join(root, "cfg")
	ov1 := filepath.Join(home, "ov-team")
	ov2 := filepath.Join(root, "ov-private")

	for _, d := range []string{
		filepath.Join(cfg, "packs", "custom-pack", "rules"),
		filepath.Join(ov1, "rules"),
		filepath.Join(ov1, "skills", "shared-skill"),
		filepath.Join(ov1, "packs", "go", "rules"),
		filepath.Join(ov1, "packs", "org-only", "rules"),
		filepath.Join(ov2, "rules"),
		filepath.Join(ov2, "skills", "shared-skill"),
		filepath.Join(ov2, "skills", "private-skill"),
		filepath.Join(ov2, "packs", "go", "rules"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	write := func(p, body string) {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write(filepath.Join(ov1, "rules", "common.md"), "# Team common rule")
	write(filepath.Join(ov2, "rules", "common.md"), "# Private common override")
	write(filepath.Join(ov2, "rules", "extra.md"), "# Private extra rule")

	write(filepath.Join(ov1, "skills", "shared-skill", "SKILL.md"), "---\nname: shared-skill\ndescription: team version\n---\nTeam body\n")
	write(filepath.Join(ov2, "skills", "shared-skill", "SKILL.md"), "---\nname: shared-skill\ndescription: private version\n---\nPrivate body\n")
	write(filepath.Join(ov2, "skills", "private-skill", "SKILL.md"), "---\nname: private-skill\ndescription: private only\n---\nPrivate only\n")

	write(filepath.Join(ov1, "fleet-index.yaml"), "version: 1\n")
	write(filepath.Join(ov2, "providers.yaml"), "version: 1\n")
	write(filepath.Join(ov2, "dispatch-targets.yaml"), "version: 1\n")

	disabled := false
	enabled := true
	prof := formats.ProfileConfig{
		Version: 1,
		Overlays: []formats.OverlaySpec{
			{Name: "team", Path: "~/ov-team", Enabled: &enabled},
			{Name: "disabled-ov", Path: filepath.Join(root, "does-not-exist"), Enabled: &disabled},
			{Name: "private", Path: ov2},
		},
	}

	res := testResolver(t, home, cfg)
	resolved, err := overlay.ResolveOverlays(res, prof)
	if err != nil {
		t.Fatalf("ResolveOverlays: %v", err)
	}
	if len(resolved) != 2 || resolved[0].Name != "team" || resolved[1].Name != "private" {
		t.Fatalf("unexpected resolved overlays: %+v", resolved)
	}

	rules, err := overlay.LoadRules(resolved)
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 merged rules, got %d (%+v)", len(rules), rules)
	}
	if rules[0].Name != "overlay-common.md" || !strings.Contains(rules[0].Content, "Private common override") {
		t.Fatalf("expected later overlay rule to win, got %+v", rules[0])
	}

	skills, err := overlay.LoadSkills(resolved)
	if err != nil {
		t.Fatalf("LoadSkills: %v", err)
	}
	if len(skills) != 2 {
		t.Fatalf("expected 2 merged skills, got %d", len(skills))
	}
	if skills[1].Name != "shared-skill" || skills[1].Description != "private version" {
		t.Fatalf("expected later overlay skill to win, got %+v", skills[1])
	}

	// Pack resolution precedence: config-dir > later overlay > earlier overlay.
	if dir, src, ok, err := overlay.ResolvePackDir(resolved, cfg, "custom-pack"); err != nil || !ok || !strings.HasPrefix(src, "local:") || dir == "" {
		t.Fatalf("expected config-dir pack override, got ok=%v src=%q dir=%q err=%v", ok, src, dir, err)
	}
	if dir, src, ok, err := overlay.ResolvePackDir(resolved, cfg, "go"); err != nil || !ok || src != "overlay:private" || !strings.HasPrefix(dir, ov2) {
		t.Fatalf("expected later overlay pack to win, got ok=%v src=%q dir=%q err=%v", ok, src, dir, err)
	}
	if _, src, ok, err := overlay.ResolvePackDir(resolved, cfg, "org-only"); err != nil || !ok || src != "overlay:team" {
		t.Fatalf("expected earlier overlay pack, got ok=%v src=%q err=%v", ok, src, err)
	}
	if _, _, ok, err := overlay.ResolvePackDir(resolved, cfg, "missing"); err != nil || ok {
		t.Fatalf("expected missing pack to return ok=false err=nil, got ok=%v err=%v", ok, err)
	}
	if _, _, _, err := overlay.ResolvePackDir(resolved, cfg, "../escape"); err == nil {
		t.Fatal("expected traversal pack name to fail validation")
	}

	if got := overlay.FleetIndexPaths(resolved); len(got) != 1 || got[0] != filepath.Join(ov1, "fleet-index.yaml") {
		t.Fatalf("unexpected FleetIndexPaths: %+v", got)
	}
	if got := overlay.ProvidersPaths(resolved); len(got) != 1 || got[0] != filepath.Join(ov2, "providers.yaml") {
		t.Fatalf("unexpected ProvidersPaths: %+v", got)
	}
	if got := overlay.DispatchTargetsPaths(resolved); len(got) != 1 || got[0] != filepath.Join(ov2, "dispatch-targets.yaml") {
		t.Fatalf("unexpected DispatchTargetsPaths: %+v", got)
	}
}

func TestOverlayRejectsSymlinksAndMissingDir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfg := filepath.Join(root, "cfg")
	ovDir := filepath.Join(root, "ov")
	if err := os.MkdirAll(filepath.Join(ovDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(root, "target.md")
	if err := os.WriteFile(targetFile, []byte("# target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, filepath.Join(ovDir, "rules", "sym.md")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}

	res := testResolver(t, home, cfg)
	ov, err := overlay.ResolveOverlays(res, formats.ProfileConfig{
		Version:  1,
		Overlays: []formats.OverlaySpec{{Name: "ov", Path: ovDir}},
	})
	if err != nil {
		t.Fatalf("ResolveOverlays: %v", err)
	}
	if _, err := overlay.LoadRules(ov); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection error, got: %v", err)
	}

	if _, err := overlay.ResolveOverlays(res, formats.ProfileConfig{
		Version:  1,
		Overlays: []formats.OverlaySpec{{Name: "missing", Path: filepath.Join(root, "nope")}},
	}); err == nil {
		t.Fatal("expected missing overlay dir to error")
	}

	// Symlinked <packName> dir inside packs/ must be rejected cleanly.
	extPackTarget := filepath.Join(root, "ext-pack-dir")
	if err := os.MkdirAll(extPackTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ovDir, "packs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extPackTarget, filepath.Join(ovDir, "packs", "sympack")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, _, _, err := overlay.ResolvePackDir(ov, cfg, "sympack"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlinked pack dir error, got: %v", err)
	}

	// Symlinked packs/ parent dir inside <cfg>/packs must be rejected cleanly.
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extPackTarget, filepath.Join(cfg, "packs")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, _, _, err := overlay.ResolvePackDir(ov, cfg, "any-pack"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlinked packs parent dir error, got: %v", err)
	}
}

func TestLoadRepoOverrideSymmetricAndLegacyPrecedence(t *testing.T) {
	root := t.TempDir()
	ov1 := filepath.Join(root, "ov1")
	ov2 := filepath.Join(root, "ov2")

	for _, d := range []string{
		filepath.Join(ov1, "repo-rules", "my-app"),
		filepath.Join(ov1, "repos", "my-app", "rules"),
		filepath.Join(ov1, "repos", "my-app", "skills", "deploy-check"),
		filepath.Join(ov2, "repo-rules", "my-app"),
		filepath.Join(ov2, "repos", "my-app", "rules"),
		filepath.Join(ov2, "repos", "my-app", "skills", "deploy-check"),
		filepath.Join(ov2, "repos", "my-app", "skills", "repo-only-skill"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	write := func(p, body string) {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Precedence: ov1/repo-rules < ov1/repos/rules < ov2/repo-rules < ov2/repos/rules.
	write(filepath.Join(ov1, "repo-rules", "my-app", "01-shared.md"), "ov1 legacy\n")
	write(filepath.Join(ov1, "repo-rules", "my-app", "02-legacy-only.md"), "legacy-only\n")
	write(filepath.Join(ov1, "repos", "my-app", "rules", "01-shared.md"), "ov1 symmetric\n")
	write(filepath.Join(ov2, "repo-rules", "my-app", "03-from-ov2-legacy.md"), "ov2 legacy\n")
	write(filepath.Join(ov2, "repos", "my-app", "rules", "01-shared.md"), "ov2 symmetric\n")
	write(filepath.Join(ov2, "repos", "my-app", "rules", "03-from-ov2-legacy.md"), "ov2 symmetric overrides ov2 legacy\n")

	// Skills across overlays.
	write(filepath.Join(ov1, "repos", "my-app", "skills", "deploy-check", "SKILL.md"), "---\nname: deploy-check\ndescription: ov1 deploy\n---\nBody 1\n")
	write(filepath.Join(ov2, "repos", "my-app", "skills", "deploy-check", "SKILL.md"), "---\nname: deploy-check\ndescription: ov2 deploy\n---\nBody 2\n")
	write(filepath.Join(ov2, "repos", "my-app", "skills", "repo-only-skill", "SKILL.md"), "---\nname: repo-only-skill\ndescription: repo skill\n---\nBody 3\n")

	// repo.yaml merge across overlays.
	write(filepath.Join(ov1, "repos", "my-app", "repo.yaml"), `version: 1
projection: committed
track_local_authored: true
packs:
  - go
  - sec
preserve_paths:
  - AGENTS.md
include_instructions:
  - CLAUDE.md
mcps:
  shared-mcp:
    command: old-bin
    enabled: true
  ov1-only:
    command: ov1-bin
lifecycle_hooks:
  session_start:
    - name: check-env
      argv: ["echo", "ov1"]
      timeout_seconds: 5
  pre_tool_use:
    - name: guard-a
      argv: ["echo", "a"]
      matcher: "Bash"
`)
	write(filepath.Join(ov2, "repos", "my-app", "repo.yaml"), `version: 1
projection: local
packs:
  - sec
  - docs
preserve_paths:
  - AGENTS.md
  - CLAUDE.md
include_instructions:
  - CLAUDE.md
  - .github/copilot-instructions.md
mcps:
  shared-mcp:
    command: new-bin
    enabled: true
  ov2-only:
    command: ov2-bin
lifecycle_hooks:
  session_start:
    - name: check-env
      argv: ["echo", "ov2"]
      timeout_seconds: 8
    - name: extra-start
      argv: ["echo", "extra"]
`)

	overlays := []overlay.Overlay{
		{Name: "team", Root: ov1},
		{Name: "private", Root: ov2},
	}

	// Backward-compatible LoadRepoRules still returns legacy rules only.
	legacyOnly, err := overlay.LoadRepoRules(overlays, "my-app")
	if err != nil {
		t.Fatalf("LoadRepoRules: %v", err)
	}
	if len(legacyOnly) != 3 {
		t.Fatalf("expected 3 legacy rules, got %d: %+v", len(legacyOnly), legacyOnly)
	}

	bundle, err := overlay.LoadRepoOverride(overlays, "my-app")
	if err != nil {
		t.Fatalf("LoadRepoOverride: %v", err)
	}
	if len(bundle.Rules) != 3 {
		t.Fatalf("expected 3 merged rules, got %d: %+v", len(bundle.Rules), bundle.Rules)
	}
	if bundle.Rules[0].Name != "overlay-repo-01-shared.md" || strings.TrimSpace(bundle.Rules[0].Content) != "ov2 symmetric" {
		t.Fatalf("unexpected 01-shared rule: %+v", bundle.Rules[0])
	}
	if bundle.Rules[2].Name != "overlay-repo-03-from-ov2-legacy.md" || strings.TrimSpace(bundle.Rules[2].Content) != "ov2 symmetric overrides ov2 legacy" {
		t.Fatalf("expected symmetric rule to override legacy rule in same overlay, got %+v", bundle.Rules[2])
	}

	if len(bundle.Skills) != 2 {
		t.Fatalf("expected 2 merged skills, got %d", len(bundle.Skills))
	}
	if bundle.Skills[0].Name != "deploy-check" || bundle.Skills[0].Description != "ov2 deploy" {
		t.Fatalf("expected ov2 skill to win, got %+v", bundle.Skills[0])
	}

	if bundle.Config == nil {
		t.Fatal("expected non-nil merged Config")
	}
	if bundle.Config.Projection != "local" {
		t.Fatalf("expected Projection=local, got %q", bundle.Config.Projection)
	}
	if bundle.Config.TrackLocalAuthored == nil || !*bundle.Config.TrackLocalAuthored {
		t.Fatalf("expected TrackLocalAuthored=true preserved from earlier overlay, got %v", bundle.Config.TrackLocalAuthored)
	}
	if strings.Join(bundle.Config.Packs, ",") != "go,sec,docs" {
		t.Fatalf("unexpected deduplicated packs: %v", bundle.Config.Packs)
	}
	if strings.Join(bundle.Config.PreservePaths, ",") != "AGENTS.md,CLAUDE.md" {
		t.Fatalf("unexpected deduplicated preserve_paths: %v", bundle.Config.PreservePaths)
	}
	if strings.Join(bundle.Config.IncludeInstructions, ",") != "CLAUDE.md,.github/copilot-instructions.md" {
		t.Fatalf("unexpected deduplicated include_instructions: %v", bundle.Config.IncludeInstructions)
	}
	if bundle.Config.MCPs["shared-mcp"].Command != "new-bin" || bundle.Config.MCPs["ov1-only"].Command != "ov1-bin" || bundle.Config.MCPs["ov2-only"].Command != "ov2-bin" {
		t.Fatalf("unexpected merged MCPs: %+v", bundle.Config.MCPs)
	}
	if bundle.Config.LifecycleHooks == nil || len(bundle.Config.LifecycleHooks.SessionStart) != 2 {
		t.Fatalf("unexpected merged SessionStart hooks: %+v", bundle.Config.LifecycleHooks)
	}
	if bundle.Config.LifecycleHooks.SessionStart[0].Argv[1] != "ov2" || len(bundle.Config.LifecycleHooks.PreToolUse) != 1 {
		t.Fatalf("expected later hook override and preserved pre_tool_use: %+v", bundle.Config.LifecycleHooks)
	}
}

func TestLoadRepoOverrideRejectsInvalidSlugAndSymlinks(t *testing.T) {
	root := t.TempDir()
	ovDir := filepath.Join(root, "ov")
	if err := os.MkdirAll(filepath.Join(ovDir, "repos", "app", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	overlays := []overlay.Overlay{{Name: "ov", Root: ovDir}}

	for _, badSlug := range []string{"", " ", ".", "..", "a/b", `a\b`, "../escape"} {
		if _, err := overlay.LoadRepoOverride(overlays, badSlug); err == nil {
			t.Errorf("LoadRepoOverride(%q) succeeded, want error", badSlug)
		}
	}

	outside := filepath.Join(root, "outside.yaml")
	if err := os.WriteFile(outside, []byte("version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ovDir, "repos", "app", "repo.yaml")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, err := overlay.LoadRepoOverride(overlays, "app"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for repo.yaml, got: %v", err)
	}
	_ = os.Remove(filepath.Join(ovDir, "repos", "app", "repo.yaml"))

	// Symlinked rule inside repos/<slug>/rules/.
	if err := os.Symlink(outside, filepath.Join(ovDir, "repos", "app", "rules", "sym.md")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, err := overlay.LoadRepoOverride(overlays, "app"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for repos/app/rules/sym.md, got: %v", err)
	}
	_ = os.Remove(filepath.Join(ovDir, "repos", "app", "rules", "sym.md"))

	// Schema-invalid repo.yaml must be rejected.
	if err := os.WriteFile(filepath.Join(ovDir, "repos", "app", "repo.yaml"), []byte("version: 1\nprojection: invalid\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := overlay.LoadRepoOverride(overlays, "app"); err == nil {
		t.Fatal("expected schema validation error for invalid repo.yaml")
	}

	// Symlinked <overlay>/repos/<slug> directory must be rejected.
	outsideRepoDir := filepath.Join(root, "outside-repo-dir")
	if err := os.MkdirAll(filepath.Join(outsideRepoDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideRepoDir, filepath.Join(ovDir, "repos", "sym-slug")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, err := overlay.LoadRepoOverride(overlays, "sym-slug"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for repos/sym-slug dir, got: %v", err)
	}
	_ = os.Remove(filepath.Join(ovDir, "repos", "sym-slug"))

	// Symlinked <overlay>/repos directory must be rejected.
	ovSymRepos := filepath.Join(root, "ov-sym-repos")
	if err := os.MkdirAll(ovSymRepos, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideRepoDir, filepath.Join(ovSymRepos, "repos")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, err := overlay.LoadRepoOverride([]overlay.Overlay{{Name: "ov-sym-repos", Root: ovSymRepos}}, "app"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection for repos dir, got: %v", err)
	}
}

func TestDiscoverPacksAndResolvePackAllPrecedenceAndShadowing(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "cfg")
	ov1 := filepath.Join(root, "ov1")
	ov2 := filepath.Join(root, "ov2")

	for _, d := range []string{
		filepath.Join(cfg, "packs", "go", "rules"),
		filepath.Join(cfg, "packs", "local-only", "rules"),
		filepath.Join(ov1, "packs", "go", "rules"),
		filepath.Join(ov1, "packs", "team-pack", "rules"),
		filepath.Join(ov2, "packs", "go", "rules"),
		filepath.Join(ov2, "packs", "team-pack", "rules"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(cfg, "packs", "go", "rules", "go.md"), []byte("# Local Go\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cfg, "packs", "local-only", "rules", "local.md"), []byte("# Local Only\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ov1, "packs", "go", "rules", "go.md"), []byte("# Team Go\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ov1, "packs", "team-pack", "rules", "team.md"), []byte("# Team Pack\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ov2, "packs", "go", "rules", "go.md"), []byte("# Private Go\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ov2, "packs", "team-pack", "rules", "team.md"), []byte("# Private Team Pack\n"), 0o644)

	overlays := []overlay.Overlay{
		{Name: "team", Root: ov1},
		{Name: "private", Root: ov2},
	}

	all, err := overlay.DiscoverPacks(overlays, cfg)
	if err != nil {
		t.Fatalf("DiscoverPacks: %v", err)
	}
	byName := make(map[string]overlay.PackResolution, len(all))
	for i, r := range all {
		if i > 0 && all[i-1].Name >= r.Name {
			t.Fatalf("DiscoverPacks not strictly sorted: %q >= %q", all[i-1].Name, r.Name)
		}
		byName[r.Name] = r
	}

	goRes, ok := byName["go"]
	if !ok || goRes.Source != "local" || goRes.Dir != filepath.Join(cfg, "packs", "go") {
		t.Fatalf("unexpected go resolution: %+v", goRes)
	}
	wantGoShadow := []string{"overlay:private", "overlay:team", "embedded"}
	if strings.Join(goRes.ShadowedSources, ",") != strings.Join(wantGoShadow, ",") {
		t.Fatalf("go shadowed_sources = %v, want %v", goRes.ShadowedSources, wantGoShadow)
	}
	loadedGo, err := goRes.Load()
	if err != nil || len(loadedGo.Rules) != 1 || !strings.Contains(loadedGo.Rules[0].Content, "Local Go") {
		t.Fatalf("unexpected loaded go pack: %+v err=%v", loadedGo, err)
	}

	teamRes, ok := byName["team-pack"]
	if !ok || teamRes.Source != "overlay:private" || strings.Join(teamRes.ShadowedSources, ",") != "overlay:team" {
		t.Fatalf("unexpected team-pack resolution: %+v", teamRes)
	}

	localOnlyRes, ok := byName["local-only"]
	if !ok || localOnlyRes.Source != "local" || len(localOnlyRes.ShadowedSources) != 0 {
		t.Fatalf("unexpected local-only resolution: %+v", localOnlyRes)
	}

	tauriRes, ok := byName["tauri"]
	if !ok || tauriRes.Source != "embedded" || tauriRes.Dir != "" || len(tauriRes.ShadowedSources) != 0 {
		t.Fatalf("unexpected embedded tauri resolution: %+v", tauriRes)
	}

	singleGo, found, err := overlay.ResolvePackAll(overlays, cfg, "go")
	if err != nil || !found || singleGo.Source != "local" || strings.Join(singleGo.ShadowedSources, ",") != strings.Join(wantGoShadow, ",") {
		t.Fatalf("ResolvePackAll(go) = (%+v, %v, %v)", singleGo, found, err)
	}
	if _, found, err := overlay.ResolvePackAll(overlays, cfg, "nonexistent"); err != nil || found {
		t.Fatalf("ResolvePackAll(nonexistent) = (found=%v, err=%v), want (false, nil)", found, err)
	}
	if _, _, err := overlay.ResolvePackAll(overlays, cfg, "../escape"); err == nil {
		t.Fatal("expected invalid pack name error from ResolvePackAll")
	}

	// Negative control: symlinked pack entry inside packs/ must be rejected by DiscoverPacks.
	symTarget := filepath.Join(root, "outside-pack")
	if err := os.MkdirAll(symTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symTarget, filepath.Join(ov1, "packs", "sym-pack")); err == nil {
		if _, err := overlay.DiscoverPacks(overlays, cfg); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected DiscoverPacks symlink rejection, got %v", err)
		}
	}
}
