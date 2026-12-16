package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/budget"
)

func setupPackCLIFixture(t *testing.T) (repoDir, cfgDir, ovTeamDir, ovPrivateDir string) {
	t.Helper()
	tmp := t.TempDir()
	_, cfgDir, _ = isolateEnv(t, tmp)

	repoDir = filepath.Join(tmp, "demo-repo")
	if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(
		"version: 1\nprofile: standard\npacks:\n  - design-review\n  - tauri\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	ovTeamDir = filepath.Join(tmp, "ov-team")
	ovPrivateDir = filepath.Join(tmp, "ov-private")
	for _, d := range []string{
		filepath.Join(ovTeamDir, "packs", "go", "rules"),
		filepath.Join(ovTeamDir, "packs", "team-extra", "rules"),
		filepath.Join(ovTeamDir, "repos", "demo-repo"),
		filepath.Join(ovPrivateDir, "packs", "go", "rules"),
		filepath.Join(cfgDir, "packs", "go", "rules"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ovTeamDir, "packs", "go", "rules", "go.md"), []byte("# Team Go\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovTeamDir, "packs", "team-extra", "rules", "extra.md"), []byte("# Team Extra\nAlways verify migrations.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Overlay per-repo config activates electron at repo scope without touching .opskit.yaml.
	if err := os.WriteFile(filepath.Join(ovTeamDir, "repos", "demo-repo", "repo.yaml"), []byte(
		"version: 1\npacks:\n  - electron\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovPrivateDir, "packs", "go", "rules", "go.md"), []byte("# Private Go\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "packs", "go", "rules", "go.md"), []byte("# Local Go Override\nUse local Go conventions.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	profileYAML := "version: 1\n" +
		"packs:\n" +
		"  - go\n" +
		"  - tauri\n" +
		"overlays:\n" +
		"  - name: team\n" +
		"    path: " + filepath.ToSlash(ovTeamDir) + "\n" +
		"  - name: private\n" +
		"    path: " + filepath.ToSlash(ovPrivateDir) + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return repoDir, cfgDir, ovTeamDir, ovPrivateDir
}

func TestPackListTextAndJSON(t *testing.T) {
	repoDir, _, _, _ := setupPackCLIFixture(t)

	// 1. JSON output with --repo.
	var out, errBuf bytes.Buffer
	code := run([]string{"pack", "list", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack list --json failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	var rep packListReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal pack list JSON: %v\nraw=%s", err, out.String())
	}
	if rep.RepoRoot != repoDir {
		t.Fatalf("repo_root = %q, want %q", rep.RepoRoot, repoDir)
	}
	embeddedNames, err := content.ListPacks()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Packs) != len(embeddedNames)+1 {
		t.Fatalf("expected %d packs (embedded + team-extra), got %d", len(embeddedNames)+1, len(rep.Packs))
	}

	byName := make(map[string]packListEntry, len(rep.Packs))
	for i, p := range rep.Packs {
		if i > 0 && rep.Packs[i-1].Name >= p.Name {
			t.Fatalf("packs not sorted: %q >= %q", rep.Packs[i-1].Name, p.Name)
		}
		byName[p.Name] = p
	}

	// Verify active scopes: machine, repo, both, -.
	if e := byName["go"]; e.Active != "machine" || e.Source != "local" || strings.Join(e.ShadowedSources, ",") != "overlay:private,overlay:team,embedded" {
		t.Fatalf("unexpected go entry: %+v", e)
	}
	if e := byName["tauri"]; e.Active != "both" || e.Source != "embedded" || e.Rules != 1 || e.Skills != 0 || e.Agents != 0 || e.EstTokens <= 0 || e.Bytes <= 0 {
		t.Fatalf("unexpected tauri entry: %+v", e)
	}
	if e := byName["design-review"]; e.Active != "repo" || e.Source != "embedded" || e.Rules != 0 || e.Skills != 0 || e.Agents != 3 || e.EstTokens <= 0 || e.Bytes <= 0 {
		t.Fatalf("unexpected design-review entry: %+v", e)
	}
	if e := byName["electron"]; e.Active != "repo" || e.Source != "embedded" || e.Rules != 1 {
		t.Fatalf("expected electron active=repo via overlay repo.yaml, got: %+v", e)
	}
	if e := byName["rust"]; e.Active != "-" || e.Source != "embedded" || e.Rules != 1 {
		t.Fatalf("unexpected rust entry: %+v", e)
	}
	if e := byName["team-extra"]; e.Active != "-" || e.Source != "overlay:team" || e.Rules != 1 || len(e.ShadowedSources) != 0 {
		t.Fatalf("unexpected team-extra entry: %+v", e)
	}

	// Verify design-review always-on footprint matches budget.Measure on agent metadata (same formula as budget.packs).
	drPack, err := content.LoadPack("design-review")
	if err != nil {
		t.Fatal(err)
	}
	var drItems []budget.Item
	for _, a := range drPack.Agents {
		drItems = append(drItems, budget.Item{Name: "agent:" + a.Name, Text: a.Metadata()})
	}
	wantDRFootprint := budget.Measure(drItems)
	if got := byName["design-review"]; got.EstTokens != wantDRFootprint.EstimatedTokens || got.Bytes != wantDRFootprint.TotalBytes {
		t.Fatalf("design-review footprint = (%d tok, %d B), want (%d tok, %d B)", got.EstTokens, got.Bytes, wantDRFootprint.EstimatedTokens, wantDRFootprint.TotalBytes)
	}

	// 2. Text tabular output includes header, packs, active scopes, and shadowed column.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"pack", "list", "--repo", repoDir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack list text failed: code=%d stderr=%s", code, errBuf.String())
	}
	txt := out.String()
	for _, want := range []string{"NAME", "SOURCE", "ACTIVE", "EST_TOKENS", "SHADOWED", "design-review", "tauri", "electron", "team-extra", "overlay:private, overlay:team, embedded"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("pack list text output missing %q:\n%s", want, txt)
		}
	}
}

func TestPackListOutsideRepoGracefullyOmitsRepoScope(t *testing.T) {
	_, _, _, _ = setupPackCLIFixture(t)
	nonRepo := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(nonRepo); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	var out, errBuf bytes.Buffer
	code := run([]string{"pack", "list", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack list outside repo failed: code=%d stderr=%s", code, errBuf.String())
	}
	var rep packListReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rep.RepoRoot != "" {
		t.Fatalf("expected empty repo_root outside repo, got %q", rep.RepoRoot)
	}
	byName := make(map[string]packListEntry, len(rep.Packs))
	for _, p := range rep.Packs {
		byName[p.Name] = p
	}
	if byName["tauri"].Active != "machine" {
		t.Fatalf("expected tauri active=machine outside repo, got %+v", byName["tauri"])
	}
	if byName["design-review"].Active != "-" {
		t.Fatalf("expected design-review active=- outside repo, got %+v", byName["design-review"])
	}
}

func TestPackShowEmbeddedAndShadowedTextAndJSON(t *testing.T) {
	repoDir, cfgDir, _, _ := setupPackCLIFixture(t)

	// 1. design-review (--json with interleaved flag before pack name).
	var out, errBuf bytes.Buffer
	code := run([]string{"pack", "show", "--json", "--repo", repoDir, "design-review"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack show design-review --json failed: code=%d stderr=%s", code, errBuf.String())
	}
	var dr packShowReport
	if err := unmarshalEnvelopeData(out.Bytes(), &dr); err != nil {
		t.Fatalf("unmarshal design-review: %v", err)
	}
	if dr.Name != "design-review" || dr.Source != "embedded" || dr.Path != "embedded" || dr.Active != "repo" || len(dr.Agents) != 3 {
		t.Fatalf("unexpected design-review show report: %+v", dr)
	}
	if dr.Agents[0].Name != "chief-designer" || dr.Agents[1].Name != "design-advisor" || dr.Agents[2].Name != "design-auditor" {
		t.Fatalf("unexpected design-review agents: %+v", dr.Agents)
	}
	for _, a := range dr.Agents {
		if a.Mode != "subagent" || !a.ReadOnly || a.ModelTier != "high" || len(a.Tools) == 0 || a.BodyEstTokens <= 0 || a.MetadataEstTokens <= 0 {
			t.Fatalf("incomplete agent details for %q: %+v", a.Name, a)
		}
	}

	// Text output for design-review.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"pack", "show", "design-review", "--repo", repoDir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack show design-review text failed: code=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{"Pack:     design-review", "Source:   embedded", "Path:     embedded", "Active:   repo", "Agents (3):", "chief-designer", "design-advisor", "design-auditor", "read_only=true", "model_tier=high"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("pack show design-review text missing %q:\n%s", want, out.String())
		}
	}

	// 2. tauri and electron embedded packs.
	for _, tc := range []struct {
		name       string
		wantActive string
		wantFile   string
	}{
		{name: "tauri", wantActive: "both", wantFile: "tauri.md"},
		{name: "electron", wantActive: "repo", wantFile: "electron.md"},
	} {
		out.Reset()
		errBuf.Reset()
		code = run([]string{"pack", "show", tc.name, "--repo", repoDir, "--json"}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("pack show %s failed: code=%d stderr=%s", tc.name, code, errBuf.String())
		}
		var rep packShowReport
		if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal %s: %v", tc.name, err)
		}
		if rep.Source != "embedded" || rep.Path != "embedded" || rep.Active != tc.wantActive {
			t.Fatalf("unexpected %s report header: %+v", tc.name, rep)
		}
		if len(rep.Rules) != 1 || rep.Rules[0].Name != tc.wantFile || rep.Rules[0].Bytes <= 0 || rep.Rules[0].EstTokens <= 0 {
			t.Fatalf("unexpected %s rules: %+v", tc.name, rep.Rules)
		}
	}

	// 3. Shadowed local pack ("go" overrides overlay:private, overlay:team, embedded).
	out.Reset()
	errBuf.Reset()
	code = run([]string{"pack", "show", "go", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack show go --json failed: code=%d stderr=%s", code, errBuf.String())
	}
	var goRep packShowReport
	if err := unmarshalEnvelopeData(out.Bytes(), &goRep); err != nil {
		t.Fatalf("unmarshal go: %v", err)
	}
	wantGoPath := filepath.Join(cfgDir, "packs", "go")
	if goRep.Source != "local" || goRep.Path != wantGoPath || goRep.Active != "machine" {
		t.Fatalf("unexpected shadowed go header: %+v", goRep)
	}
	if strings.Join(goRep.ShadowedSources, ",") != "overlay:private,overlay:team,embedded" {
		t.Fatalf("unexpected go shadowed_sources: %v", goRep.ShadowedSources)
	}
	if len(goRep.Rules) != 1 || goRep.Rules[0].Name != "go.md" || goRep.Rules[0].ID != "pack-go-go.md" {
		t.Fatalf("unexpected go rules: %+v", goRep.Rules)
	}

	// Text output for shadowed pack displays Shadowed line and on-disk path.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"pack", "show", "go", "--repo", repoDir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack show go text failed: code=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{"Source:   local", "Path:     " + wantGoPath, "Shadowed: overlay:private, overlay:team, embedded", "Active:   machine", "go.md"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("pack show go text missing %q:\n%s", want, out.String())
		}
	}

	// 4. Hybrid pack (orchestration-advanced) includes both rules and skills.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"pack", "show", "orchestration-advanced", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("pack show orchestration-advanced failed: code=%d stderr=%s", code, errBuf.String())
	}
	var orch packShowReport
	if err := unmarshalEnvelopeData(out.Bytes(), &orch); err != nil {
		t.Fatalf("unmarshal orchestration-advanced: %v", err)
	}
	if len(orch.Rules) != 2 || orch.Rules[0].Name != "peer-invalidation.md" || orch.Rules[1].Name != "worktree-and-subagent-safety.md" || len(orch.Skills) != 1 || orch.Skills[0].Name != "orchestrate-only" || orch.Skills[0].MetadataEstTokens <= 0 {
		t.Fatalf("unexpected orchestration-advanced details: %+v", orch)
	}
}

func TestPackErrorsAndUsage(t *testing.T) {
	repoDir, _, _, _ := setupPackCLIFixture(t)

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{
			name:     "unknown pack",
			args:     []string{"pack", "show", "nonexistent-pack", "--repo", repoDir},
			wantCode: 1,
			wantErr:  `unknown pack "nonexistent-pack"`,
		},
		{
			name:     "invalid pack name traversal",
			args:     []string{"pack", "show", "../escape", "--repo", repoDir},
			wantCode: 2,
			wantErr:  "invalid pack name",
		},
		{
			name:     "invalid pack name uppercase",
			args:     []string{"pack", "show", "BadPack", "--repo", repoDir},
			wantCode: 2,
			wantErr:  "invalid pack name",
		},
		{
			name:     "show missing name",
			args:     []string{"pack", "show"},
			wantCode: 2,
			wantErr:  "usage: opskit pack show",
		},
		{
			name:     "list unexpected positional",
			args:     []string{"pack", "list", "extra"},
			wantCode: 2,
			wantErr:  "unexpected argument",
		},
		{
			name:     "invalid repo flag",
			args:     []string{"pack", "list", "--repo", filepath.Join(repoDir, "does-not-exist")},
			wantCode: 2,
			wantErr:  "invalid --repo",
		},
		{
			name:     "unknown subcommand",
			args:     []string{"pack", "nope"},
			wantCode: 2,
			wantErr:  `unknown subcommand "nope"`,
		},
		{
			name:     "missing subcommand",
			args:     []string{"pack"},
			wantCode: 2,
			wantErr:  "opskit pack list",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(tc.args, &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, out.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want substring %q", errBuf.String(), tc.wantErr)
			}
		})
	}

	// Help exits 0.
	var out, errBuf bytes.Buffer
	if code := run([]string{"pack", "--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "opskit pack show") {
		t.Fatalf("pack --help: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
}
