package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/repos"
)

func TestSyncAllFlagMutualExclusivity(t *testing.T) {
	for _, args := range [][]string{
		{"sync", "--all", "--repo", t.TempDir()},
		{"sync", "--all", "--repo-only"},
		{"sync", "--all", "--machine-only"},
	} {
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != 2 {
			t.Errorf("run(%v) = %d, want 2 (stderr=%s)", args, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "mutually exclusive") {
			t.Errorf("run(%v) stderr = %q, want mutually exclusive error", args, errBuf.String())
		}
	}
}

func TestSyncAllCheckDryRunApplyAndMissingRepos(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repo1 := filepath.Join(tmp, "repo-alpha")
	repo2 := filepath.Join(tmp, "repo-beta")
	missingRepo := filepath.Join(tmp, "repo-gone")

	for _, d := range []string{
		home,
		cfgDir,
		dataDir,
		filepath.Join(home, ".claude"),
		gitInfoDir(t, repo1),
		gitInfoDir(t, repo2),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo1, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo2, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, entry := range []repos.Entry{
		// Deliberately seed stale projection/public_repo to verify post-sync refresh in JSON report.
		{Root: repo1, Slug: "repo-alpha"},
		{Root: repo2, Slug: "repo-beta", Projection: "committed"},
	} {
		if _, err := repos.Upsert(ctx, dataDir, entry); err != nil {
			t.Fatalf("Upsert %s: %v", entry.Slug, err)
		}
	}
	// Register a missing directory directly via Upsert then remove it to simulate deleted repo.
	if err := os.MkdirAll(missingRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{Root: missingRepo, Slug: "repo-gone"}); err != nil {
		t.Fatalf("Upsert missingRepo: %v", err)
	}
	if err := os.RemoveAll(missingRepo); err != nil {
		t.Fatal(err)
	}

	// 1. --all --check --json detects drift and exits 1 without mutating disk, while reporting missing repo.
	var out, errBuf bytes.Buffer
	code := run([]string{"sync", "--all", "--check", "--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("sync --all --check = %d, want 1 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var checkRep syncAllReport
	if err := unmarshalEnvelopeData(out.Bytes(), &checkRep); err != nil {
		t.Fatalf("decode check json: %v\n%s", err, out.String())
	}
	if checkRep.Version != 1 || checkRep.Mode != "check" || !checkRep.NeedsApply {
		t.Fatalf("unexpected check report header: %+v", checkRep)
	}
	if checkRep.Summary.TotalRepos != 3 || checkRep.Summary.MissingRepos != 1 || checkRep.Summary.DriftRepos != 2 {
		t.Fatalf("unexpected check summary: %+v", checkRep.Summary)
	}
	if checkRep.Provenance == nil || checkRep.Provenance.Version != 1 || len(checkRep.Provenance.Targets) == 0 {
		t.Fatalf("expected non-empty top-level check provenance, got %+v", checkRep.Provenance)
	}
	for _, r := range checkRep.Repos {
		if r.Slug == "repo-gone" {
			if r.Provenance != nil {
				t.Fatalf("expected nil Provenance for missing repo, got %+v", r.Provenance)
			}
			continue
		}
		if r.Provenance == nil || len(r.Provenance.Targets) == 0 {
			t.Fatalf("expected non-empty per-repo check provenance for %s, got %+v", r.Slug, r.Provenance)
		}
		for _, tgt := range r.Provenance.Targets {
			if tgt.Action == "skip_unchanged" {
				t.Fatalf("unexpected skip_unchanged target in repo %s provenance: %+v", r.Slug, tgt)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(repo1, "CLAUDE.local.md")); !os.IsNotExist(err) {
		t.Fatalf("expected --check not to write repo1 CLAUDE.local.md, err=%v", err)
	}

	// 2. --all --dry-run --json exits 0 without mutating disk.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sync", "--all", "--dry-run", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sync --all --dry-run = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	var dryRep syncAllReport
	if err := unmarshalEnvelopeData(out.Bytes(), &dryRep); err != nil {
		t.Fatalf("decode dry-run json: %v", err)
	}
	if dryRep.Mode != "dry-run" || dryRep.Summary.MissingRepos != 1 || dryRep.Summary.SyncedRepos != 2 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if dryRep.Provenance == nil || len(dryRep.Provenance.Targets) == 0 {
		t.Fatalf("expected dry-run provenance targets, got %+v", dryRep.Provenance)
	}
	if _, err := os.Stat(filepath.Join(repo1, "CLAUDE.local.md")); !os.IsNotExist(err) {
		t.Fatalf("expected --dry-run not to write repo1 CLAUDE.local.md, err=%v", err)
	}

	// 3. --all --json applies machine scope once and syncs both existing repos despite missingRepo.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sync", "--all", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sync --all = %d, want 0 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var applyRep syncAllReport
	if err := unmarshalEnvelopeData(out.Bytes(), &applyRep); err != nil {
		t.Fatalf("decode apply json: %v", err)
	}
	if applyRep.Mode != "apply" || applyRep.Machine.Status != "ok" {
		t.Fatalf("unexpected apply machine state: %+v", applyRep.Machine)
	}
	if applyRep.Summary.TotalRepos != 3 || applyRep.Summary.SyncedRepos != 2 || applyRep.Summary.MissingRepos != 1 || applyRep.Summary.FailedRepos != 0 {
		t.Fatalf("unexpected apply summary: %+v", applyRep.Summary)
	}
	var foundAlphaProjection string
	var alphaHasProv bool
	for _, r := range applyRep.Repos {
		if r.Slug == "repo-alpha" {
			foundAlphaProjection = r.Projection
			alphaHasProv = r.Provenance != nil && len(r.Provenance.Targets) > 0
		}
	}
	if foundAlphaProjection != "local" {
		t.Fatalf("expected post-sync JSON report to refresh repo-alpha projection='local', got %q", foundAlphaProjection)
	}
	if !alphaHasProv || applyRep.Provenance == nil || len(applyRep.Provenance.Targets) == 0 {
		t.Fatalf("expected apply provenance on repo-alpha and top-level report, got alpha=%t top=%+v", alphaHasProv, applyRep.Provenance)
	}
	// Verify .opskit/kit.lock does not bloat with provenance/history prose.
	lockBytes, err := os.ReadFile(filepath.Join(repo1, ".opskit", "kit.lock"))
	if err != nil {
		t.Fatalf("read repo1 kit.lock: %v", err)
	}
	if strings.Contains(string(lockBytes), "provenance") || strings.Contains(string(lockBytes), "overlay_changes") {
		t.Fatalf("kit.lock must not store provenance history prose: %s", string(lockBytes))
	}

	if _, err := os.Stat(filepath.Join(repo1, "CLAUDE.local.md")); err != nil {
		t.Fatalf("expected repo1 CLAUDE.local.md after sync --all: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo2, "AGENTS.md")); err != nil {
		t.Fatalf("expected repo2 AGENTS.md after sync --all: %v", err)
	}

	// 4. Subsequent --all --check (text mode) passes cleanly with exit 0.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sync", "--all", "--check"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sync --all --check after apply = %d, want 0 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "missing=1") || !strings.Contains(out.String(), "repo-alpha") {
		t.Fatalf("expected text summary output, got:\n%s", out.String())
	}

	// 5. Subsequent --all --check --json reports no pending target deltas in provenance.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sync", "--all", "--check", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sync --all --check --json after apply = %d, want 0 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var cleanRep syncAllReport
	if err := unmarshalEnvelopeData(out.Bytes(), &cleanRep); err != nil {
		t.Fatalf("decode clean check json: %v", err)
	}
	if cleanRep.Provenance != nil {
		t.Fatalf("expected nil Provenance when all targets are skip_unchanged, got %+v", cleanRep.Provenance)
	}
	for _, r := range cleanRep.Repos {
		if r.Provenance != nil {
			t.Fatalf("expected nil per-repo Provenance for %s when unchanged, got %+v", r.Slug, r.Provenance)
		}
	}
}

func TestSyncAllPartialFailureHealthyRepoStillSynced(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	healthyRepo := filepath.Join(tmp, "repo-healthy")
	failingRepo := filepath.Join(tmp, "repo-failing")

	for _, d := range []string{
		home, cfgDir, dataDir,
		filepath.Join(home, ".claude"),
		gitInfoDir(t, healthyRepo),
		gitInfoDir(t, failingRepo),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(healthyRepo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(failingRepo, ".opskit.yaml"), []byte("version: 1\nbogus_unknown: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, entry := range []repos.Entry{
		{Root: healthyRepo, Slug: "repo-healthy"},
		{Root: failingRepo, Slug: "repo-failing"},
	} {
		if _, err := repos.Upsert(ctx, dataDir, entry); err != nil {
			t.Fatal(err)
		}
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"sync", "--all", "--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("sync --all partial failure = %d, want 1 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var rep syncAllReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode json: %v\n%s", err, out.String())
	}
	if rep.Summary.TotalRepos != 2 || rep.Summary.SyncedRepos != 1 || rep.Summary.FailedRepos != 1 {
		t.Fatalf("unexpected partial failure summary: %+v", rep.Summary)
	}
	if _, err := os.Stat(filepath.Join(healthyRepo, "CLAUDE.local.md")); err != nil {
		t.Fatalf("expected healthy repo to still sync despite failing sibling repo: %v", err)
	}
}

func TestEnrollUpdatesReposJSONAndDotRepo(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoA := filepath.Join(tmp, "service-alpha")
	repoB := filepath.Join(tmp, "service-beta")
	for _, d := range []string{home, cfgDir, dataDir, repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	var out, errBuf bytes.Buffer
	if code := run([]string{"enroll", "--repo", repoA, "--public-repo"}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll --repo failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	t.Chdir(repoB)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"enroll", "--repo", "."}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll --repo . failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	reg, err := repos.Load(dataDir)
	if err != nil {
		t.Fatalf("repos.Load: %v", err)
	}
	if len(reg.Repos) != 2 {
		t.Fatalf("expected 2 enrolled repos in repos.json, got %+v", reg.Repos)
	}
	bySlug := map[string]repos.Entry{}
	for _, e := range reg.Repos {
		bySlug[e.Slug] = e
	}
	if a, ok := bySlug["service-alpha"]; !ok || !a.PublicRepo {
		t.Fatalf("unexpected service-alpha entry: %+v", bySlug)
	}
	if b, ok := bySlug["service-beta"]; !ok || b.PublicRepo {
		t.Fatalf("unexpected service-beta entry (expected real slug, not '.'): %+v", bySlug)
	}
}

func TestDoctorBudgetPacksCanonicalSlugAndRepoOverride(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "worktrees", "wt-branch")
	ovRoot := filepath.Join(tmp, "my-fleet")
	ovRepoDir := filepath.Join(ovRoot, "repos", "example-service")
	packRuleDir := filepath.Join(ovRoot, "packs", "bloated-pack", "rules")
	for _, d := range []string{home, cfgDir, dataDir, repoDir, ovRepoDir, packRuleDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if out, err := exec.Command("git", "-C", repoDir, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "config", "remote.origin.url", "https://example.com/hive-controls/example-service.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote: %v (%s)", err, string(out))
	}

	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: my-fleet\n    path: "+ovRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRepoDir, "repo.yaml"), []byte("version: 1\npacks:\n  - bloated-pack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bloatedText := strings.Repeat("word ", budget.MaxSinglePackRuleWarnTokens+100)
	if err := os.WriteFile(filepath.Join(packRuleDir, "huge.md"), []byte(bloatedText), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)

	var rep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	var packsChk doctor.CheckResult
	found := false
	for _, c := range rep.Checks {
		if c.ID == "budget.packs" {
			packsChk = c
			found = true
			break
		}
	}
	if !found {
		t.Fatal("missing budget.packs check")
	}
	if packsChk.Status != doctor.StatusWarn || !strings.Contains(packsChk.Message, "bloated-pack") {
		t.Fatalf("expected budget.packs StatusWarn mentioning bloated-pack from overlay repos/example-service/repo.yaml, got %+v", packsChk)
	}
}

func TestSyncDryRunSurfacesHonestHookCapabilities(t *testing.T) {
	t.Setenv("PATH", "")

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "demo-repo")
	for _, d := range []string{
		home, cfgDir, dataDir, repoDir,
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".codex"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n  gemini:\n    enabled: true\n  codex:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(
		"version: 1\nprofile: standard\nlifecycle_hooks:\n  pre_tool_use:\n    - name: guard\n      argv: [\"echo\", \"ok\"]\n      matcher: \"*\"\n      on_failure: block\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"sync", "--dry-run", "--repo", repoDir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sync --dry-run failed: code=%d stderr=%s", code, errBuf.String())
	}
	text := out.String()
	for _, want := range []string{
		"hooks capability:",
		"gemini lacks Stop",
		"no native hook sync: codex",
		"hooks lifecycle:",
		"untrusted",
		"opskit hook trust",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected sync --dry-run text output to contain %q, got:\n%s", want, text)
		}
	}

	// Ensure --check exit code (1 when drift exists) and --json structure remain intact.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"sync", "--check", "--json", "--repo", repoDir}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("sync --check --json expected exit 1 on drift, got %d (stderr=%s)", code, errBuf.String())
	}
	var planDoc map[string]any
	if err := unmarshalEnvelopeData(out.Bytes(), &planDoc); err != nil {
		t.Fatalf("decode sync --check --json: %v\n%s", err, out.String())
	}
	if _, ok := planDoc["needs_apply"]; !ok {
		t.Fatalf("expected needs_apply field in sync --check --json: %+v", planDoc)
	}

	// Verify --diff implies --dry-run and prints unified diff hunks cleanly.
	out.Reset()
	errBuf.Reset()
	if code = run([]string{"sync", "--diff", "--repo-only", "--repo", repoDir}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --diff failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "+++ b/") || !strings.Contains(out.String(), "<!-- opskit:begin -->") {
		t.Fatalf("expected unified diff output from sync --diff, got:\n%s", out.String())
	}
}

func TestSyncDiffSummaryFlagsSingleRepoAndAll(t *testing.T) {
	// 1. Mutually exclusive preview flags must fail with exit code 2.
	for _, args := range [][]string{
		{"sync", "--stat", "--name-only"},
		{"sync", "--diff-full", "--stat"},
		{"sync", "--diff-full", "--name-only"},
	} {
		var out, errBuf bytes.Buffer
		if code := run(args, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "mutually exclusive") {
			t.Fatalf("run(%v) = code %d stderr=%q, want code 2 + mutually exclusive", args, code, errBuf.String())
		}
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "demo-repo")
	for _, d := range []string{
		home, cfgDir, dataDir,
		filepath.Join(home, ".claude"),
		gitInfoDir(t, repoDir),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\nprojection: committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".opskit", "local-rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Ensure new AGENTS.md exceeds DefaultMaxCreateDiffLines (40) to exercise --diff capping vs --diff-full.
	var longRule strings.Builder
	longRule.WriteString("# Extra Repo Guidelines\n\n")
	for i := 1; i <= 30; i++ {
		longRule.WriteString("- Guideline item\n")
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit", "local-rules", "extra.md"), []byte(longRule.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.Upsert(context.Background(), dataDir, repos.Entry{
		Root:       repoDir,
		Slug:       "demo-repo",
		Projection: "committed",
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Single-repo --stat implies --dry-run and prints A/M/D +ins -del summary without writing disk.
	var out, errBuf bytes.Buffer
	if code := run([]string{"sync", "--stat", "--repo-only", "--repo", repoDir}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --stat failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "AGENTS.md") || !strings.Contains(out.String(), "file(s) changed") || !strings.Contains(out.String(), "A") {
		t.Fatalf("unexpected --stat output:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(repoDir, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatalf("--stat must not write AGENTS.md to disk")
	}

	// 3. Single-repo --name-only prints changed paths only (no plan table header), and respects --check exit 1.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--name-only", "--check", "--repo-only", "--repo", repoDir}, &out, &errBuf); code != 1 {
		t.Fatalf("sync --name-only --check = %d, want 1 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "AGENTS.md") || strings.Contains(out.String(), "LOCK_KEY") || strings.Contains(out.String(), "@@") {
		t.Fatalf("expected clean path-only output from --name-only, got:\n%s", out.String())
	}

	// 4. Default --diff caps large new-file bodies with --diff-full hint; --diff-full emits uncapped bodies.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--diff", "--repo-only", "--repo", repoDir}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --diff failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "pass --diff-full for full new-file bodies") {
		t.Fatalf("expected default --diff to cap new AGENTS.md with --diff-full hint, got:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--diff-full", "--repo-only", "--repo", repoDir}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --diff-full failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "pass --diff-full for full new-file bodies") || !strings.Contains(out.String(), "<!-- opskit:end -->") {
		t.Fatalf("expected --diff-full to emit uncapped new-file body, got:\n%s", out.String())
	}

	// 5. sync --all reuses the exact same --stat, --name-only, and --diff-full options.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--all", "--stat"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --all --stat failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "# repo: demo-repo") || !strings.Contains(out.String(), "file(s) changed") {
		t.Fatalf("unexpected sync --all --stat output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--all", "--name-only"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync --all --name-only failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "# repo: demo-repo") || !strings.Contains(out.String(), "AGENTS.md") || strings.Contains(out.String(), "SLUG") {
		t.Fatalf("unexpected sync --all --name-only output:\n%s", out.String())
	}
}

// The line `opskit enroll` ends with names the same steps, in the same order, as the README Quickstart:
// adopt first when there is something to adopt, plain sync when there is not, then the git gate and doctor.
func TestEnrollNextStepFollowsTheQuickstart(t *testing.T) {
	adoptFirst := enrollNextStep(3)
	for _, want := range []string{"opskit adopt --apply --sync", "opskit git-gate install", "opskit doctor --board"} {
		if !strings.Contains(adoptFirst, want) {
			t.Errorf("with strata found, %q missing from %q", want, adoptFirst)
		}
	}
	plain := enrollNextStep(0)
	for _, want := range []string{"opskit sync`", "opskit git-gate install", "opskit doctor --board"} {
		if !strings.Contains(plain, want) {
			t.Errorf("with nothing to adopt, %q missing from %q", want, plain)
		}
	}
	// The old line named `sync --repo-only`, which the README never tells anyone to run.
	for _, line := range []string{adoptFirst, plain} {
		if strings.Contains(line, "--repo-only") {
			t.Errorf("next step still names --repo-only: %q", line)
		}
	}
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Skipf("README not readable from the test directory: %v", err)
	}
	for _, step := range []string{"opskit adopt --apply --sync", "opskit git-gate install", "opskit doctor --board"} {
		if !strings.Contains(string(readme), step) {
			t.Errorf("README Quickstart no longer names %q, which enroll's next step does", step)
		}
	}
}
