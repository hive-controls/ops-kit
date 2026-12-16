package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/doctor"
)

func setupLocalAddRepoAndProfile(t *testing.T, tmp string, harnesses ...string) (repoDir, homeDir, cfgDir, dataDir string) {
	t.Helper()
	homeDir, cfgDir, dataDir = isolateEnv(t, tmp)

	repoDir = filepath.Join(tmp, "example-repo")
	if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var b strings.Builder
	b.WriteString("version: 1\nharnesses:\n")
	for _, h := range harnesses {
		b.WriteString("  " + h + ":\n    enabled: true\n")
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return repoDir, homeDir, cfgDir, dataDir
}

func TestLocalAddRuleAndSkillWithImmediateSync(t *testing.T) {
	tmp := t.TempDir()
	repoDir, _, _, dataDir := setupLocalAddRepoAndProfile(t, tmp, "claude", "codex")

	// 1. Add local rule (interleaved flag order) and verify immediate sync.
	var out, errBuf bytes.Buffer
	code := run([]string{"local", "add", "rule", "team-style", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("local add rule failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	var rep localAddReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode JSON: %v\nraw=%s", err, out.String())
	}
	wantRulePath := filepath.Join(repoDir, ".opskit", "local-rules", "team-style.md")
	if rep.Kind != "rule" || rep.Name != "team-style" || rep.Path != wantRulePath || rep.Fleet || !rep.Synced || rep.SyncApplied == 0 {
		t.Fatalf("unexpected local add rule report: %+v", rep)
	}

	rawRule, err := os.ReadFile(wantRulePath)
	if err != nil || !strings.HasPrefix(string(rawRule), "# team-style\n") {
		t.Fatalf("unexpected rule content: %q (err=%v)", string(rawRule), err)
	}
	agentsMD, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if err != nil || !strings.Contains(string(agentsMD), "# team-style") {
		t.Fatalf("expected immediate sync to project rule into AGENTS.md, got %q (err=%v)", string(agentsMD), err)
	}

	// 2. Refuse overwriting existing rule without --force.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"local", "add", "rule", "team-style", "--repo", repoDir}, &out, &errBuf); code == 0 {
		t.Fatalf("expected overwrite without --force to fail")
	}
	if !strings.Contains(errBuf.String(), "--force") {
		t.Fatalf("expected --force hint on existing target, got %q", errBuf.String())
	}

	// 3. Overwrite with --force succeeds and creates 0600 backup under <dataDir>/backups.
	if err := os.WriteFile(wantRulePath, []byte("# team-style\nCustom edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"local", "add", "rule", "team-style", "--force", "--repo", repoDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("local add rule --force failed: code=%d stderr=%s", code, errBuf.String())
	}
	backups, err := os.ReadDir(filepath.Join(dataDir, "backups"))
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected centralized 0600 backup on --force overwrite, got entries=%v err=%v", backups, err)
	}

	// 4. Add local skill and verify SKILL.md frontmatter + immediate projection to claude & codex.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"local", "add", "--repo", repoDir, "skill", "deploy-check", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("local add skill failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var skRep localAddReport
	if err := unmarshalEnvelopeData(out.Bytes(), &skRep); err != nil {
		t.Fatalf("decode skill JSON: %v", err)
	}
	wantSkillPath := filepath.Join(repoDir, ".opskit", "local-skills", "deploy-check", "SKILL.md")
	if skRep.Kind != "skill" || skRep.Name != "deploy-check" || skRep.Path != wantSkillPath || !skRep.Synced || skRep.SyncApplied == 0 {
		t.Fatalf("unexpected local add skill report: %+v", skRep)
	}

	rawSkill, err := os.ReadFile(wantSkillPath)
	if err != nil {
		t.Fatal(err)
	}
	parsedName, parsedDesc, err := content.ParseSkillFrontmatter(string(rawSkill))
	if err != nil || parsedName != "deploy-check" || strings.TrimSpace(parsedDesc) == "" {
		t.Fatalf("invalid SKILL.md frontmatter: name=%q desc=%q err=%v", parsedName, parsedDesc, err)
	}

	for _, projected := range []string{
		filepath.Join(repoDir, ".claude", "skills", "deploy-check", "SKILL.md"),
		filepath.Join(repoDir, ".codex", "skills", "deploy-check", "SKILL.md"),
	} {
		if _, err := os.Stat(projected); err != nil {
			t.Fatalf("expected immediate sync to project %s: %v", projected, err)
		}
	}

	// 5. --no-sync scaffolds without syncing.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"local", "add", "skill", "offline-only", "--no-sync", "--repo", repoDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("local add --no-sync failed: code=%d stderr=%s", code, errBuf.String())
	}
	var noSyncRep localAddReport
	if err := unmarshalEnvelopeData(out.Bytes(), &noSyncRep); err != nil {
		t.Fatal(err)
	}
	if noSyncRep.Synced || noSyncRep.SyncApplied != 0 {
		t.Fatalf("expected synced=false and sync_applied=0 with --no-sync, got %+v", noSyncRep)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".claude", "skills", "offline-only", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("expected --no-sync not to project skill into .claude/skills")
	}
}

func TestLocalAddFleetOverlayAndValidation(t *testing.T) {
	tmp := t.TempDir()
	homeDir, cfgDir, dataDir := isolateEnv(t, tmp)
	_ = homeDir
	_ = dataDir

	repoDir := filepath.Join(tmp, "worktree-dir")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repoDir, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "remote", "add", "origin", "https://github.com/example/canonical-svc.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ov1 := filepath.Join(tmp, "fleet-primary")
	ov2 := filepath.Join(tmp, "fleet-secondary")
	for _, d := range []string{ov1, ov2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	profileYAML := "version: 1\nharnesses:\n  claude:\n    enabled: true\noverlays:\n  - name: primary\n    path: " + ov1 + "\n    enabled: true\n  - name: secondary\n    path: " + ov2 + "\n    enabled: true\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default --fleet picks first enabled overlay ("primary") and canonical slug ("canonical-svc").
	var out, errBuf bytes.Buffer
	code := run([]string{"local", "add", "rule", "fleet-rule", "--fleet", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("local add --fleet failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var rep localAddReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(ov1, "repos", "canonical-svc", "rules", "fleet-rule.md")
	if !rep.Fleet || rep.Overlay != "primary" || rep.Slug != "canonical-svc" || rep.Path != wantPath || !rep.Synced || rep.SyncApplied == 0 {
		t.Fatalf("unexpected --fleet report: %+v", rep)
	}
	agentsMD, err := os.ReadFile(filepath.Join(repoDir, "AGENTS.md"))
	if err != nil || !strings.Contains(string(agentsMD), "# fleet-rule") {
		t.Fatalf("expected fleet repo rule synced into AGENTS.md, got %q (err=%v)", string(agentsMD), err)
	}

	// Explicit --overlay secondary targets ov2.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"local", "add", "skill", "fleet-skill", "--fleet", "--overlay", "secondary", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("local add --fleet --overlay secondary failed: code=%d stderr=%s", code, errBuf.String())
	}
	wantSkill := filepath.Join(ov2, "repos", "canonical-svc", "skills", "fleet-skill", "SKILL.md")
	if _, err := os.Stat(wantSkill); err != nil {
		t.Fatalf("missing fleet skill at %s: %v", wantSkill, err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".claude", "skills", "fleet-skill", "SKILL.md")); err != nil {
		t.Fatalf("expected fleet skill synced to .claude/skills: %v", err)
	}

	// Unknown --overlay fails cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"local", "add", "rule", "x-rule", "--fleet", "--overlay", "missing", "--repo", repoDir}, &out, &errBuf); code == 0 {
		t.Fatalf("expected unknown --overlay to fail")
	}

	// --overlay without --fleet fails with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"local", "add", "rule", "x-rule", "--overlay", "primary", "--repo", repoDir}, &out, &errBuf); code != 2 {
		t.Fatalf("expected --overlay without --fleet exit 2, got %d", code)
	}
}

func TestLocalAddRejectionsAndDoctorStrayIntegration(t *testing.T) {
	tmp := t.TempDir()
	repoDir, _, cfgDir, _ := setupLocalAddRepoAndProfile(t, tmp, "claude")

	var out, errBuf bytes.Buffer

	// 1. Invalid names and core-skill collisions rejected.
	for _, badName := range []string{".", "..", "a/b", `a\b`, "BadName", "1digit", "has space"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"local", "add", "rule", badName, "--repo", repoDir}, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for invalid name %q, got %d", badName, code)
		}
	}
	for _, coreSkill := range []string{"assign", "memory", "ops"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"local", "add", "skill", coreSkill, "--repo", repoDir}, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for core skill collision %q, got %d", coreSkill, code)
		}
	}

	// 2. Outside repo fails cleanly when --repo omitted.
	outside := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(outside); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code := run([]string{"local", "add", "rule", "outside-rule"}, &out, &errBuf)
	_ = os.Chdir(origWD)
	if code != 2 {
		t.Fatalf("expected exit 2 outside repo, got %d (stderr=%s)", code, errBuf.String())
	}

	// 3. Symlink rejection on local target dir & fleet intermediate dir.
	if runtime.GOOS != "windows" {
		if err := os.MkdirAll(filepath.Join(repoDir, ".opskit"), 0o755); err != nil {
			t.Fatal(err)
		}
		outsideTarget := filepath.Join(tmp, "outside-rules")
		if err := os.MkdirAll(outsideTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(repoDir, ".opskit", "local-rules")); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"local", "add", "rule", "sym-rule", "--repo", repoDir}, &out, &errBuf); code == 0 {
			t.Fatalf("expected symlinked .opskit/local-rules to be rejected")
		}

		// Fleet symlinked intermediate repos/ directory rejected.
		ovRoot := filepath.Join(tmp, "sym-fleet")
		if err := os.MkdirAll(ovRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(ovRoot, "repos")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: sym\n    path: "+ovRoot+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"local", "add", "rule", "sym-fleet-rule", "--fleet", "--repo", repoDir}, &out, &errBuf); code == 0 {
			t.Fatalf("expected symlinked overlay repos/ dir to be rejected")
		}
	}

	// 4. End-to-end doctor integration: stray .claude/rules/stray.md shows up in stray.harness_files.
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "rules", "stray.md"), []byte("# Stray rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	var docRep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &docRep); err != nil {
		t.Fatalf("decode doctor JSON: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	var strayChk *doctor.CheckResult
	for i := range docRep.Checks {
		if docRep.Checks[i].ID == "stray.harness_files" {
			strayChk = &docRep.Checks[i]
			break
		}
	}
	if strayChk == nil {
		t.Fatalf("missing stray.harness_files check in doctor report")
	}
	if strayChk.Status != doctor.StatusWarn || !strings.Contains(strayChk.Message, ".claude/rules/stray.md") || !strings.Contains(strayChk.Hint, "opskit local add") {
		t.Fatalf("unexpected stray.harness_files result: %+v", *strayChk)
	}
}
