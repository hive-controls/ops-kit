package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

func TestCLIAdoptOutPlanAndConfirmSHAAndGitGateTrustGuards(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{home, repo, cfgDir, dataDir, filepath.Join(repo, ".claude")} {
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

	t.Setenv("HOME", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash scripts/missing.sh"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. `opskit adopt --repo <repo> --scope repo --out-plan <file> --json`
	planPath := filepath.Join(root, "plan.json")
	var stdout, stderr bytes.Buffer
	code := runAdopt([]string{"--repo", repo, "--scope", "repo", "--out-plan", planPath, "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runAdopt scan failed (code=%d): stderr=%s", code, stderr.String())
	}
	rawPlan, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read --out-plan: %v", err)
	}
	var plan adopt.Plan
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if plan.PlanSHA256 == "" || len(plan.Items) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// 1b. `--apply --plan --dry-run` prints `plan_sha256=` and `--confirm-plan-sha256` hint.
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "repo", "--apply", "--plan", planPath, "--dry-run"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected --apply --plan --dry-run exit 0, got code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "plan_sha256="+plan.PlanSHA256) || !strings.Contains(stdout.String(), "confirm: pass --confirm-plan-sha256 "+plan.PlanSHA256) {
		t.Fatalf("expected dry-run stdout to print plan_sha256 and confirm hint, got:\n%s", stdout.String())
	}

	// 2. Non-interactive `--apply --plan` without `--confirm-plan-sha256` or `--yes-recommended` must exit 2.
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "repo", "--apply", "--plan", planPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 without confirmation, got %d (stderr=%s)", code, stderr.String())
	}

	// 3. Wrong `--confirm-plan-sha256` must fail closed (exit 1) and not mutate disk.
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "repo", "--apply", "--plan", planPath, "--confirm-plan-sha256", "deadbeef"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "plan SHA-256 mismatch") {
		t.Fatalf("expected SHA mismatch exit 1, got code=%d stderr=%s", code, stderr.String())
	}

	// 4. Exact `--confirm-plan-sha256` succeeds and strips broken hook.
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "repo", "--apply", "--plan", planPath, "--confirm-plan-sha256", plan.PlanSHA256}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected confirmed apply exit 0, got code=%d stderr=%s", code, stderr.String())
	}
	after, _ := os.ReadFile(settingsPath)
	if strings.Contains(string(after), "missing.sh") {
		t.Fatalf("expected broken hook stripped, got:\n%s", string(after))
	}

	// 5. `git-gate trust` MUST refuse non-TTY and MUST refuse autonomous agent ancestry!
	opskitYAML := "version: 1\nprofile: standard\npolicy:\n  pre_commit_commands:\n    - name: check\n      argv: [\"go\", \"version\"]\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runGitGateTrustWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return false }, ancestry: nil, answers: strings.NewReader("yes\n")}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("expected non-TTY refusal, got code=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	fakeAgentAncestry := func() ([]proctree.Ancestor, error) {
		return []proctree.Ancestor{{PID: 100, Name: "claude"}}, nil
	}
	code = runGitGateTrustWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return true }, ancestry: fakeAgentAncestry, answers: strings.NewReader("yes\n")}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "under the agent program") {
		t.Fatalf("expected agent ancestry refusal, got code=%d stderr=%s", code, stderr.String())
	}

	// Clean human TTY prints exact Name + Argv being trusted!
	stdout.Reset()
	stderr.Reset()
	cleanAncestry := func() ([]proctree.Ancestor, error) {
		return []proctree.Ancestor{{PID: 100, Name: "zsh"}}, nil
	}
	code = runGitGateTrustWithDeps(repo, dataDir, humanGate{isTTY: func() bool { return true }, ancestry: cleanAncestry, answers: strings.NewReader("yes\n")}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), `check: ["go" "version"]`) {
		t.Fatalf("expected trust success printing exact argv, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 6. Malformed equip.yaml MUST fail closed during `git-gate pre-commit`!
	if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte("not: [valid: yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runGitGate([]string{"pre-commit", "--repo", repo}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "equip.yaml") {
		t.Fatalf("expected malformed equip.yaml to fail closed in pre-commit, got code=%d stderr=%s", code, stderr.String())
	}

	// 7. `--apply --git-gate --json` MUST return exit code 1 when Stage 2 fails (e.g., custom unchainable hook).
	if err := os.MkdirAll(filepath.Join(repo, ".githooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "pre-commit"), []byte("#!/bin/sh\nif true; then echo custom; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "repo", "--apply", "--yes-recommended", "--git-gate", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "stage2_error") {
		t.Fatalf("expected exit 1 + stage2_error JSON on Stage 2 failure, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestCLIAdoptInfersScopeFromPlanAndSupportsOnlyFilter(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{home, repo, cfgDir, dataDir, filepath.Join(repo, ".claude")} {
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

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	settingsPath := filepath.Join(repo, ".claude", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"foreignKey":true,"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash scripts/missing.sh"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("# Custom repo prose\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid --only category and invalid --only + --list-quarantine must exit 2.
	var stdout, stderr bytes.Buffer
	if code := runAdopt([]string{"--repo", repo, "--only", "unknown_cat"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "invalid --only") {
		t.Fatalf("expected exit 2 for unknown --only category, got code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runAdopt([]string{"--list-quarantine", "--only", "hook"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for --list-quarantine --only, got code=%d stderr=%q", code, stderr.String())
	}

	// 2. Preview with --only hook shows only matching item in text and writes schema-valid --out-plan.
	planPath := filepath.Join(root, "repo-hook-plan.json")
	stdout.Reset()
	stderr.Reset()
	code := runAdopt([]string{"--repo", repo, "--scope", "repo", "--only", "hook", "--out-plan", planPath}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("adopt --only hook failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "showing=1/2 items, only=hook") || strings.Contains(stdout.String(), "CLAUDE.md") {
		t.Fatalf("expected --only hook text output to show 1/2 items without CLAUDE.md, got:\n%s", stdout.String())
	}
	rawPlan, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	var plan adopt.Plan
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		t.Fatal(err)
	}

	// 3. Explicit mismatched --scope all with a scope="repo" --plan MUST still error!
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "all", "--apply", "--plan", planPath, "--confirm-plan-sha256", plan.PlanSHA256}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), `approved plan scope "repo" does not match active scope "all"`) {
		t.Fatalf("expected explicit --scope mismatch error, got code=%d stderr=%q", code, stderr.String())
	}

	// 4. Omitting --scope infers scope="repo" directly from --plan and applies ONLY the hook item!
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--apply", "--plan", planPath, "--confirm-plan-sha256", plan.PlanSHA256}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected --apply --plan without --scope to infer scope=repo and succeed, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	afterSettings, err := os.ReadFile(settingsPath)
	if err != nil || strings.Contains(string(afterSettings), "missing.sh") || !strings.Contains(string(afterSettings), "foreignKey") {
		t.Fatalf("expected broken hook stripped and foreignKey preserved, got %q (err=%v)", string(afterSettings), err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".opskit.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected CLAUDE.md preserve_paths skipped under --only hook plan, .opskit.yaml stat err=%v", err)
	}

	// 5. `--apply --yes-recommended --only instruction` without --plan applies ONLY instruction preserve_paths.
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash scripts/missing2.sh"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runAdopt([]string{"--repo", repo, "--scope", "repo", "--apply", "--yes-recommended", "--only", "instruction"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected --apply --yes-recommended --only instruction exit 0, got code=%d stderr=%s", code, stderr.String())
	}
	stillHasHook, err := os.ReadFile(settingsPath)
	if err != nil || !strings.Contains(string(stillHasHook), "missing2.sh") {
		t.Fatalf("expected hook left untouched when --only instruction passed, got %q (err=%v)", string(stillHasHook), err)
	}
	opskitBytes, err := os.ReadFile(filepath.Join(repo, ".opskit.yaml"))
	if err != nil || !strings.Contains(string(opskitBytes), "CLAUDE.md") {
		t.Fatalf("expected CLAUDE.md preserved in .opskit.yaml under --only instruction, got %q (err=%v)", string(opskitBytes), err)
	}
}
