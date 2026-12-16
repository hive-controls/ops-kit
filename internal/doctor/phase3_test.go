package doctor_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
)

func TestPhase3HooksAndGitGateDoctorChecks(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(root, "cfg"))
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	noPathClaude := func() *claude.Adapter {
		return &claude.Adapter{LookPath: func(string) (string, error) { return "", exec.ErrNotFound }}
	}

	// Absent when no verified harness installed and repo unconfigured.
	hooksRes := doctor.NewHooksWiringCheck([]harness.HarnessAdapter{noPathClaude()}, harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
	}, opskitOnPath).Run(ctx)
	if hooksRes.Status != doctor.StatusPass || hooksRes.Mechanism != doctor.MechAbsent {
		t.Fatalf("expected absent hooks.wiring check, got %+v", hooksRes)
	}

	// Installed claude without hook entry warns [armed].
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksWarn := doctor.NewHooksWiringCheck([]harness.HarnessAdapter{noPathClaude()}, harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
	}, opskitOnPath).Run(ctx)
	if hooksWarn.Status != doctor.StatusWarn || hooksWarn.Mechanism != doctor.MechArmed {
		t.Fatalf("expected warn/armed hooks.wiring without hook entry, got %+v", hooksWarn)
	}

	// With wired hook entry -> pass [live].
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"opskit hook claude PreToolUse"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksPass := doctor.NewHooksWiringCheck([]harness.HarnessAdapter{noPathClaude()}, harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
	}, opskitOnPath).Run(ctx)
	if hooksPass.Status != doctor.StatusPass || hooksPass.Mechanism != doctor.MechLive {
		t.Fatalf("expected pass/live hooks.wiring with hook entry, got %+v", hooksPass)
	}

	// gitgate.hooks check lifecycle on real git repo.
	if out, err := exec.Command("git", "-C", repo, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n  git_gate: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gateWarn := doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if gateWarn.Status != doctor.StatusWarn || gateWarn.Mechanism != doctor.MechArmed {
		t.Fatalf("expected warn/armed gitgate.hooks before install, got %+v", gateWarn)
	}

	if err := gitgate.Install(repo, "opskit"); err != nil {
		t.Fatalf("gitgate.Install: %v", err)
	}
	gatePass := doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if gatePass.Status != doctor.StatusPass || gatePass.Mechanism != doctor.MechLive {
		t.Fatalf("expected pass/live gitgate.hooks after install, got %+v", gatePass)
	}

	// Negative control: string "opskit hook " inside a non-hook JSON field must NOT satisfy hooks.wiring.
	if err := os.WriteFile(settingsPath, []byte(`{"comment": "opskit hook claude PreToolUse", "hooks": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksSpoof := doctor.NewHooksWiringCheck([]harness.HarnessAdapter{noPathClaude()}, harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
	}, opskitOnPath).Run(ctx)
	if hooksSpoof.Status != doctor.StatusWarn {
		t.Fatalf("expected spoofed non-hook field to warn, got %+v", hooksSpoof)
	}

	// Negative control: untrusted policy.pre_commit_commands must warn [armed] in gitgate.hooks.
	untrustedYAML := "version: 1\nprofile: standard\npolicy:\n  git_gate: true\n  pre_commit_commands:\n    - name: check\n      argv: [\"go\", \"version\"]\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(untrustedYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	gateUntrusted := doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if gateUntrusted.Status != doctor.StatusWarn || !strings.Contains(gateUntrusted.Message, "untrusted") {
		t.Fatalf("expected warn for untrusted pre_commit_commands, got %+v", gateUntrusted)
	}

	// Negative control: custom .githooks/pre-commit with only a commented `git-gate pre-commit` must warn.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n  git_gate: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".githooks", "pre-commit"), []byte("#!/bin/sh\n# opskit git-gate pre-commit\necho custom-only\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gateNoInvoke := doctor.NewGitGateHooksCheck(repo, true).Run(ctx)
	if gateNoInvoke.Status != doctor.StatusWarn || !strings.Contains(gateNoInvoke.Message, "does not invoke") {
		t.Fatalf("expected warn for non-invoking hook shim, got %+v", gateNoInvoke)
	}
}

func TestDoctorRenderTextFindingCapVerboseAndNoSecretLeak(t *testing.T) {
	rawSecret := "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456"
	findings := make([]map[string]any, 0, 30)
	for i := 0; i < 30; i++ {
		findings = append(findings, map[string]any{
			"file":    "src/file.txt",
			"line":    i + 1,
			"scrub":   "github-pat",
			"message": "GitHub PAT detected",
		})
	}
	rep := doctor.Report{
		Checks: []doctor.CheckResult{{
			ID:        "denylist.repo",
			Name:      "Denylist",
			Status:    doctor.StatusFail,
			Mechanism: doctor.MechLive,
			Message:   "30 findings",
			Details:   map[string]any{"findings": findings},
		}},
		Summary: doctor.Summary{Total: 1, Fail: 1},
	}
	var cappedBuf bytes.Buffer
	if err := doctor.RenderTextWithOptions(&cappedBuf, rep, doctor.RenderTextOptions{Verbose: false}); err != nil {
		t.Fatalf("RenderTextWithOptions(capped): %v", err)
	}
	capped := cappedBuf.String()
	if !strings.Contains(capped, "... and 5 more finding(s) (pass --verbose or --json to list all)") {
		t.Fatalf("expected 25-finding cap truncation line:\n%s", capped)
	}
	if strings.Contains(capped, rawSecret) {
		t.Fatalf("raw secret leaked in capped output")
	}
	var fullBuf bytes.Buffer
	if err := doctor.RenderTextWithOptions(&fullBuf, rep, doctor.RenderTextOptions{Verbose: true}); err != nil {
		t.Fatalf("RenderTextWithOptions(verbose): %v", err)
	}
	full := fullBuf.String()
	if strings.Contains(full, "... and 5 more") || !strings.Contains(full, "src/file.txt:30") {
		t.Fatalf("expected all 30 findings in verbose output:\n%s", full)
	}
}
