package doctor_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

type stubAdapter struct {
	name   string
	detect harness.DetectResult
	caps   harness.Capabilities
}

func (s stubAdapter) Name() string { return s.name }
func (s stubAdapter) Detect(_ context.Context, _ harness.Target) harness.DetectResult {
	return s.detect
}
func (s stubAdapter) Capabilities() harness.Capabilities { return s.caps }
func (s stubAdapter) Surfaces(_ harness.Target) harness.HarnessSurfaces {
	return harness.HarnessSurfaces{}
}
func (s stubAdapter) Plan(_ context.Context, _ harness.IRBundle, _ harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}
func (s stubAdapter) Apply(_ context.Context, _ harness.PlannedChange) error { return nil }
func (s stubAdapter) Prune(_ context.Context, _ []harness.PruneTarget, _ harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}

type stubEngine struct {
	plan     syncer.PlanResult
	planErr  error
	lastOpts syncer.Options
}

func (e *stubEngine) Plan(_ context.Context, opts syncer.Options) (syncer.PlanResult, error) {
	e.lastOpts = opts
	return e.plan, e.planErr
}

func (e *stubEngine) Apply(_ context.Context, _ syncer.Options) (syncer.ApplyResult, error) {
	return syncer.ApplyResult{}, errors.New("Apply should not be called by doctor check")
}

func TestBoardBuildAndRenderTextAndJSON(t *testing.T) {
	rep := doctor.Report{
		SchemaVersion: 1,
		GeneratedAt:   "2026-12-01T12:00:00Z",
		Checks: []doctor.CheckResult{
			{
				ID:        "canary.secrets",
				Name:      "Credential Hygiene Canary",
				Status:    doctor.StatusPass,
				Mechanism: doctor.MechLive,
				Message:   "0 leaks across 3 surfaces",
			},
			{
				ID:        "harness.claude",
				Name:      "Harness: claude",
				Status:    doctor.StatusPass,
				Mechanism: doctor.MechArmed,
				Message:   "installed",
				Details:   map[string]any{"target": "claude"},
			},
			{
				ID:        "sync.drift",
				Name:      "Sync Drift",
				Status:    doctor.StatusWarn,
				Mechanism: doctor.MechArmed,
				Message:   "1 pending heal",
			},
		},
	}

	board := doctor.BuildBoard(rep)
	if board.SchemaVersion != 1 || len(board.Rows) != 3 {
		t.Fatalf("unexpected board: %+v", board)
	}
	if board.Rows[0].Mechanism != "canary" || board.Rows[0].Target != "secrets" || board.Rows[0].State != doctor.MechLive {
		t.Fatalf("unexpected row 0: %+v", board.Rows[0])
	}
	if board.Rows[1].Mechanism != "harness" || board.Rows[1].Target != "claude" || board.Rows[1].State != doctor.MechArmed {
		t.Fatalf("unexpected row 1: %+v", board.Rows[1])
	}

	var textBuf bytes.Buffer
	if err := doctor.RenderBoardText(&textBuf, board); err != nil {
		t.Fatalf("RenderBoardText: %v", err)
	}
	text := textBuf.String()
	for _, want := range []string{"MECHANISM", "TARGET", "STATE", "DETAILS", "canary", "secrets", "live", "harness", "claude", "armed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("board text missing %q:\n%s", want, text)
		}
	}

	rawJSON, err := json.Marshal(board)
	if err != nil {
		t.Fatalf("marshal board: %v", err)
	}
	var decoded doctor.Board
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("invalid board JSON: %v", err)
	}
	if decoded.SchemaVersion != 1 || len(decoded.Rows) != 3 {
		t.Fatalf("unexpected decoded board: %+v", decoded)
	}
}

func TestSecretCanaryNegativeControlsAndCleanPass(t *testing.T) {
	ctx := context.Background()

	// 1. Clean workspace with safe harness configs, 0600 .env, and 0644 .env.example passes.
	t.Run("clean directory passes", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "repo")
		homeDir := filepath.Join(root, "home")
		if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(homeDir, ".gemini", "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte(`{"id":"sk-some-long-lowercase-identifier"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(homeDir, ".gemini", "config", "mcp_config.json"), []byte(`{"mcpServers":{"ops":{"command":"opskit"}}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".env"), []byte("APP_ENV=dev\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".env.example"), []byte("API_TOKEN=<replace_me>\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		chk := doctor.NewSecretCanaryCheck(repoDir, homeDir)
		if chk.ID() != "canary.secrets" {
			t.Fatalf("unexpected ID: %q", chk.ID())
		}
		res := chk.Run(ctx)
		if res.Status != doctor.StatusPass || res.Mechanism != doctor.MechLive {
			t.Fatalf("expected clean canary to pass/live, got %+v", res)
		}
	})

	// 2b. Synthetic ASIA temporary AWS key inside .mcp.json fails redacted.
	t.Run("leaked ASIA temporary key in .mcp.json fails redacted", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "repo")
		homeDir := filepath.Join(root, "home")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		syntheticSTS := "ASIA" + "IOSFODNN7EXAMPLE"
		payload := `{"mcpServers":{"aws":{"env":{"AWS_ACCESS_KEY_ID":"` + syntheticSTS + `"}}}}` + "\n"
		if err := os.WriteFile(filepath.Join(repoDir, ".mcp.json"), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		res := doctor.NewSecretCanaryCheck(repoDir, homeDir).Run(ctx)
		if res.Status != doctor.StatusFail {
			t.Fatalf("expected StatusFail for ASIA leak, got %+v", res)
		}
		if strings.Contains(res.Message, syntheticSTS) {
			t.Fatalf("canary message leaked secret text: %+v", res)
		}
	})

	// 2. Synthetic github_pat_... inside .claude/settings.local.json fails with strictly redacted output.
	t.Run("leaked github_pat in settings.local.json fails redacted", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "repo")
		homeDir := filepath.Join(root, "home")
		if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		// Dynamically build synthetic token so static denylist never flags this test file.
		syntheticPAT := "github_" + "pat_" + strings.Repeat("Ab12", 7)
		payload := `{"env":{"TOKEN":"` + syntheticPAT + `"}}` + "\n"
		if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}

		res := doctor.NewSecretCanaryCheck(repoDir, homeDir).Run(ctx)
		if res.Status != doctor.StatusFail {
			t.Fatalf("expected StatusFail for leaked token, got %+v", res)
		}
		encoded, _ := json.Marshal(res)
		if strings.Contains(string(encoded), syntheticPAT) {
			t.Fatalf("canary output leaked plaintext secret value: %s", string(encoded))
		}
	})

	// 3. Synthetic PEM private key header in home harness config fails redacted.
	t.Run("PEM private key in home config fails redacted", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "repo")
		homeDir := filepath.Join(root, "home")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(homeDir, ".codex"), 0o755); err != nil {
			t.Fatal(err)
		}
		pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"
		if err := os.WriteFile(filepath.Join(homeDir, ".codex", "config.toml"), []byte("key = \""+pemHeader+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res := doctor.NewSecretCanaryCheck(repoDir, homeDir).Run(ctx)
		if res.Status != doctor.StatusFail {
			t.Fatalf("expected StatusFail for PEM private key, got %+v", res)
		}
		encoded, _ := json.Marshal(res)
		if strings.Contains(string(encoded), pemHeader) {
			t.Fatalf("canary output leaked PEM header text: %s", string(encoded))
		}
	})

	// 4. World/group-readable 0644 .env and .env.local fail on Unix with actionable chmod 600 hint.
	t.Run("0644 .env and .env.local fail on Unix with chmod 600 hint", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX file mode check applies on Unix only")
		}
		root := t.TempDir()
		repoDir := filepath.Join(root, "repo")
		homeDir := filepath.Join(root, "home")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{".env", ".env.local"} {
			envPath := filepath.Join(repoDir, name)
			if err := os.WriteFile(envPath, []byte("FOO=bar\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			// Explicitly chmod to defeat restrictive process umasks.
			if err := os.Chmod(envPath, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		res := doctor.NewSecretCanaryCheck(repoDir, homeDir).Run(ctx)
		if res.Status != doctor.StatusFail {
			t.Fatalf("expected StatusFail for 0644 .env files, got %+v", res)
		}
		if !strings.Contains(res.Hint, "chmod 600") {
			t.Fatalf("expected actionable chmod 600 hint, got %q", res.Hint)
		}
	})

	// 5. Additional live credential prefixes (sk-, AKIA, AIza, xoxb-) in home harness configs fail redacted.
	t.Run("additional credential prefixes in home configs fail redacted", func(t *testing.T) {
		cases := []struct {
			name     string
			relPath  string
			secretFn func() string
		}{
			{
				name:    "sk token in claude.json",
				relPath: ".claude.json",
				secretFn: func() string {
					return "sk-" + "proj-" + strings.Repeat("Ab12", 6)
				},
			},
			{
				name:    "AKIA in gemini settings",
				relPath: filepath.Join(".gemini", "settings.json"),
				secretFn: func() string {
					return "AK" + "IA" + strings.Repeat("A1B2", 4)
				},
			},
			{
				name:    "AIza in gemini mcp_config",
				relPath: filepath.Join(".gemini", "config", "mcp_config.json"),
				secretFn: func() string {
					return "AI" + "za" + strings.Repeat("Ab12c", 7)
				},
			},
			{
				name:    "xoxb in opencode.jsonc",
				relPath: filepath.Join(".config", "opencode", "opencode.jsonc"),
				secretFn: func() string {
					return "xox" + "b-" + strings.Repeat("1234", 4)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				repoDir := filepath.Join(root, "repo")
				homeDir := filepath.Join(root, "home")
				target := filepath.Join(homeDir, tc.relPath)
				if err := os.MkdirAll(repoDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
					t.Fatal(err)
				}
				secret := tc.secretFn()
				if err := os.WriteFile(target, []byte(`{"token":"`+secret+`"}`+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				res := doctor.NewSecretCanaryCheck(repoDir, homeDir).Run(ctx)
				if res.Status != doctor.StatusFail {
					t.Fatalf("expected StatusFail for %s, got %+v", tc.name, res)
				}
				raw, _ := json.Marshal(res)
				if strings.Contains(string(raw), secret) {
					t.Fatalf("canary leaked plaintext secret for %s: %s", tc.name, string(raw))
				}
			})
		}
	})
}

func TestHarnessChecksAndSyncDriftCheck(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	existingCfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(existingCfg, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	adapters := []harness.HarnessAdapter{
		stubAdapter{
			name:   "absent-tool",
			detect: harness.DetectResult{Installed: false, Reason: "binary not on PATH"},
			caps:   harness.Capabilities{Rules: true, ReadOnly: harness.ReadOnlyProseOnly},
		},
		stubAdapter{
			name:   "armed-tool",
			detect: harness.DetectResult{Installed: true, BinaryPath: "/usr/local/bin/armed"},
			caps:   harness.Capabilities{Rules: true, Skills: true, MCP: false, Hooks: false, ReadOnly: harness.ReadOnlyProseOnly},
		},
		stubAdapter{
			name:   "live-tool",
			detect: harness.DetectResult{Installed: true, BinaryPath: "/usr/local/bin/live", ConfigPath: existingCfg},
			caps:   harness.Capabilities{Rules: true, Skills: true, MCP: true, Hooks: true, ReadOnly: harness.ReadOnlyVerified},
		},
	}

	checks := doctor.NewHarnessChecks(adapters, harness.Target{RepoRoot: dir, HomeDir: dir})
	runner := doctor.NewRunner(checks...)
	rep := runner.RunAll(ctx)
	if len(rep.Checks) != 3 {
		t.Fatalf("expected 3 harness checks, got %d", len(rep.Checks))
	}
	if rep.Checks[0].ID != "harness.absent-tool" || rep.Checks[0].Mechanism != doctor.MechAbsent || rep.Checks[0].Status != doctor.StatusPass {
		t.Fatalf("unexpected absent check: %+v", rep.Checks[0])
	}
	if rep.Checks[1].ID != "harness.armed-tool" || rep.Checks[1].Mechanism != doctor.MechArmed || rep.Checks[1].Status != doctor.StatusPass {
		t.Fatalf("unexpected armed check: %+v", rep.Checks[1])
	}
	if rep.Checks[2].ID != "harness.live-tool" || rep.Checks[2].Mechanism != doctor.MechLive || rep.Checks[2].Status != doctor.StatusPass {
		t.Fatalf("unexpected live check: %+v", rep.Checks[2])
	}
	if rep.Checks[2].Details["read_only"] != string(harness.ReadOnlyVerified) {
		t.Fatalf("expected verified read_only capability in Details, got %+v", rep.Checks[2].Details)
	}

	// Sync drift check: clean pass.
	cleanEng := &stubEngine{
		plan: syncer.PlanResult{
			NeedsApply: false,
			Protected:  0,
			Items:      []syncer.PlanItem{{Action: syncer.ActionSkipUnchanged, LockKey: "AGENTS.md"}},
		},
	}
	driftClean := doctor.NewSyncDriftCheck(cleanEng, syncer.Options{RepoRoot: dir}).Run(ctx)
	if driftClean.ID != "sync.drift" || driftClean.Status != doctor.StatusPass || driftClean.Mechanism != doctor.MechLive {
		t.Fatalf("expected clean sync.drift pass/live, got %+v", driftClean)
	}
	if !cleanEng.lastOpts.Check || !cleanEng.lastOpts.DryRun {
		t.Fatalf("sync.drift must invoke Plan in read-only check/dry-run mode, got %+v", cleanEng.lastOpts)
	}

	// Sync drift check: pending heal / protected edits -> warn + armed.
	dirtyEng := &stubEngine{
		plan: syncer.PlanResult{
			NeedsApply: true,
			Protected:  1,
			Items: []syncer.PlanItem{
				{Action: syncer.ActionHeal, LockKey: "AGENTS.md"},
				{Action: syncer.ActionProtectModified, LockKey: "~/.claude.json"},
			},
		},
	}
	driftDirty := doctor.NewSyncDriftCheck(dirtyEng, syncer.Options{RepoRoot: dir}).Run(ctx)
	if driftDirty.Status != doctor.StatusWarn || driftDirty.Mechanism != doctor.MechArmed {
		t.Fatalf("expected dirty sync.drift warn/armed, got %+v", driftDirty)
	}

	// Sync drift check: a refused target (private text into a tracked file of a public repository)
	// fails, names the file and gives the same one-step fix sync gives.
	refusedEng := &stubEngine{
		plan: syncer.PlanResult{
			Refused: 1,
			Items: []syncer.PlanItem{
				{Action: syncer.ActionRefusePrivate, LockKey: "AGENTS.md", Fix: "add AGENTS.md to preserve_paths in .opskit.yaml."},
				{Action: syncer.ActionSkipUnchanged, LockKey: "CLAUDE.md"},
			},
		},
	}
	driftRefused := doctor.NewSyncDriftCheck(refusedEng, syncer.Options{RepoRoot: dir}).Run(ctx)
	if driftRefused.Status != doctor.StatusFail || driftRefused.Mechanism != doctor.MechLive {
		t.Fatalf("expected refused sync.drift fail/live, got %+v", driftRefused)
	}
	if want := "refused 1 target(s): private text would go into a file git would publish in this public repository (AGENTS.md); sync writes nothing there"; driftRefused.Message != want {
		t.Fatalf("refused message:\n got %q\nwant %q", driftRefused.Message, want)
	}
	if driftRefused.Hint != "add AGENTS.md to preserve_paths in .opskit.yaml." {
		t.Fatalf("refused hint is not the sync fix: %q", driftRefused.Hint)
	}

	// Sync drift check: error -> fail.
	errEng := &stubEngine{planErr: errors.New("corrupt config")}
	driftErr := doctor.NewSyncDriftCheck(errEng, syncer.Options{RepoRoot: dir}).Run(ctx)
	if driftErr.Status != doctor.StatusFail || driftErr.Mechanism != doctor.MechPresentInert {
		t.Fatalf("expected failing sync.drift fail/present-inert, got %+v", driftErr)
	}
}

func TestSecretCanaryExtendedSurfacesJWTAndPermissionWarn(t *testing.T) {
	ctx := context.Background()

	t.Run("detects_jwt_on_extended_surface_redacted", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		hermesDir := filepath.Join(home, ".hermes")
		if err := os.MkdirAll(hermesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}

		// Synthetic JWT (invalid signature) split across literals so denylist won't trip on literal fixture.
		fakeJWT := "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dGVzdHNpZ25hdHVyZTEyMw"
		cfgPath := filepath.Join(hermesDir, "config.yaml")
		if err := os.WriteFile(cfgPath, []byte("token: "+fakeJWT+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res := doctor.NewSecretCanaryCheck(repo, home).Run(ctx)
		if res.Status != doctor.StatusFail {
			t.Fatalf("expected StatusFail for JWT leak in ~/.hermes/config.yaml, got %+v", res)
		}
		if strings.Contains(res.Message, fakeJWT) {
			t.Fatalf("canary message leaked raw JWT: %s", res.Message)
		}
		if !strings.Contains(res.Message, "plaintext JWT") {
			t.Fatalf("expected JWT finding message, got: %s", res.Message)
		}
	})

	t.Run("permission_denied_surface_warns", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX chmod 0000 not enforceable on Windows or root")
		}
		root := t.TempDir()
		home := filepath.Join(root, "home")
		repo := filepath.Join(root, "repo")
		kimiDir := filepath.Join(home, ".kimi-code")
		if err := os.MkdirAll(kimiDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		mcpPath := filepath.Join(kimiDir, "mcp.json")
		if err := os.WriteFile(mcpPath, []byte("{}\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(mcpPath, 0o600) })

		res := doctor.NewSecretCanaryCheck(repo, home).Run(ctx)
		if res.Status != doctor.StatusWarn || res.Mechanism != doctor.MechArmed {
			t.Fatalf("expected StatusWarn/MechArmed for unreadable config surface, got %+v", res)
		}
		if !strings.Contains(res.Message, "~/.kimi-code/mcp.json") {
			t.Fatalf("expected surface label in permission warning, got: %s", res.Message)
		}
	})
}

// UI spec §1.3: a check with status skip is "Skipped", never the mechanism state
// "Absent". The text report and the board say so; the board's JSON keeps the
// mechanism state the pushed summary carries and adds the status beside it.
func TestSkippedChecksAreWordedAsSkippedNotAbsent(t *testing.T) {
	rep := doctor.Report{Checks: []doctor.CheckResult{
		{ID: "x.skipped", Status: doctor.StatusSkip, Message: "needs a repo"},
		{ID: "x.skippedabsent", Status: doctor.StatusSkip, Mechanism: doctor.MechAbsent, Message: "no repo"},
		{ID: "x.absent", Status: doctor.StatusPass, Mechanism: doctor.MechAbsent, Message: "nothing configured"},
	}}
	var text strings.Builder
	if err := doctor.RenderText(&text, rep); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"skip x.skipped [skipped (no mechanism state)]: needs a repo", "skip x.skippedabsent [skipped (no mechanism state)]: no repo", "pass x.absent [absent]: nothing configured"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, text.String())
		}
	}
	board := doctor.BuildBoard(rep)
	var out strings.Builder
	if err := doctor.RenderBoardText(&out, board); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "skipped (no mechanism state)") != 2 || !strings.Contains(out.String(), "absent") {
		t.Errorf("board text:\n%s", out.String())
	}
	for _, row := range board.Rows {
		if row.Mechanism == "x" && row.Status == "" {
			t.Errorf("board row carries no status: %+v", row)
		}
	}
	if board.Rows[0].State != doctor.MechAbsent || board.Rows[0].Status != doctor.StatusSkip {
		t.Errorf("JSON keeps state absent and adds status skip beside it: %+v", board.Rows[0])
	}
}
