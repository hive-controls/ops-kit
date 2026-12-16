package doctor_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func TestHooksWiringCheckCapabilitiesAndLifecycleTrust(t *testing.T) {
	// Ensure host PATH binaries do not affect adapter.Detect during hermetic tests.
	t.Setenv("PATH", "")

	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overlayDir := filepath.Join(root, "overlay")
	repo := filepath.Join(root, "demo-repo")
	overlayRepoDir := filepath.Join(overlayDir, "repos", "demo-repo")
	for _, d := range []string{home, cfgDir, dataDir, overlayRepoDir, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	envMap := map[string]string{
		"OPSKIT_CONFIG_DIR": cfgDir,
		"OPSKIT_DATA_DIR":   dataDir,
	}
	res := paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		},
	}
	target := harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
		Paths:    res,
	}

	noPath := func(string) (string, error) { return "", os.ErrNotExist }
	adapters := []harness.HarnessAdapter{
		&claude.Adapter{LookPath: noPath},
		&gemini.Adapter{LookPath: noPath},
		antigravity.New(),
		codex.New(),
		opencode.New(),
		kimi.New(),
		grok.New(),
		hermes.New(),
		&t3.Adapter{LookPath: noPath},
	}

	// 1. Install claude, gemini, and codex; wire claude + gemini hooks.
	for _, dir := range []string{
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".codex"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"opskit hook claude PreToolUse"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(`{"hooks":{"BeforeTool":[{"matcher":"*","hooks":[{"command":"opskit hook gemini BeforeTool"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify honest capability details even before any repo lifecycle_hooks exist.
	resPass := doctor.NewHooksWiringCheck(adapters, target, opskitOnPath).Run(ctx)
	if resPass.Status != doctor.StatusPass || resPass.Mechanism != doctor.MechLive {
		t.Fatalf("expected StatusPass/MechLive, got %+v", resPass)
	}
	if !strings.Contains(resPass.Message, "gemini lacks Stop") || !strings.Contains(resPass.Message, "no native hook sync: codex") {
		t.Fatalf("expected honest capability notes (gemini lacks Stop, no native hook sync: codex), got %q", resPass.Message)
	}
	unsupported, _ := resPass.Details["unsupported_harnesses"].([]string)
	for _, want := range []string{"codex", "opencode", "kimi", "grok", "hermes", "t3"} {
		if !containsString(unsupported, want) {
			t.Fatalf("expected %q in unsupported_harnesses, got %+v", want, unsupported)
		}
	}
	caps, _ := resPass.Details["capabilities"].([]map[string]any)
	if len(caps) != len(adapters) {
		t.Fatalf("expected %d capability entries, got %d", len(adapters), len(caps))
	}

	// 2. Declare lifecycle_hooks across .opskit.yaml + overlay repo.yaml without trusting -> StatusWarn hinting `opskit hook trust`.
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: fleet\n    path: "+overlayDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(
		"version: 1\nprofile: standard\nlifecycle_hooks:\n  pre_tool_use:\n    - name: check-write\n      argv: [\"echo\", \"ok\"]\n      matcher: \"Edit|Write\"\n      on_failure: block\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overlayRepoDir, "repo.yaml"), []byte(
		"version: 1\nlifecycle_hooks:\n  stop:\n    - name: stop-check\n      argv: [\"echo\", \"bye\"]\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}

	resUntrusted := doctor.NewHooksWiringCheck(adapters, target, opskitOnPath).Run(ctx)
	if resUntrusted.Status != doctor.StatusWarn || resUntrusted.Mechanism != doctor.MechArmed {
		t.Fatalf("expected StatusWarn/MechArmed for untrusted lifecycle_hooks, got %+v", resUntrusted)
	}
	if !strings.Contains(resUntrusted.Message, "untrusted") || !strings.Contains(resUntrusted.Hint, "opskit hook trust") {
		t.Fatalf("expected untrusted message + opskit hook trust hint, got %+v", resUntrusted)
	}

	// 3. Pin trust digest -> returns StatusPass/MechLive with trusted count.
	lcCfg, err := hookrt.LoadEffectiveLifecycleHooks(ctx, res, repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repo, lcCfg); err != nil {
		t.Fatal(err)
	}
	resTrusted := doctor.NewHooksWiringCheck(adapters, target, opskitOnPath).Run(ctx)
	if resTrusted.Status != doctor.StatusPass || resTrusted.Mechanism != doctor.MechLive {
		t.Fatalf("expected StatusPass/MechLive after trust, got %+v", resTrusted)
	}
	if !strings.Contains(resTrusted.Message, "2 trusted repo lifecycle hook(s)") {
		t.Fatalf("expected trusted lifecycle hook count in message, got %q", resTrusted.Message)
	}

	// 4. Negative control: tampered ledger file fails closed with StatusWarn.
	if err := os.WriteFile(hookrt.TrustLedgerPath(dataDir), []byte(`{bad json`), 0o600); err != nil {
		t.Fatal(err)
	}
	resTampered := doctor.NewHooksWiringCheck(adapters, target, opskitOnPath).Run(ctx)
	if resTampered.Status != doctor.StatusWarn {
		t.Fatalf("expected StatusWarn on tampered trust ledger, got %+v", resTampered)
	}

	// 5. Outside-repo check: antigravity installed with RepoRoot=="" must NOT be classified as unsupported.
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideTarget := harness.Target{
		RepoRoot: "",
		HomeDir:  home,
		Paths:    res,
	}
	resOutside := doctor.NewHooksWiringCheck(adapters, outsideTarget, opskitOnPath).Run(ctx)
	if resOutside.Status != doctor.StatusPass || resOutside.Mechanism != doctor.MechLive {
		t.Fatalf("expected StatusPass/MechLive outside repo when claude+gemini wired and antigravity installed, got %+v", resOutside)
	}
	outsideUnsupported, _ := resOutside.Details["unsupported_harnesses"].([]string)
	if containsString(outsideUnsupported, "antigravity") {
		t.Fatalf("antigravity must NOT be classified in unsupported_harnesses outside repo: %+v", outsideUnsupported)
	}
	outsideInstalledNoHooks, _ := resOutside.Details["installed_without_hooks"].([]string)
	if containsString(outsideInstalledNoHooks, "antigravity") {
		t.Fatalf("antigravity must NOT be classified in installed_without_hooks outside repo: %+v", outsideInstalledNoHooks)
	}
	sumOutside := doctor.SummarizeHookCapabilities(adapters, outsideTarget, res)
	var foundAgy bool
	for _, c := range sumOutside.Capabilities {
		if c.Harness == "antigravity" {
			foundAgy = true
			if !c.HooksSupported || !c.Installed || !c.RepoOnly || len(c.MissingEvents) != 0 {
				t.Fatalf("unexpected antigravity capability outside repo: %+v", c)
			}
		}
	}
	if !foundAgy {
		t.Fatalf("expected antigravity in SummarizeHookCapabilities: %+v", sumOutside)
	}
}

func TestHooksWiringCheckIgnoresInspectOnlySurfaces(t *testing.T) {
	t.Setenv("PATH", "")

	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{
		filepath.Join(home, ".claude"),
		filepath.Join(home, ".codex"),
		filepath.Join(home, ".kimi-code"),
		filepath.Join(repo, ".claude"),
		cfgDir,
		dataDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	envMap := map[string]string{
		"OPSKIT_CONFIG_DIR": cfgDir,
		"OPSKIT_DATA_DIR":   dataDir,
	}
	res := paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		},
	}
	target := harness.Target{
		RepoRoot: repo,
		HomeDir:  home,
		Paths:    res,
	}

	// Machine claude settings wired; repo .claude/settings.local.json + codex/kimi InspectOnly files have no opskit hooks.
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"opskit hook claude PreToolUse"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.local.json"), []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"echo foreign"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("[[hooks.Stop]]\ncommand = \"echo foreign\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kimi-code", "config.toml"), []byte("[[hooks]]\nevent = \"Stop\"\ncommand = \"echo foreign\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	noPath := func(string) (string, error) { return "", os.ErrNotExist }
	if err := os.MkdirAll(filepath.Join(home, ".synthetic"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".synthetic", "hooks.json"), []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"opskit hook synthetic PreToolUse"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".synthetic", "local-hooks.json"), []byte(`{"hooks":{"Stop":[{"hooks":[{"command":"echo foreign"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inspectOnlyHooks := &inspectOnlyHookAdapter{
		name: "synthetic-hooks",
		surfaces: harness.HarnessSurfaces{
			Hooks: []harness.HookSurface{
				{
					Scope:       harness.ScopeMachine,
					Path:        filepath.Join(home, ".synthetic", "hooks.json"),
					LockKey:     "~/.synthetic/hooks.json",
					Kind:        "claude_json",
					SectionPath: []string{"hooks"},
					Events:      []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"},
					Perm:        0o600,
				},
				{
					Scope:       harness.ScopeMachine,
					Path:        filepath.Join(home, ".synthetic", "local-hooks.json"),
					LockKey:     "~/.synthetic/local-hooks.json",
					Kind:        "claude_json",
					SectionPath: []string{"hooks"},
					Events:      []string{"SessionStart"},
					InspectOnly: true,
					Perm:        0o600,
				},
			},
		},
	}

	adapters := []harness.HarnessAdapter{
		&claude.Adapter{LookPath: noPath},
		codex.New(),
		kimi.New(),
		inspectOnlyHooks,
	}

	// InspectOnly surfaces (both machine and repo) must NOT trigger missing-hook warnings
	// or alter hooks.wiring capability reporting.
	out := doctor.NewHooksWiringCheck(adapters, target, opskitOnPath).Run(ctx)
	if out.Status != doctor.StatusPass || out.Mechanism != doctor.MechLive {
		t.Fatalf("expected StatusPass/MechLive when only InspectOnly surfaces lack opskit hooks, got %+v", out)
	}
	if strings.Contains(out.Message, "settings.local.json") || strings.Contains(out.Message, "local-hooks.json") {
		t.Fatalf("InspectOnly surface leaked into HooksWiringCheck message: %q", out.Message)
	}

	sum := doctor.SummarizeHookCapabilities(adapters, target, res)
	for _, c := range sum.Capabilities {
		if c.Harness == "synthetic-hooks" {
			if len(c.Events) != 4 || len(c.MissingEvents) != 0 {
				t.Fatalf("expected InspectOnly hook surface ignored in SummarizeHookCapabilities, got %+v", c)
			}
		}
		if c.Harness == "codex" || c.Harness == "kimi" {
			if c.HooksSupported {
				t.Fatalf("expected %s HooksSupported=false, got %+v", c.Harness, c)
			}
		}
	}
}

type inspectOnlyHookAdapter struct {
	name     string
	surfaces harness.HarnessSurfaces
}

func (a *inspectOnlyHookAdapter) Name() string { return a.name }
func (a *inspectOnlyHookAdapter) Detect(context.Context, harness.Target) harness.DetectResult {
	return harness.DetectResult{Installed: true}
}
func (a *inspectOnlyHookAdapter) Capabilities() harness.Capabilities {
	return harness.Capabilities{Hooks: true}
}
func (a *inspectOnlyHookAdapter) Surfaces(harness.Target) harness.HarnessSurfaces {
	return a.surfaces
}
func (a *inspectOnlyHookAdapter) Plan(context.Context, harness.IRBundle, harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}
func (a *inspectOnlyHookAdapter) Apply(context.Context, harness.PlannedChange) error { return nil }
func (a *inspectOnlyHookAdapter) Prune(context.Context, []harness.PruneTarget, harness.Target) ([]harness.PlannedChange, error) {
	return nil, nil
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
