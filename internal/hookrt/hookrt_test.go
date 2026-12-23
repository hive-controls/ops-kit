package hookrt_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

func TestHookRTProtocolAdapters(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(homeDir, "cfg"))
	t.Setenv("OPSKIT_DATA_DIR", filepath.Join(homeDir, "data"))

	repoDir := t.TempDir()
	overDir := t.TempDir()
	lookRTK := func(bin string) (string, error) {
		if bin == "rtk" {
			return "/usr/local/bin/rtk", nil
		}
		return "", os.ErrNotExist
	}

	// Claude PreToolUse deny emits hookSpecificOutput + exit 2.
	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"env bash -c 'rm -rf /'"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 {
		t.Fatalf("claude deny exit code = %d, want 2 (stdout=%s)", code, out.String())
	}
	var claudeDeny map[string]any
	if err := json.Unmarshal(out.Bytes(), &claudeDeny); err != nil {
		t.Fatalf("parse claude deny json: %v", err)
	}
	hso, _ := claudeDeny["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "deny" {
		t.Fatalf("unexpected claude deny output: %+v", claudeDeny)
	}

	// Gemini BeforeTool deny emits {"decision":"deny","reason":...} + exit 2.
	out.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "gemini",
		Event:           "BeforeTool",
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"BeforeTool","tool_name":"read_file","tool_input":{"file_path":".env"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 {
		t.Fatalf("gemini deny exit code = %d, want 2", code)
	}
	if !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("unexpected gemini deny stdout: %s", out.String())
	}

	// Gemini BeforeTool allow returns {"decision":"allow"} + exit 0.
	out.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "gemini",
		Event:           "BeforeTool",
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"go test ./..."},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("gemini allow failed: code=%d stdout=%s", code, out.String())
	}

	// Antigravity PreToolUse deny returns {"decision":"deny",...} with exit 0 per hooks.md.
	out.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "antigravity",
		Event:           "PreToolUse",
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hookEventName":"PreToolUse","cwd":`+mustJSON(t, repoDir)+`,"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":"git commit --no-verify -m x"}}}`), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("antigravity deny failed: code=%d stdout=%s", code, out.String())
	}

	// Antigravity RTK compaction preserves CommandLine key in overwrite object. rtk rewrites only text read
	// as bash: run_command on macOS (on Windows it is PowerShell, which rtk never touches).
	out.Reset()
	rtkTrue := true
	macRes := isolatedResolver(t.TempDir(), t.TempDir(), t.TempDir())
	macRes.GOOS = "darwin"
	code = hookrt.Run(hookrt.Options{
		Harness:      "antigravity",
		Event:        "PreToolUse",
		Resolver:     macRes,
		OverridesDir: overDir,
		LookPath:     lookRTK,
		RTKOverride:  &rtkTrue,
		PolicyOverride: &formats.PolicyConfig{
			ProtectedBranches: []string{"main"},
		},
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hookEventName":"PreToolUse","cwd":`+mustJSON(t, repoDir)+`,"toolCall":{"id":"tc2","name":"run_command","args":{"CommandLine":"git status"}}}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("antigravity allow exit code = %d", code)
	}
	var agyAllow map[string]any
	if err := json.Unmarshal(out.Bytes(), &agyAllow); err != nil {
		t.Fatalf("parse agy allow: %v", err)
	}
	ow, _ := agyAllow["overwrite"].(map[string]any)
	if ow["CommandLine"] != "rtk git status" {
		t.Fatalf("expected overwrite CommandLine=rtk git status, got %+v", agyAllow)
	}

	// Malformed JSON on PreToolUse fails closed; on Stop succeeds safely.
	out.Reset()
	code = hookrt.Run(hookrt.Options{Harness: "claude", Event: "PreToolUse", AnalysisTimeout: testAnalysisTimeout}, strings.NewReader("{bad json"), &out, &errBuf)
	if code != 2 {
		t.Fatalf("malformed PreToolUse must fail closed with exit 2, got %d", code)
	}
	out.Reset()
	code = hookrt.Run(hookrt.Options{Harness: "antigravity", Event: "Stop", AnalysisTimeout: testAnalysisTimeout}, strings.NewReader("{bad json"), &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("Stop should allow clean exit, got code=%d stdout=%q", code, out.String())
	}

	// Ensure .opskit.yaml in repo root is picked up for disabled_rules / extra_secret_paths.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n  extra_secret_paths: [\"custom.secret\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"custom.secret"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected extra_secret_paths rule to block custom.secret, got code=%d stdout=%s", code, out.String())
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHookrtReadsProfileFromConfigDir(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	cfgDir := filepath.Join(home, ".config", "ops-kit")
	overDir := filepath.Join(home, ".opskit")
	repoDir := filepath.Join(home, "repo")
	for _, d := range []string{cfgDir, overDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nhooks:\n  rtk_rewrite: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{
		Harness:      "claude",
		Event:        "PreToolUse",
		HomeDir:      home,
		OverridesDir: overDir,
		LookPath: func(bin string) (string, error) {
			if bin == "rtk" {
				return "/usr/local/bin/rtk", nil
			}
			return "", os.ErrNotExist
		},
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected claude RTK rewrite exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode hook stdout: %v (%s)", err, out.String())
	}
	hso, _ := doc["hookSpecificOutput"].(map[string]any)
	upd, _ := hso["updatedInput"].(map[string]any)
	if upd["command"] != "rtk git status" {
		t.Fatalf("expected updatedInput.command=rtk git status from <config-dir>/profile.yaml, got %+v", doc)
	}
}

func TestSessionStartContextInjectionAcrossVerifiedHarnesses(t *testing.T) {
	t.Parallel()
	const sampleBundle = "opskit v0.1.0 | project=demo | branch=main (clean)\nUnread Messages:\n  - 12345678 [task/unread] from:ops — Check PR"

	for _, harnessName := range []string{"claude", "gemini", "antigravity"} {
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness: harnessName,
			Event:   "SessionStart",
			SessionStartContext: func(_ context.Context, _ string) string {
				return sampleBundle
			},
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"cwd":"."}`), &out, &errBuf)
		if code != 0 {
			t.Fatalf("%s SessionStart exit=%d stderr=%s", harnessName, code, errBuf.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s SessionStart invalid JSON: %v (%s)", harnessName, err, out.String())
		}
		switch harnessName {
		case "antigravity":
			steps, _ := doc["injectSteps"].([]any)
			if len(steps) != 1 {
				t.Fatalf("antigravity expected 1 injectStep, got %+v", doc)
			}
			step0, _ := steps[0].(map[string]any)
			sysMsg, _ := step0["systemMessage"].(map[string]any)
			if sysMsg["systemMessage"] != sampleBundle {
				t.Fatalf("antigravity SessionStart systemMessage mismatch: %+v", doc)
			}
		case "claude", "gemini":
			hso, _ := doc["hookSpecificOutput"].(map[string]any)
			if hso["hookEventName"] != "SessionStart" || hso["additionalContext"] != sampleBundle {
				t.Fatalf("%s SessionStart hookSpecificOutput mismatch: %+v", harnessName, doc)
			}
		}
	}
}

type helperCapture struct {
	Stdin     string `json:"stdin"`
	Cwd       string `json:"cwd"`
	BWS       string `json:"bws"`
	Cockpit   string `json:"cockpit"`
	ClaudeOps string `json:"claude_ops"`
	EquipKey  string `json:"equip_key"`
}

func TestLifecycleHookHelperProcess(t *testing.T) {
	if os.Getenv("HOOK_TEST_HELPER") != "1" {
		return
	}
	idx := -1
	for i, a := range os.Args {
		if a == "--" {
			idx = i
			break
		}
	}
	if idx < 0 || idx+1 >= len(os.Args) {
		os.Exit(0)
	}
	mode := os.Args[idx+1]
	rest := os.Args[idx+2:]

	switch mode {
	case "touch":
		if len(rest) >= 1 {
			_ = os.WriteFile(rest[0], []byte("ran\n"), 0o600)
		}
		os.Exit(0)
	case "record":
		if len(rest) < 4 {
			os.Exit(2)
		}
		outFile := rest[0]
		exitCode, _ := strconv.Atoi(rest[1])
		outText := rest[2]
		errText := rest[3]
		rawIn, _ := io.ReadAll(os.Stdin)
		wd, _ := os.Getwd()
		capData := helperCapture{
			Stdin:     string(rawIn),
			Cwd:       wd,
			BWS:       os.Getenv("BWS_ACCESS_TOKEN"),
			Cockpit:   os.Getenv("OPSKIT_COCKPIT_TOKEN"),
			ClaudeOps: os.Getenv("CLAUDE_OPS_SECRET"),
			EquipKey:  os.Getenv("EQUIP_CUSTOM_KEY"),
		}
		b, _ := json.Marshal(capData)
		_ = os.WriteFile(outFile, b, 0o600)
		if outText != "" && outText != "-" {
			_, _ = fmt.Fprint(os.Stdout, outText)
		}
		if errText != "" && errText != "-" {
			_, _ = fmt.Fprint(os.Stderr, errText)
		}
		os.Exit(exitCode)
	case "large-stdout":
		n := 4096
		if len(rest) >= 1 {
			if parsed, err := strconv.Atoi(rest[0]); err == nil && parsed > 0 {
				n = parsed
			}
		}
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("A"), n))
		os.Exit(0)
	case "linger":
		// Start a grandchild that keeps this hook's stdout and stderr open until the file rest[0]
		// exists, then sleep: killing the hook leaves the pipes open, which is what the linger grace
		// bounds.
		child := exec.Command(os.Args[0], "-test.run=^TestLifecycleHookHelperProcess$", "--", "wait-for", rest[0])
		child.Stdout, child.Stderr, child.Dir = os.Stdout, os.Stderr, os.TempDir()
		_ = child.Start()
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "wait-for":
		// Wait until the file rest[0] exists (at most two minutes, so a test that never makes it
		// leaves no process behind), then write rest[0].gone and exit.
		for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(rest[0]); err == nil {
				break
			}
		}
		_ = os.WriteFile(rest[0]+".gone", nil, 0o600)
		os.Exit(0)
	case "sleep":
		d := 5 * time.Second
		if len(rest) >= 1 {
			if parsed, err := time.ParseDuration(rest[0]); err == nil {
				d = parsed
			}
		}
		time.Sleep(d)
		os.Exit(0)
	default:
		os.Exit(3)
	}
}

func helperArgv(t *testing.T, args ...string) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	argv := []string{exe, "-test.run=^TestLifecycleHookHelperProcess$", "--"}
	return append(argv, args...)
}

func writeOpskitLifecycleYAML(t *testing.T, repoDir string, cfg *formats.LifecycleHooksConfig) {
	t.Helper()
	doc := map[string]any{
		"version": 1,
		"profile": "standard",
	}
	if cfg != nil {
		doc["lifecycle_hooks"] = cfg
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	// JSON is valid YAML 1.2 and passes LoadOpskitYAML schema validation cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func isolatedResolver(homeDir, cfgDir, dataDir string) *paths.Resolver {
	env := map[string]string{
		"OPSKIT_CONFIG_DIR": cfgDir,
		"OPSKIT_DATA_DIR":   dataDir,
	}
	return &paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return homeDir, nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
	}
}

func TestLifecycleTrustValidationDigestAndLedger(t *testing.T) {
	// Validation checks across all 4 events.
	badCases := []struct {
		name string
		cfg  *formats.LifecycleHooksConfig
	}{
		{
			name: "empty hook name",
			cfg:  &formats.LifecycleHooksConfig{Stop: []formats.LifecycleHookSpec{{Name: " ", Argv: []string{"echo"}}}},
		},
		{
			name: "empty argv",
			cfg:  &formats.LifecycleHooksConfig{SessionStart: []formats.LifecycleHookSpec{{Name: "s1", Argv: nil}}},
		},
		{
			name: "empty argv element",
			cfg:  &formats.LifecycleHooksConfig{SessionStart: []formats.LifecycleHookSpec{{Name: "s1", Argv: []string{"echo", ""}}}},
		},
		{
			name: "control char in argv",
			cfg:  &formats.LifecycleHooksConfig{PostToolUse: []formats.LifecycleHookSpec{{Name: "p1", Argv: []string{"echo", "a\x00b"}}}},
		},
		{
			name: "timeout above max 10",
			cfg:  &formats.LifecycleHooksConfig{Stop: []formats.LifecycleHookSpec{{Name: "s1", Argv: []string{"echo"}, TimeoutSeconds: 11}}},
		},
		{
			name: "negative timeout",
			cfg:  &formats.LifecycleHooksConfig{Stop: []formats.LifecycleHookSpec{{Name: "s1", Argv: []string{"echo"}, TimeoutSeconds: -1}}},
		},
		{
			name: "invalid on_failure",
			cfg:  &formats.LifecycleHooksConfig{Stop: []formats.LifecycleHookSpec{{Name: "s1", Argv: []string{"echo"}, OnFailure: "ignore"}}},
		},
		{
			name: "missing matcher on pre_tool_use",
			cfg:  &formats.LifecycleHooksConfig{PreToolUse: []formats.LifecycleHookSpec{{Name: "pre1", Argv: []string{"echo"}}}},
		},
		{
			name: "empty pipe matcher on pre_tool_use",
			cfg:  &formats.LifecycleHooksConfig{PreToolUse: []formats.LifecycleHookSpec{{Name: "pre1", Argv: []string{"echo"}, Matcher: " | "}}},
		},
	}
	for _, tc := range badCases {
		if err := hookrt.ValidateLifecycleHooks(tc.cfg); err == nil {
			t.Errorf("%s: ValidateLifecycleHooks unexpectedly succeeded", tc.name)
		}
	}

	valid := &formats.LifecycleHooksConfig{
		SessionStart: []formats.LifecycleHookSpec{{Name: "init", Argv: []string{"echo", "hi"}}},
		PreToolUse:   []formats.LifecycleHookSpec{{Name: "lint", Argv: []string{"echo", "pre"}, Matcher: "Edit|Write", TimeoutSeconds: 10, OnFailure: "block"}},
		PostToolUse:  []formats.LifecycleHookSpec{{Name: "post", Argv: []string{"echo", "post"}, TimeoutSeconds: 1, OnFailure: "warn"}},
		Stop:         []formats.LifecycleHookSpec{{Name: "done", Argv: []string{"echo", "stop"}}},
	}
	d1, err := hookrt.LifecycleHooksDigest(valid)
	if err != nil {
		t.Fatalf("LifecycleHooksDigest(valid): %v", err)
	}
	// Normalized defaults: timeout 0->5, on_failure ""->"warn".
	validEquiv := &formats.LifecycleHooksConfig{
		SessionStart: []formats.LifecycleHookSpec{{Name: "init", Argv: []string{"echo", "hi"}, TimeoutSeconds: 5, OnFailure: "warn"}},
		PreToolUse:   []formats.LifecycleHookSpec{{Name: "lint", Argv: []string{"echo", "pre"}, Matcher: "Edit|Write", TimeoutSeconds: 10, OnFailure: "block"}},
		PostToolUse:  []formats.LifecycleHookSpec{{Name: "post", Argv: []string{"echo", "post"}, TimeoutSeconds: 1, OnFailure: "warn"}},
		Stop:         []formats.LifecycleHookSpec{{Name: "done", Argv: []string{"echo", "stop"}, TimeoutSeconds: 5, OnFailure: "warn"}},
	}
	d2, err := hookrt.LifecycleHooksDigest(validEquiv)
	if err != nil || d1 != d2 {
		t.Fatalf("expected deterministic normalized digest %s == %s (err=%v)", d1, d2, err)
	}

	dataDir := t.TempDir()
	repoDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Missing ledger fails closed (untrusted).
	if trusted, _, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, valid); err != nil || trusted {
		t.Fatalf("expected untrusted on missing ledger, got trusted=%v err=%v", trusted, err)
	}

	// Pin digest into trusted-lifecycle-hooks.json (never trusted-hooks.json).
	pinned, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, valid)
	if err != nil || pinned != d1 {
		t.Fatalf("RecordTrustedLifecycleHooks = (%q, %v), want %q", pinned, err, d1)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "trusted-hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("RecordTrustedLifecycleHooks must not touch gitgate trusted-hooks.json")
	}
	ledgerPath := hookrt.TrustLedgerPath(dataDir)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(ledgerPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("ledger mode = %o, want 0600", info.Mode().Perm())
		}
	}
	if trusted, _, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, valid); err != nil || !trusted {
		t.Fatalf("expected trusted after record, got trusted=%v err=%v", trusted, err)
	}

	// Mutating hook argv invalidates digest.
	mutated := *valid
	mutated.Stop = []formats.LifecycleHookSpec{{Name: "done", Argv: []string{"echo", "tampered"}}}
	if trusted, _, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, &mutated); err != nil || trusted {
		t.Fatalf("expected untrusted after config change, got trusted=%v err=%v", trusted, err)
	}

	// Tampered ledger version / JSON fails closed with error.
	if err := os.WriteFile(ledgerPath, []byte(`{"version":2,"repos":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if trusted, _, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, valid); err == nil || trusted {
		t.Fatalf("expected error on version 2 ledger, got trusted=%v err=%v", trusted, err)
	}
	if err := os.WriteFile(ledgerPath, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	if trusted, _, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, valid); err == nil || trusted {
		t.Fatalf("expected error on corrupt ledger, got trusted=%v err=%v", trusted, err)
	}

	// Symlinked ledger fails closed.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "outside.json")
		_ = os.WriteFile(outside, []byte(`{"version":1,"repos":{}}`), 0o600)
		_ = os.Remove(ledgerPath)
		if err := os.Symlink(outside, ledgerPath); err == nil {
			if trusted, _, err := hookrt.VerifyTrustedLifecycleHooks(dataDir, repoDir, valid); err == nil || trusted {
				t.Fatalf("expected error on symlinked ledger, got trusted=%v err=%v", trusted, err)
			}
		}
	}
}

func TestLifecycleHooksRuntimeSecurityOrderingAndEvents(t *testing.T) {
	t.Setenv("HOOK_TEST_HELPER", "1")
	t.Setenv("BWS_ACCESS_TOKEN", "bws-secret-value")
	t.Setenv("OPSKIT_COCKPIT_TOKEN", "cockpit-secret-value")
	t.Setenv("CLAUDE_OPS_SECRET", "claude-ops-secret-value")
	t.Setenv("EQUIP_CUSTOM_KEY", "equip-secret-value")

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overDir := filepath.Join(root, "overrides")
	repoDir := filepath.Join(root, "repo")
	for _, d := range []string{homeDir, cfgDir, dataDir, overDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := isolatedResolver(homeDir, cfgDir, dataDir)
	equipPath := filepath.Join(cfgDir, "equip.yaml")
	if err := os.WriteFile(equipPath, []byte("version: 1\nsecrets:\n  EQUIP_CUSTOM_KEY: env.EQUIP_CUSTOM_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Untrusted blocking PreToolUse hook refuses to execute and denies cleanly.
	marker := filepath.Join(root, "untrusted-ran.txt")
	untrustedCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:      "guard",
			Argv:      helperArgv(t, "touch", marker),
			Matcher:   "Bash",
			OnFailure: "block",
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, untrustedCfg)

	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "untrusted lifecycle_hooks") {
		t.Fatalf("expected deny for untrusted blocking hook, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "opskit hook trust") {
		t.Fatalf("expected stderr trust hint, got %q", errBuf.String())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("untrusted hook MUST NOT execute")
	}

	// Untrusted warn hook (or unmatched) warns on stderr without executing and does not block.
	untrustedWarnCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:      "warn-guard",
			Argv:      helperArgv(t, "touch", marker),
			Matcher:   "Bash",
			OnFailure: "warn",
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, untrustedWarnCfg)
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 || !strings.Contains(errBuf.String(), "untrusted lifecycle_hooks") {
		t.Fatalf("expected warn+allow for untrusted warn hook, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("untrusted warn hook MUST NOT execute")
	}

	// 2. AST-block precedence & deterministic matcher (`Edit|Write` skips `Bash`, case-sensitive).
	astMarker := filepath.Join(root, "ast-should-not-run.txt")
	editMarker := filepath.Join(root, "edit-ran.txt")
	trustedCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{
			{
				Name:      "edit-only",
				Argv:      helperArgv(t, "touch", editMarker),
				Matcher:   "Edit|Write",
				OnFailure: "block",
			},
			{
				Name:      "bash-marker",
				Argv:      helperArgv(t, "touch", astMarker),
				Matcher:   "Bash",
				OnFailure: "block",
			},
		},
	}
	writeOpskitLifecycleYAML(t, repoDir, trustedCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, trustedCfg); err != nil {
		t.Fatal(err)
	}

	// Dangerous command blocked by AST policy BEFORE repo lifecycle hooks run.
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "destructive-fs") {
		t.Fatalf("expected AST deny, code=%d stdout=%s", code, out.String())
	}
	if _, err := os.Stat(astMarker); !os.IsNotExist(err) {
		t.Fatalf("repo lifecycle hook MUST NOT run after AST deny")
	}

	// Safe Bash command runs `bash-marker` but skips `edit-only` (`Edit|Write`).
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected allow, code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(astMarker); err != nil {
		t.Fatalf("expected Bash hook to run: %v", err)
	}
	if _, err := os.Stat(editMarker); !os.IsNotExist(err) {
		t.Fatalf("Edit|Write hook must NOT run for Bash tool")
	}

	// Lowercase `edit` must NOT match `Edit|Write` (case-sensitive).
	out.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"edit","tool_input":{"file_path":"a.go"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected allow, code=%d", code)
	}
	if _, err := os.Stat(editMarker); !os.IsNotExist(err) {
		t.Fatalf("case-sensitive Edit|Write matcher must NOT match 'edit'")
	}

	// Exact `Write` matches `Edit|Write`.
	out.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"a.go"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected allow, code=%d", code)
	}
	if _, err := os.Stat(editMarker); err != nil {
		t.Fatalf("expected Edit|Write hook to run on Write: %v", err)
	}

	// 3. PreToolUse ordering strictly BEFORE RTK rewrite + envclean stripping + on_failure block vs warn.
	capFile := filepath.Join(root, "pretool-cap.json")
	rtkTrue := true
	lookRTK := func(bin string) (string, error) {
		if bin == "rtk" {
			return "/usr/local/bin/rtk", nil
		}
		return "", os.ErrNotExist
	}
	// 3a. Failing blocking hook prevents RTK rewrite output and receives original pre-RTK command.
	blockCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:      "pre-blocker",
			Argv:      helperArgv(t, "record", capFile, "1", "-", "policy blocked by repo hook"),
			Matcher:   "Bash",
			OnFailure: "block",
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, blockCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, blockCfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		LookPath:        lookRTK,
		RTKOverride:     &rtkTrue,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "policy blocked by repo hook") || strings.Contains(out.String(), "rtk git status") {
		t.Fatalf("expected pre_tool_use block before RTK rewrite, code=%d stdout=%s", code, out.String())
	}
	rawCap, err := os.ReadFile(capFile)
	if err != nil {
		t.Fatal(err)
	}
	var capDoc helperCapture
	if err := json.Unmarshal(rawCap, &capDoc); err != nil {
		t.Fatal(err)
	}
	if capDoc.BWS != "" || capDoc.Cockpit != "" || capDoc.ClaudeOps != "" || capDoc.EquipKey != "" {
		t.Fatalf("sensitive env vars leaked into lifecycle hook: %+v", capDoc)
	}
	var stdinPayload map[string]any
	if err := json.Unmarshal([]byte(capDoc.Stdin), &stdinPayload); err != nil {
		t.Fatalf("invalid stdin JSON sent to hook: %v (%q)", err, capDoc.Stdin)
	}
	if stdinPayload["event"] != "PreToolUse" || stdinPayload["harness"] != "claude" || stdinPayload["tool_name"] != "Bash" || stdinPayload["command"] != "git status" {
		t.Fatalf("unexpected stdin payload (must have pre-RTK command): %+v", stdinPayload)
	}

	// 3b. Failing warn hook logs to stderr, allows execution, and finalizes RTK rewrite.
	warnCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:      "pre-warner",
			Argv:      helperArgv(t, "record", capFile, "1", "-", "non-fatal lint warning"),
			Matcher:   "Bash",
			OnFailure: "warn",
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, warnCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, warnCfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		LookPath:        lookRTK,
		RTKOverride:     &rtkTrue,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "rtk git status") || !strings.Contains(errBuf.String(), "non-fatal lint warning") {
		t.Fatalf("expected warn+RTK allow, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 4. Invalid equip.yaml fails closed (never executes hook with unstripped secrets).
	brokenEquip := filepath.Join(root, "broken-equip.yaml")
	if err := os.WriteFile(brokenEquip, []byte("not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	badEquipMarker := filepath.Join(root, "bad-equip-ran.txt")
	safeTouchCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:      "toucher",
			Argv:      helperArgv(t, "touch", badEquipMarker),
			Matcher:   "*",
			OnFailure: "block",
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, safeTouchCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, safeTouchCfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       brokenEquip,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected fail-closed deny on broken equip.yaml, got code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(badEquipMarker); !os.IsNotExist(err) {
		t.Fatalf("hook must NOT run when equip.yaml fails closed")
	}

	// 5. Bounded timeout enforcement kills hung hook cleanly.
	timeoutCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:           "sleeper",
			Argv:           helperArgv(t, "sleep", "5s"),
			Matcher:        "*",
			TimeoutSeconds: 1,
			OnFailure:      "block",
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, timeoutCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, timeoutCfg); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "antigravity",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hookEventName":"PreToolUse","cwd":`+mustJSON(t, repoDir)+`,"toolCall":{"id":"tc","name":"run_command","args":{"CommandLine":"git status"}}}`), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || !strings.Contains(out.String(), "timed out after 1s") {
		t.Fatalf("expected antigravity timeout deny, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 6. SessionStart (bounded 4 KiB), PostToolUse (AfterTool), and Stop execution + overlay repo.yaml merge.
	postCap := filepath.Join(root, "post-cap.json")
	stopCap := filepath.Join(root, "stop-cap.json")
	overlayRoot := filepath.Join(root, "overlay")
	overlayRepoDir := filepath.Join(overlayRoot, "repos", filepath.Base(repoDir))
	if err := os.MkdirAll(overlayRepoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: fleet\n    path: "+overlayRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoCfg := &formats.LifecycleHooksConfig{
		SessionStart: []formats.LifecycleHookSpec{{
			Name: "big-banner",
			Argv: helperArgv(t, "large-stdout", "6000"),
		}},
		PostToolUse: []formats.LifecycleHookSpec{{
			Name: "post-audit",
			Argv: helperArgv(t, "record", postCap, "0", "noisy post stdout", "-"),
		}},
	}
	writeOpskitLifecycleYAML(t, repoDir, repoCfg)
	// Overlay repo.yaml adds Stop hook.
	overlayRepoYAML, err := json.Marshal(map[string]any{
		"version": 1,
		"lifecycle_hooks": map[string]any{
			"stop": []map[string]any{{
				"name": "stop-audit",
				"argv": helperArgv(t, "record", stopCap, "0", "noisy stop stdout", "-"),
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overlayRepoDir, "repo.yaml"), append(overlayRepoYAML, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	mergedCfg, err := hookrt.LoadEffectiveLifecycleHooks(context.Background(), *res, repoDir)
	if err != nil {
		t.Fatalf("LoadEffectiveLifecycleHooks: %v", err)
	}
	if len(mergedCfg.SessionStart) != 1 || len(mergedCfg.PostToolUse) != 1 || len(mergedCfg.Stop) != 1 {
		t.Fatalf("expected merged repo+overlay hooks, got %+v", mergedCfg)
	}
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, mergedCfg); err != nil {
		t.Fatal(err)
	}

	// SessionStart appends bounded <= 4096 bytes of hook stdout.
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:   "claude",
		Event:     "SessionStart",
		HomeDir:   homeDir,
		DataDir:   dataDir,
		EquipPath: equipPath,
		Resolver:  res,
		SessionStartContext: func(_ context.Context, _ string) string {
			return "base-session-context"
		},
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("SessionStart exit=%d stderr=%s", code, errBuf.String())
	}
	var ssDoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &ssDoc); err != nil {
		t.Fatalf("SessionStart invalid JSON: %v (%s)", err, out.String())
	}
	hso, _ := ssDoc["hookSpecificOutput"].(map[string]any)
	addCtx, _ := hso["additionalContext"].(string)
	if !strings.HasPrefix(addCtx, "base-session-context\n\n") || !strings.Contains(addCtx, "... [truncated]") {
		t.Fatalf("expected bounded SessionStart hook output appended, len=%d", len(addCtx))
	}
	if len(addCtx) > len("base-session-context\n\n")+4096 {
		t.Fatalf("SessionStart hook output exceeded 4096 byte cap: total=%d", len(addCtx))
	}

	// Gemini AfterTool maps to PostToolUse and keeps stdout {} intact.
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "gemini",
		Event:           "AfterTool",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"AfterTool","tool_name":"read_file","cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("AfterTool expected exit=0 stdout={}, got code=%d stdout=%q stderr=%s", code, out.String(), errBuf.String())
	}
	rawPost, err := os.ReadFile(postCap)
	if err != nil {
		t.Fatalf("expected PostToolUse hook to run on AfterTool: %v", err)
	}
	var postDoc helperCapture
	if err := json.Unmarshal(rawPost, &postDoc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(postDoc.Stdin, `"event":"PostToolUse"`) {
		t.Fatalf("expected canonical PostToolUse event in stdin JSON, got %s", postDoc.Stdin)
	}

	// Stop runs overlay-merged Stop hook and keeps stdout {} intact.
	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "Stop",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       equipPath,
		Resolver:        res,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"Stop","cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("Stop expected exit=0 stdout={}, got code=%d stdout=%q stderr=%s", code, out.String(), errBuf.String())
	}
	rawStop, err := os.ReadFile(stopCap)
	if err != nil {
		t.Fatalf("expected overlay Stop hook to run: %v", err)
	}
	var stopDoc helperCapture
	if err := json.Unmarshal(rawStop, &stopDoc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stopDoc.Stdin, `"event":"Stop"`) {
		t.Fatalf("expected canonical Stop event in stdin JSON, got %s", stopDoc.Stdin)
	}
}

func TestPreToolUseSkipsGitWhenOverlayHasNoReposOrCachedSlug(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake git script test")
	}
	t.Setenv("HOOK_TEST_HELPER", "1")

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overDir := filepath.Join(root, "overrides")
	repoDir := filepath.Join(root, "repo-alpha")
	overlayRoot := filepath.Join(root, "overlay")
	binDir := filepath.Join(root, "bin")
	for _, d := range []string{homeDir, cfgDir, dataDir, overDir, repoDir, overlayRoot, binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gitMarker := filepath.Join(root, "git-was-invoked")
	fakeGit := filepath.Join(binDir, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\ntouch "+gitMarker+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	// Overlay enabled in profile.yaml without any repos/ directory.
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: fleet\n    path: "+overlayRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := isolatedResolver(homeDir, cfgDir, dataDir)

	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       filepath.Join(cfgDir, "equip.yaml"),
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("PreToolUse allow exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(gitMarker); !os.IsNotExist(err) {
		t.Fatalf("PreToolUse must NOT spawn git when enabled overlay has no repos/ directory")
	}

	// Now create <overlay>/repos/custom-slug/repo.yaml AND cache repoDir -> custom-slug in repos.json:
	// PreToolUse must load the overlay lifecycle hook using cached slug with ZERO git subprocesses.
	ovRepoDir := filepath.Join(overlayRoot, "repos", "custom-slug")
	if err := os.MkdirAll(ovRepoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hookMarker := filepath.Join(root, "cached-slug-hook-ran.txt")
	ovRepoCfg := &formats.LifecycleHooksConfig{
		PreToolUse: []formats.LifecycleHookSpec{{
			Name:      "cached-slug-hook",
			Argv:      helperArgv(t, "touch", hookMarker),
			Matcher:   "Bash",
			OnFailure: "block",
		}},
	}
	ovBytes, err := json.Marshal(map[string]any{
		"version":         1,
		"lifecycle_hooks": ovRepoCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovRepoDir, "repo.yaml"), append(ovBytes, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.Upsert(context.Background(), dataDir, repos.Entry{
		Root: repoDir,
		Slug: "custom-slug",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, ovRepoCfg); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = hookrt.Run(hookrt.Options{
		Harness:         "claude",
		Event:           "PreToolUse",
		HomeDir:         homeDir,
		DataDir:         dataDir,
		EquipPath:       filepath.Join(cfgDir, "equip.yaml"),
		Resolver:        res,
		OverridesDir:    overDir,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("PreToolUse with cached slug exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(gitMarker); !os.IsNotExist(err) {
		t.Fatalf("PreToolUse must NOT spawn git when repo slug is cached in repos.json")
	}
	if _, err := os.Stat(hookMarker); err != nil {
		t.Fatalf("expected overlay lifecycle hook from cached slug to run: %v", err)
	}
}

// gitDownFixture is a repository whose identity git cannot tell (git cannot start, repo not in
// repos.json) next to an overlay holding one repos/<slug>/repo.yaml with the given content.
type gitDownFixture struct {
	opts     hookrt.Options
	repoDir  string
	dataDir  string
	cfgDir   string
	toolCall string
}

func newGitDownFixture(t *testing.T, overlayRepoYAML string) gitDownFixture {
	t.Helper()
	t.Setenv("HOOK_TEST_HELPER", "1")
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overDir := filepath.Join(root, "overrides")
	repoDir := filepath.Join(root, "repo-alpha")
	overlayRoot := filepath.Join(root, "overlay")
	for _, d := range []string{homeDir, cfgDir, dataDir, overDir, filepath.Join(repoDir, ".git"), filepath.Join(overlayRoot, "repos", "some-slug")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(overlayRoot, "repos", "some-slug", "repo.yaml"), []byte(overlayRepoYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: fleet\n    path: "+overlayRoot+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir()) // git cannot start
	return gitDownFixture{
		opts: hookrt.Options{
			Harness:         "claude",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			EquipPath:       filepath.Join(cfgDir, "equip.yaml"),
			Resolver:        isolatedResolver(homeDir, cfgDir, dataDir),
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		},
		repoDir:  repoDir,
		dataDir:  dataDir,
		cfgDir:   cfgDir,
		toolCall: `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":` + mustJSON(t, repoDir) + `}`,
	}
}

func (f gitDownFixture) run(event, payload string) (int, string, string) {
	opts := f.opts
	opts.Event = event
	var out, errBuf bytes.Buffer
	code := hookrt.Run(opts, strings.NewReader(payload), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// A git that cannot answer must neither hang the PreToolUse hook nor lock out every tool call: it
// refuses only when an overlay may hold a blocking PreToolUse hook for the call, and says how to
// recover. Otherwise the call proceeds, with a warning when overlay hooks may have been missed.
func TestPreToolUseWhenGitCannotIdentifyRepoForOverlayHooks(t *testing.T) {
	blocking := `{"version":1,"lifecycle_hooks":{"pre_tool_use":[{"name":"guard","argv":["x"],"matcher":"Bash","on_failure":"block"}]}}`
	cases := []struct {
		name        string
		repoYAML    string
		wantBlocked bool
		wantStderr  string
	}{
		{"blocking overlay hook refuses with the way out", blocking, true, "opskit enroll"},
		{"unparseable repo.yaml counts as blocking", "{not yaml: [", true, "refused"},
		{"blocking hook for another tool does not apply", strings.Replace(blocking, `"Bash"`, `"Edit"`, 1), false, "repository's own hooks"},
		{"non-blocking overlay hook proceeds with a warning", `{"version":1,"lifecycle_hooks":{"pre_tool_use":[{"name":"note","argv":["x"],"matcher":"*","on_failure":"warn"}]}}`, false, "repository's own hooks"},
		{"overlay without hooks proceeds", "version: 1\n", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGitDownFixture(t, tc.repoYAML)
			code, out, stderr := f.run("PreToolUse", f.toolCall)
			if tc.wantBlocked {
				if code == 0 {
					t.Fatalf("PreToolUse must refuse; stdout=%s stderr=%s", out, stderr)
				}
				for _, want := range []string{"git did not answer", "retry", "safe.directory"} {
					if !strings.Contains(stderr, want) {
						t.Fatalf("refusal should mention %q, got %q", want, stderr)
					}
				}
				if strings.Contains(stderr, "invalid lifecycle_hooks configuration") {
					t.Fatalf("a git outage is not an invalid configuration: %q", stderr)
				}
			} else if code != 0 {
				t.Fatalf("PreToolUse must proceed (exit=%d) stdout=%s stderr=%s", code, out, stderr)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Fatalf("stderr should contain %q, got %q", tc.wantStderr, stderr)
			}
		})
	}
}

// A slug already recorded in repos.json needs no git at all, so even a blocking overlay hook
// is loaded and the call proceeds.
func TestPreToolUseUsesCachedSlugWhenGitIsDown(t *testing.T) {
	blocking := `{"version":1,"lifecycle_hooks":{"pre_tool_use":[{"name":"guard","argv":["x"],"matcher":"Bash","on_failure":"block"}]}}`
	f := newGitDownFixture(t, blocking)
	if _, err := repos.Upsert(context.Background(), f.dataDir, repos.Entry{Root: f.repoDir, Slug: "some-slug"}); err != nil {
		t.Fatal(err)
	}
	// The overlay hook is now loaded; an untrusted blocking hook refuses with the trust message,
	// not with a git error.
	_, _, stderr := f.run("PreToolUse", f.toolCall)
	if strings.Contains(stderr, "git did not answer") {
		t.Fatalf("a cached slug must not consult git: %q", stderr)
	}
	if !strings.Contains(stderr, "untrusted lifecycle_hooks") {
		t.Fatalf("expected the overlay hook to be loaded (and reported untrusted), got %q", stderr)
	}
}

// SessionStart never breaks over an identity git cannot tell: the repository's own hooks, which
// are known, still run.
func TestSessionStartRunsKnownHooksWhenGitCannotIdentifyRepo(t *testing.T) {
	f := newGitDownFixture(t, "version: 1\n")
	marker := filepath.Join(t.TempDir(), "session-start-ran")
	repoCfg := &formats.LifecycleHooksConfig{
		SessionStart: []formats.LifecycleHookSpec{{Name: "banner", Argv: helperArgv(t, "touch", marker)}},
	}
	writeOpskitLifecycleYAML(t, f.repoDir, repoCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(f.dataDir, f.repoDir, repoCfg); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := f.run("SessionStart", `{"cwd":`+mustJSON(t, f.repoDir)+`}`)
	if code != 0 {
		t.Fatalf("SessionStart must not break: exit=%d stdout=%s stderr=%s", code, out, stderr)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the repository's own SessionStart hook must still run when git is down: %v (stderr=%s)", err, stderr)
	}
}

func TestHookRTHardeningSymlinksEquipErrorPostMatcherAndAggregateTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	t.Setenv("HOOK_TEST_HELPER", "1")

	setup := func(t *testing.T) (root, homeDir, cfgDir, dataDir, overDir, repoDir string, res *paths.Resolver) {
		t.Helper()
		root = t.TempDir()
		homeDir = filepath.Join(root, "home")
		cfgDir = filepath.Join(root, "cfg")
		dataDir = filepath.Join(root, "data")
		overDir = filepath.Join(root, "overrides")
		repoDir = filepath.Join(root, "repo")
		for _, d := range []string{homeDir, cfgDir, dataDir, overDir, repoDir, filepath.Join(repoDir, ".git")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("HOME", homeDir)
		t.Setenv("USERPROFILE", homeDir)
		t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
		t.Setenv("OPSKIT_DATA_DIR", dataDir)
		res = isolatedResolver(homeDir, cfgDir, dataDir)
		return
	}

	// 1. Symlinked .opskit.yaml fails closed on PreToolUse.
	t.Run("symlinked opskit.yaml fails closed", func(t *testing.T) {
		root, homeDir, cfgDir, dataDir, overDir, repoDir, res := setup(t)
		outside := filepath.Join(root, "outside.yaml")
		if err := os.WriteFile(outside, []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repoDir, ".opskit.yaml")); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "PreToolUse",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			Resolver:        res,
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 2 || (!strings.Contains(out.String(), "symlink") && !strings.Contains(out.String(), "escapes")) {
			t.Fatalf("expected fail-closed deny on symlinked .opskit.yaml, code=2 stdout=%s stderr=%s (got code=%d)", out.String(), errBuf.String(), code)
		}
		_ = cfgDir
	})

	// 2. Symlinked profile.yaml fails closed on PreToolUse.
	t.Run("symlinked profile.yaml fails closed", func(t *testing.T) {
		root, homeDir, cfgDir, dataDir, overDir, repoDir, res := setup(t)
		outside := filepath.Join(root, "outside-profile.yaml")
		if err := os.WriteFile(outside, []byte("version: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(cfgDir, "profile.yaml")); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "PreToolUse",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			Resolver:        res,
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 2 || (!strings.Contains(out.String(), "symlink") && !strings.Contains(out.String(), "escapes")) {
			t.Fatalf("expected fail-closed deny on symlinked profile.yaml, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
	})

	// 3. Symlinked equip.yaml fails closed and prevents hook execution.
	t.Run("symlinked equip.yaml fails closed", func(t *testing.T) {
		root, homeDir, cfgDir, dataDir, overDir, repoDir, res := setup(t)
		outside := filepath.Join(root, "outside-equip.yaml")
		if err := os.WriteFile(outside, []byte("version: 1\nsecrets: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(cfgDir, "equip.yaml")); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(root, "sym-equip-hook-ran.txt")
		cfg := &formats.LifecycleHooksConfig{
			PreToolUse: []formats.LifecycleHookSpec{{
				Name:      "guard",
				Argv:      helperArgv(t, "touch", marker),
				Matcher:   "Bash",
				OnFailure: "block",
			}},
		}
		writeOpskitLifecycleYAML(t, repoDir, cfg)
		if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, cfg); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "PreToolUse",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			Resolver:        res,
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected fail-closed deny on symlinked equip.yaml, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("hook MUST NOT run when equip.yaml is a symlink")
		}
	})

	// 4. Error resolving default EquipPath fails closed instead of skipping secret scrubbing.
	t.Run("resolveEquipPath error fails closed", func(t *testing.T) {
		root, _, _, dataDir, overDir, repoDir, _ := setup(t)
		marker := filepath.Join(root, "bad-res-equip-ran.txt")
		cfg := &formats.LifecycleHooksConfig{
			PreToolUse: []formats.LifecycleHookSpec{{
				Name:      "guard",
				Argv:      helperArgv(t, "touch", marker),
				Matcher:   "Bash",
				OnFailure: "block",
			}},
		}
		writeOpskitLifecycleYAML(t, repoDir, cfg)
		if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, cfg); err != nil {
			t.Fatal(err)
		}
		badRes := &paths.Resolver{
			GOOS:      runtime.GOOS,
			HomeDir:   func() (string, error) { return "", fmt.Errorf("no home") },
			LookupEnv: func(string) (string, bool) { return "", false },
		}
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "PreToolUse",
			DataDir:         dataDir,
			Resolver:        badRes,
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected fail-closed deny when EquipPath fails to resolve, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("hook MUST NOT run when EquipPath resolution fails")
		}
	})

	// 5. PostToolUse enforces Matcher when non-empty, and matches all when empty.
	t.Run("PostToolUse matcher filtering", func(t *testing.T) {
		root, homeDir, cfgDir, dataDir, overDir, repoDir, res := setup(t)
		editPostMarker := filepath.Join(root, "post-edit.txt")
		anyPostMarker := filepath.Join(root, "post-any.txt")
		cfg := &formats.LifecycleHooksConfig{
			PostToolUse: []formats.LifecycleHookSpec{
				{
					Name:    "post-edit-only",
					Argv:    helperArgv(t, "touch", editPostMarker),
					Matcher: "Edit|Write",
				},
				{
					Name: "post-all",
					Argv: helperArgv(t, "touch", anyPostMarker),
				},
			},
		}
		writeOpskitLifecycleYAML(t, repoDir, cfg)
		if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, cfg); err != nil {
			t.Fatal(err)
		}

		// Bash should run post-all only, skipping post-edit-only.
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "PostToolUse",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			EquipPath:       filepath.Join(cfgDir, "equip.yaml"),
			Resolver:        res,
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PostToolUse","tool_name":"Bash","cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 0 {
			t.Fatalf("PostToolUse Bash exit=%d stderr=%s", code, errBuf.String())
		}
		if _, err := os.Stat(anyPostMarker); err != nil {
			t.Fatalf("expected post-all to run on Bash: %v", err)
		}
		if _, err := os.Stat(editPostMarker); !os.IsNotExist(err) {
			t.Fatalf("expected post-edit-only NOT to run on Bash")
		}

		// Write should run post-edit-only.
		out.Reset()
		errBuf.Reset()
		code = hookrt.Run(hookrt.Options{
			Harness:         "claude",
			Event:           "PostToolUse",
			HomeDir:         homeDir,
			DataDir:         dataDir,
			EquipPath:       filepath.Join(cfgDir, "equip.yaml"),
			Resolver:        res,
			OverridesDir:    overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PostToolUse","tool_name":"Write","cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 0 {
			t.Fatalf("PostToolUse Write exit=%d stderr=%s", code, errBuf.String())
		}
		if _, err := os.Stat(editPostMarker); err != nil {
			t.Fatalf("expected post-edit-only to run on Write: %v", err)
		}
	})

	// 6. Aggregate event timeout bounds total duration across sequential hooks.
	t.Run("aggregate event timeout across sequential hooks", func(t *testing.T) {
		root, homeDir, cfgDir, dataDir, overDir, repoDir, res := setup(t)
		thirdMarker := filepath.Join(root, "third-should-not-run.txt")
		cfg := &formats.LifecycleHooksConfig{
			PreToolUse: []formats.LifecycleHookSpec{
				{
					Name:           "step1",
					Argv:           helperArgv(t, "sleep", "1200ms"),
					Matcher:        "*",
					TimeoutSeconds: 5,
					OnFailure:      "block",
				},
				{
					Name:           "step2",
					Argv:           helperArgv(t, "sleep", "1200ms"),
					Matcher:        "*",
					TimeoutSeconds: 5,
					OnFailure:      "block",
				},
				{
					Name:           "step3",
					Argv:           helperArgv(t, "touch", thirdMarker),
					Matcher:        "*",
					TimeoutSeconds: 5,
					OnFailure:      "block",
				},
			},
		}
		writeOpskitLifecycleYAML(t, repoDir, cfg)
		if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, cfg); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness:      "claude",
			Event:        "PreToolUse",
			HomeDir:      homeDir,
			DataDir:      dataDir,
			EquipPath:    filepath.Join(cfgDir, "equip.yaml"),
			Resolver:     res,
			OverridesDir: overDir,
			// Budget = 3s timeout minus the 1s reserve = 2s: step1 and step2 (1.2s each) cannot both finish.
			HookTimeout:     3 * time.Second,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		if code != 2 || !strings.Contains(out.String(), "aggregate event timeout exceeded") {
			t.Fatalf("expected aggregate event timeout block, code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(thirdMarker); !os.IsNotExist(err) {
			t.Fatalf("step3 MUST NOT run after aggregate event timeout")
		}
	})
}

type hookRoundTripFunc func(*http.Request) (*http.Response, error)

func (f hookRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSessionStartLoadsEquipSecretsForCockpitAuth(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	repoDir := filepath.Join(root, "repo")
	for _, d := range []string{homeDir, cfgDir, dataDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	t.Setenv("OPSKIT_COCKPIT_READ_TOKEN", "")
	t.Setenv("OPSKIT_COCKPIT_INGEST_TOKEN", "")
	t.Setenv("OPSKIT_COCKPIT_TOKEN", "")
	t.Setenv("CLAUDE_OPS_READ_TOKEN", "")
	t.Setenv("CLAUDE_OPS_DROPLET_TOKEN", "")
	t.Setenv("BWS_ACCESS_TOKEN", "")
	t.Setenv("TEST_EQUIP_COCKPIT_BEARER", "equip-secret-bearer-token")

	var gotAuth string
	httpClient := &http.Client{
		Transport: hookRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if gotAuth == "" {
				gotAuth = r.Header.Get("Authorization")
			}
			body := `{}`
			if strings.HasPrefix(r.URL.Path, "/v1/bus/messages") || strings.HasPrefix(r.URL.Path, "/v2/bus/messages") {
				body = `{"ok":true,"messages":[]}`
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	profYAML := "version: 1\ncockpit:\n  api_url: \"http://127.0.0.1:18090\"\n  ingest_url: \"http://127.0.0.1:18090\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	equipYAML := "version: 1\nsecrets:\n  OPSKIT_COCKPIT_READ_TOKEN: env.TEST_EQUIP_COCKPIT_BEARER\n"
	equipPath := filepath.Join(cfgDir, "equip.yaml")
	if err := os.WriteFile(equipPath, []byte(equipYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{
		Harness:           "claude",
		Event:             "SessionStart",
		HomeDir:           homeDir,
		DataDir:           dataDir,
		EquipPath:         equipPath,
		CockpitHTTPClient: httpClient,
		AnalysisTimeout:   testAnalysisTimeout,
	}, strings.NewReader(`{"hook_event_name":"SessionStart","cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("SessionStart exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if gotAuth != "Bearer equip-secret-bearer-token" {
		t.Fatalf("expected SessionStart cockpit request to carry equip.yaml Bearer token, got %q (stdout=%s)", gotAuth, out.String())
	}
	if strings.Contains(out.String(), "no Cockpit token configured") {
		t.Fatalf("SessionStart unexpectedly fell back with missing token error: %s", out.String())
	}
}

// Negative control for the permanent policy floor through the real hook path: a repo .opskit.yaml that lists
// secret-file-access and override-tamper in policy.disabled_rules must NOT lift either block.
func TestHookrtPermanentRulesSurviveRepoDisabledRules(t *testing.T) {
	repoDir := t.TempDir()
	overDir := t.TempDir()
	yaml := "version: 1\nprofile: standard\npolicy:\n  disabled_rules: [secret-file-access, override-tamper]\n"
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, payload string }{
		{"read secret", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":".env"},"cwd":` + mustJSON(t, repoDir) + `}`},
		{"cat secret", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"},"cwd":` + mustJSON(t, repoDir) + `}`},
		{"read override token", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":".opskit/override.abc.json"},"cwd":` + mustJSON(t, repoDir) + `}`},
		{"rm override token", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm .opskit/override.abc.json"},"cwd":` + mustJSON(t, repoDir) + `}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := hookrt.Run(hookrt.Options{Harness: "claude", Event: "PreToolUse", OverridesDir: overDir, AnalysisTimeout: testAnalysisTimeout}, strings.NewReader(tc.payload), &out, &errBuf)
			if code != 2 {
				t.Fatalf("disabled_rules must not lift permanent block, got code=%d stdout=%s", code, out.String())
			}
		})
	}
}

// A broken profile.yaml must not switch the policy floor off: the hook policy reads only the repo's .opskit.yaml
// (doctor's present-inert wording depends on this).
func TestHookrtPermanentRulesSurviveBrokenProfile(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	cfgDir := filepath.Join(home, ".config", "ops-kit")
	repoDir := filepath.Join(home, "repo")
	for _, d := range []string{cfgDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{Harness: "claude", Event: "PreToolUse", HomeDir: home, OverridesDir: filepath.Join(home, ".opskit"), AnalysisTimeout: testAnalysisTimeout},
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
	if code != 2 {
		t.Fatalf("broken profile.yaml must not lift the secret-file-access block, got code=%d stdout=%s", code, out.String())
	}
}
