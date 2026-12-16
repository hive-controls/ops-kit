package t3_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
)

func TestParseCmdLauncher(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantExe string
		wantJS  string
		wantOK  bool
	}{
		{
			name:    "standard_electron_cmd_wrapper",
			content: "@echo off\r\n\"C:\\Program Files\\T3 Code\\T3 Code.exe\" \"C:\\Program Files\\T3 Code\\resources\\app\\dist\\cli.js\" %*\r\n",
			wantExe: `C:\Program Files\T3 Code\T3 Code.exe`,
			wantJS:  `C:\Program Files\T3 Code\resources\app\dist\cli.js`,
			wantOK:  true,
		},
		{
			name:    "uppercase_exe_extension",
			content: "\"D:\\Apps\\T3.EXE\" \"D:\\Apps\\cli.mjs\" %*\n",
			wantExe: `D:\Apps\T3.EXE`,
			wantJS:  `D:\Apps\cli.mjs`,
			wantOK:  true,
		},
		{
			name:    "missing_arg_forwarding",
			content: "\"C:\\T3\\T3.exe\" \"C:\\T3\\cli.js\"\r\n",
			wantOK:  false,
		},
		{
			name:    "non_exe_invocation",
			content: "\"node\" \"C:\\T3\\cli.js\" %*\r\n",
			wantOK:  false,
		},
		{
			name:    "empty",
			content: "",
			wantOK:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exe, js, ok := t3.ParseCmdLauncher(tc.content)
			if ok != tc.wantOK || exe != tc.wantExe || js != tc.wantJS {
				t.Fatalf("ParseCmdLauncher() = (%q, %q, %v), want (%q, %q, %v)", exe, js, ok, tc.wantExe, tc.wantJS, tc.wantOK)
			}
		})
	}
}

func TestWithoutEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"ELECTRON_RUN_AS_NODE=1",
		"electron_run_as_node=true",
		"T3CODE_PORT=4040",
	}
	got := t3.WithoutEnv(in, "ELECTRON_RUN_AS_NODE")
	want := []string{"PATH=/usr/bin", "T3CODE_PORT=4040"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("WithoutEnv() = %v, want %v", got, want)
	}
}

func TestWakeRichExistingThreadStripsElectronNoise(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	wk := t3.NewWakeAdapter(home)
	wk.GOOS = "linux"
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.LookupEnv = func(string) (string, bool) { return "", false }

	var gotArgs []string
	var gotStdin string
	wk.Runner = func(_ context.Context, _ string, args []string, stdin io.Reader, _ string) ([]byte, error) {
		gotArgs = append([]string(nil), args...)
		b, err := io.ReadAll(stdin)
		if err != nil {
			return nil, err
		}
		gotStdin = string(b)
		noise := strings.Join([]string{
			"[12345:0101/120000.123:ERROR:gpu_init.cc(523)] Passthrough is not supported",
			"DevTools listening on ws://127.0.0.1:9222/devtools/browser/abc",
			"(node:1234) ExperimentalWarning: SQLite is an experimental feature",
			`{"status":"completed","result":{"threadId":"thr-existing-1","said":"acknowledged"}}`,
			"[12345:0101/120001.000:INFO:shutdown] bye",
		}, "\n")
		return []byte(noise), nil
	}

	msg := "hello\n%PATH% ^ ! \"quotes\""
	res, err := wk.WakeRich(ctx, harness.WakePayload{
		Runtime:  "t3",
		ThreadID: "thr-existing-1",
		Message:  msg,
	})
	if err != nil {
		t.Fatalf("WakeRich() err = %v", err)
	}

	wantArgs := []string{"thread", "send", "--wait", "--json", "thr-existing-1", "-"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
	if gotStdin != msg {
		t.Fatalf("stdin = %q, want %q", gotStdin, msg)
	}
	if !res.OK || res.Status != "completed" || res.ThreadID != "thr-existing-1" || res.Said != "acknowledged" {
		t.Fatalf("unexpected WakeResult: %+v", res)
	}
}

func TestWakeRichNonCompletedStatusMapsToWakeError(t *testing.T) {
	ctx := context.Background()
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		return []byte(`{"status":"failed","reason":"seat busy"}`), nil
	}

	res, err := wk.WakeRich(ctx, harness.WakePayload{ThreadID: "thr-1", Message: "ping"})
	if err != nil {
		t.Fatalf("WakeRich() err = %v, want nil when CLI exited 0", err)
	}
	if res.OK || res.Status != "failed" {
		t.Fatalf("expected OK=false status=failed, got %+v", res)
	}
	if err := wk.Wake(ctx, harness.WakePayload{ThreadID: "thr-1", Message: "ping"}); err == nil {
		t.Fatal("expected Wake() error for non-completed status")
	}
}

func TestWakeRichBootstrapNewThread(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.GOOS = "darwin"
	wk.LookPath = func(string) (string, error) { return "/usr/local/bin/t3", nil }

	type call struct {
		args  []string
		stdin string
		dir   string
	}
	var calls []call

	wk.Runner = func(_ context.Context, _ string, args []string, stdin io.Reader, dir string) ([]byte, error) {
		var body string
		if stdin != nil {
			b, err := io.ReadAll(stdin)
			if err != nil {
				return nil, err
			}
			body = string(b)
		}
		calls = append(calls, call{args: append([]string(nil), args...), stdin: body, dir: dir})
		if len(calls) == 1 {
			return []byte(`{"ok":true}`), nil
		}
		return []byte("[electron] warning\n{\"status\":\"completed\",\"result\":{\"threadId\":\"thr-bootstrapped-7\"}}\n"), nil
	}

	res, err := wk.WakeRich(ctx, harness.WakePayload{
		WorkingDir: repoDir,
		Repo:       "ops-kit",
		Provider:   "anthropic",
		Model:      "claude-sonnet-4-6",
		Message:    "bootstrap task",
	})
	if err != nil {
		t.Fatalf("WakeRich() bootstrap failed: %v", err)
	}
	if !res.OK || res.ThreadID != "thr-bootstrapped-7" || res.Status != "completed" {
		t.Fatalf("unexpected bootstrap WakeResult: %+v", res)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 CLI calls (project add + thread start), got %d", len(calls))
	}

	wantAdd := []string{"project", "add", "--title", "ops-kit", "--", repoDir}
	if !reflect.DeepEqual(calls[0].args, wantAdd) {
		t.Fatalf("project add args = %v, want %v", calls[0].args, wantAdd)
	}
	wantStart := []string{"thread", "start", "--wait", "--json", "--provider", "anthropic", "--model", "claude-sonnet-4-6", "--", repoDir, "-"}
	if !reflect.DeepEqual(calls[1].args, wantStart) {
		t.Fatalf("thread start args = %v, want %v", calls[1].args, wantStart)
	}
	if calls[1].stdin != "bootstrap task" {
		t.Fatalf("thread start stdin = %q, want %q", calls[1].stdin, "bootstrap task")
	}
}

func TestWakeRichValidationRejectsInjectionAndMissingDir(t *testing.T) {
	ctx := context.Background()
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		t.Fatal("runner must not be called on invalid payload")
		return nil, nil
	}

	if _, err := wk.WakeRich(ctx, harness.WakePayload{ThreadID: "-flag", Message: "hi"}); err == nil {
		t.Fatal("expected leading-dash thread_id rejection")
	}
	if _, err := wk.WakeRich(ctx, harness.WakePayload{ThreadID: "thr;id", Message: "hi"}); err == nil {
		t.Fatal("expected shell metachar thread_id rejection")
	}

	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := wk.WakeRich(ctx, harness.WakePayload{WorkingDir: missingDir, Message: "hi"}); err == nil {
		t.Fatal("expected missing working_dir rejection")
	}

	regFile := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := wk.WakeRich(ctx, harness.WakePayload{WorkingDir: regFile, Message: "hi"}); err == nil {
		t.Fatal("expected non-directory working_dir rejection")
	}

	validDir := t.TempDir()
	for _, bad := range []harness.WakePayload{
		{WorkingDir: validDir, Repo: "--evil", Message: "hi"},
		{WorkingDir: validDir, Provider: "-p", Message: "hi"},
		{WorkingDir: validDir, Model: "-m", Message: "hi"},
		{WorkingDir: validDir, Repo: "bad repo", Message: "hi"},
	} {
		if _, err := wk.WakeRich(ctx, bad); err == nil {
			t.Fatalf("expected invalid metadata rejection for %+v", bad)
		}
	}
}

func TestWakeRichWindowsCmdDirectExecAndLaunchIfDown(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	cmdDir := filepath.Join(home, ".t3", "bin")
	if err := os.MkdirAll(cmdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmdPath := filepath.Join(cmdDir, "t3.cmd")
	cmdContent := "@echo off\r\n\"C:\\T3\\T3 Code.exe\" \"C:\\T3\\resources\\app\\cli.js\" %*\r\n"
	if err := os.WriteFile(cmdPath, []byte(cmdContent), 0o600); err != nil {
		t.Fatal(err)
	}

	wk := t3.NewWakeAdapter(home)
	wk.GOOS = "windows"
	wk.LookPath = func(string) (string, error) { return "", errors.New("not on path") }
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	wk.LaunchRetryDelay = 0
	wk.Environ = func() []string {
		return []string{"SystemRoot=C:\\Windows", "ELECTRON_RUN_AS_NODE=1"}
	}

	var launchCalled bool
	var launchExe string
	var launchEnv []string
	wk.LaunchDesktopFn = func(_ context.Context, exe string, env []string) error {
		launchCalled = true
		launchExe = exe
		launchEnv = append([]string(nil), env...)
		return nil
	}

	var calls int
	var gotBin string
	var gotArgs []string
	var gotCLIEnv []string
	var gotStdin string

	wk.EnvRunner = func(_ context.Context, bin string, args []string, env []string, stdin io.Reader, _ string) ([]byte, error) {
		calls++
		gotBin = bin
		gotArgs = append([]string(nil), args...)
		gotCLIEnv = append([]string(nil), env...)
		if stdin != nil {
			b, _ := io.ReadAll(stdin)
			gotStdin = string(b)
		}
		if calls == 1 {
			return []byte("connect ECONNREFUSED 127.0.0.1:4444"), errors.New("exit status 1")
		}
		return []byte(`{"status":"completed","threadId":"thr-win-1"}`), nil
	}

	msg := "line1\n%WINDIR% ^ ! \"special\""
	res, err := wk.WakeRich(ctx, harness.WakePayload{
		ThreadID:     "thr-win-1",
		Message:      msg,
		LaunchIfDown: true,
	})
	if err != nil {
		t.Fatalf("WakeRich() err = %v", err)
	}
	if !res.OK || res.ThreadID != "thr-win-1" {
		t.Fatalf("unexpected WakeResult: %+v", res)
	}
	if calls != 2 {
		t.Fatalf("expected 2 EnvRunner calls (initial + retry), got %d", calls)
	}
	if gotBin != `C:\T3\T3 Code.exe` {
		t.Fatalf("bin = %q, want direct Electron exe (never cmd.exe)", gotBin)
	}
	wantArgs := []string{`C:\T3\resources\app\cli.js`, "thread", "send", "--wait", "--json", "thr-win-1", "-"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
	if gotStdin != msg {
		t.Fatalf("stdin = %q, want %q", gotStdin, msg)
	}

	envMap := make(map[string]string)
	for _, entry := range gotCLIEnv {
		if k, v, ok := strings.Cut(entry, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["ELECTRON_RUN_AS_NODE"] != "1" || envMap["T3CODE_DESKTOP_CLI_LAUNCHER"] != "1" || envMap["T3CODE_CLI_PATH"] != cmdPath {
		t.Fatalf("missing required T3 CLI launcher env vars: %v", envMap)
	}

	if !launchCalled {
		t.Fatal("expected LaunchDesktopFn to be invoked on ECONNREFUSED when LaunchIfDown=true")
	}
	if launchExe != `C:\T3\T3 Code.exe` {
		t.Fatalf("launchExe = %q, want %q", launchExe, `C:\T3\T3 Code.exe`)
	}
	for _, entry := range launchEnv {
		if strings.HasPrefix(strings.ToUpper(entry), "ELECTRON_RUN_AS_NODE=") {
			t.Fatalf("desktop launcher env MUST strip ELECTRON_RUN_AS_NODE, got %v", launchEnv)
		}
	}
}

func TestWakeRichInvalidWindowsCmdNeverFallsBackToCmdExe(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	cmdDir := filepath.Join(home, ".t3", "bin")
	if err := os.MkdirAll(cmdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmdPath := filepath.Join(cmdDir, "t3.cmd")
	if err := os.WriteFile(cmdPath, []byte("@echo off\r\necho broken\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wk := t3.NewWakeAdapter(home)
	wk.GOOS = "windows"
	wk.LookPath = func(string) (string, error) { return "", errors.New("missing") }
	wk.Runner = func(_ context.Context, bin string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		t.Fatalf("runner must not run on unparseable .cmd (bin=%q)", bin)
		return nil, nil
	}

	if _, err := wk.WakeRich(ctx, harness.WakePayload{ThreadID: "thr-1", Message: "hi"}); err == nil {
		t.Fatal("expected error for unparseable .cmd launcher")
	}
}

func TestWakeErrorRedactsSecrets(t *testing.T) {
	ctx := context.Background()
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	fakeTok := "ghp_" + "1234567890abcdefghijklmnop"
	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		return []byte("auth failed with " + fakeTok), errors.New("exit 1")
	}

	res, err := wk.WakeRich(ctx, harness.WakePayload{ThreadID: "thr-1", Message: "hi"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), fakeTok) || strings.Contains(res.Reason, fakeTok) {
		t.Fatalf("secret leaked in error/reason: err=%v reason=%q", err, res.Reason)
	}
}
