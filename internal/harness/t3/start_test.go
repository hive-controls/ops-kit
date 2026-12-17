package t3_test

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
)

// A start adds the folder as a project (a failure there is not final), then
// starts the thread without --wait, with its title, provider and model, the
// message on stdin, and returns the id t3 prints at once.
func TestStartSessionStartsAThreadWithoutWaiting(t *testing.T) {
	dir := t.TempDir()
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.GOOS = "linux"
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	var calls [][]string
	var stdin string
	wk.Runner = func(_ context.Context, _ string, args []string, in io.Reader, _ string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		if args[0] == "project" {
			return []byte("project already exists"), errors.New("exit status 1")
		}
		b, _ := io.ReadAll(in)
		stdin = string(b)
		return []byte("(node:1) ExperimentalWarning: x\n{\"threadId\":\"thr-new-1\"}\n"), nil
	}
	line := `Join room auth as @impl-a: call room_manage(action="accept", code="c-1") and follow its NEXT line.`
	id, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: dir, Repo: "ops-kit", Title: "auth: @impl-a", Provider: "codex", Model: "gpt-5", Message: line})
	if err != nil || id != "thr-new-1" {
		t.Fatalf("StartSession = %q, %v", id, err)
	}
	want := [][]string{
		{"project", "add", "--title", "ops-kit", "--", dir},
		{"thread", "start", "--json", "--title", "auth: @impl-a", "--provider", "codex", "--model", "gpt-5", "--", dir, "-"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %q\nwant %q", calls, want)
	}
	if stdin != line {
		t.Fatalf("stdin = %q, want the start line", stdin)
	}
	for _, c := range calls {
		for _, a := range c {
			if a == "--wait" {
				t.Fatal("a start must not wait for the thread's turn")
			}
		}
	}
}

func TestStartSessionRefusesWhatItCannotStart(t *testing.T) {
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.GOOS = "linux"
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	wk.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "m"}); err == nil || !strings.Contains(err.Error(), "T3 Code is not installed") {
		t.Fatalf("no t3: %v", err)
	}
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.Runner = func(context.Context, string, []string, io.Reader, string) ([]byte, error) { return []byte("{}"), nil }
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: "/no/such/dir", Message: "m"}); err == nil {
		t.Fatal("a missing folder was accepted")
	}
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "m", Model: "a b"}); err == nil {
		t.Fatal("a model with a space was accepted")
	}
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "m"}); err == nil || !strings.Contains(err.Error(), "without a thread id") {
		t.Fatalf("an answer without an id: %v", err)
	}
}

// Every T3 process opskit starts for a start (the CLI and the desktop app it
// launches when T3 is down) gets an environment without Cockpit tokens and
// without the variables of the agent session the daemon may have come from.
func TestStartSessionCleansTheEnvironmentOfEveryProcess(t *testing.T) {
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.GOOS = "linux"
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	wk.LaunchRetryDelay = 0
	wk.Environ = func() []string {
		return []string{"PATH=/usr/bin", "HOME=/home/example", "OPSKIT_COCKPIT_ADMIN_TOKEN=adm", "OPSKIT_COCKPIT_READ_TOKEN=rd",
			"BWS_ACCESS_TOKEN=b", "T3CODE_THREAD_ID=thr-parent", "CLAUDECODE=1", "CLAUDE_CODE_ENTRYPOINT=cli", "CODEX_THREAD_ID=cx"}
	}
	var envs [][]string
	down := true
	wk.EnvRunner = func(_ context.Context, _ string, args []string, env []string, _ io.Reader, _ string) ([]byte, error) {
		envs = append(envs, env)
		if args[0] == "thread" && down {
			return []byte("connect ECONNREFUSED"), errors.New("exit status 1")
		}
		return []byte(`{"threadId":"thr-new-1"}`), nil
	}
	wk.LaunchDesktopFn = func(_ context.Context, _ string, env []string) error {
		envs = append(envs, env)
		down = false
		return nil
	}
	id, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "m", LaunchIfDown: true})
	if err != nil || id != "thr-new-1" {
		t.Fatalf("StartSession = %q, %v", id, err)
	}
	if len(envs) != 4 { // project add, thread start, the desktop launch, thread start again
		t.Fatalf("%d processes, want 4", len(envs))
	}
	for i, env := range envs {
		joined := strings.Join(env, "\n")
		for _, bad := range []string{"OPSKIT_COCKPIT_", "BWS_ACCESS_TOKEN", "T3CODE_THREAD_ID", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID"} {
			if strings.Contains(joined, bad) {
				t.Errorf("process %d got %s:\n%s", i, bad, joined)
			}
		}
		if !strings.Contains(joined, "PATH=/usr/bin") {
			t.Errorf("process %d lost PATH", i)
		}
	}
}

// T3 takes provider and model only together; a plain-text answer is no thread
// id; a start cut off by its context has an unknown outcome.
func TestStartSessionRefusesOneOfProviderAndModelAndUnknownOutcomes(t *testing.T) {
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.GOOS = "linux"
	wk.LookPath = func(string) (string, error) { return "/usr/bin/t3", nil }
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	ran := 0
	wk.Runner = func(context.Context, string, []string, io.Reader, string) ([]byte, error) {
		ran++
		return []byte("Started"), nil
	}
	for _, req := range []harness.StartRequest{{Provider: "codex"}, {Model: "gpt-5"}} {
		req.WorkingDir, req.Message = t.TempDir(), "m"
		if _, err := wk.StartSession(context.Background(), req); err == nil || !strings.Contains(err.Error(), "go together") {
			t.Fatalf("%+v: %v", req, err)
		}
	}
	if ran != 0 {
		t.Fatalf("t3 ran %d times for a refused start", ran)
	}
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "m"}); !errors.Is(err, harness.ErrStartUnknown) {
		t.Fatalf("a plain-text answer: %v, want an unknown outcome", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	wk.Runner = func(context.Context, string, []string, io.Reader, string) ([]byte, error) {
		cancel()
		return nil, errors.New("signal: killed")
	}
	if _, err := wk.StartSession(ctx, harness.StartRequest{WorkingDir: t.TempDir(), Message: "m"}); !errors.Is(err, harness.ErrStartUnknown) {
		t.Fatalf("a start cut off: %v, want an unknown outcome", err)
	}
	tctx, tcancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer tcancel()
	wk.Runner = func(c context.Context, _ string, args []string, _ io.Reader, _ string) ([]byte, error) {
		if args[0] == "project" {
			return nil, nil
		}
		<-c.Done()
		return nil, errors.New("signal: killed")
	}
	if _, err := wk.StartSession(tctx, harness.StartRequest{WorkingDir: t.TempDir(), Message: "m"}); !errors.Is(err, harness.ErrStartUnknown) {
		t.Fatalf("a start past its timeout: %v, want an unknown outcome", err)
	}
	wk.Runner = func(context.Context, string, []string, io.Reader, string) ([]byte, error) {
		return []byte("error: bad flag"), errors.New("exit status 2")
	}
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "m"}); err == nil || errors.Is(err, harness.ErrStartUnknown) {
		t.Fatalf("a definite failure: %v, want it not marked unknown", err)
	}
}
