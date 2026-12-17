package t3_test

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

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
