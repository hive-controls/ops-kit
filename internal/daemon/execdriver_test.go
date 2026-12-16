package daemon

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

func TestDefaultCLIWakeAdaptersSpecsAndOutputParsing(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	adapters := DefaultCLIWakeAdapters(workDir)

	for _, name := range []string{"claude", "codex", "opencode", "kimi", "grok"} {
		raw, ok := adapters[name]
		if !ok {
			t.Fatalf("missing default CLI wake adapter %q", name)
		}
		ad, ok := raw.(*ExecWakeAdapter)
		if !ok {
			t.Fatalf("adapter %q is %T, want *ExecWakeAdapter", name, raw)
		}

		var gotBin string
		var gotArgs []string
		var gotStdin string
		var gotDir string
		ad.LookPath = func(bin string) (string, error) { return "/usr/local/bin/" + bin, nil }
		ad.Runner = func(_ context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error) {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotDir = dir
			if stdin != nil {
				b, _ := io.ReadAll(stdin)
				gotStdin = string(b)
			}
			switch name {
			case "kimi":
				return []byte("{\"type\":\"init\",\"session_id\":\"sess-kimi-1\"}\n{\"type\":\"message\",\"content\":\"Kimi reply\"}\n"), nil
			case "codex":
				return []byte("Codex plain reply\n"), nil
			default:
				return []byte(`{"session_id":"sess-` + name + `-1","result":"Hello from ` + name + `"}`), nil
			}
		}

		if !ad.Available(context.Background()) {
			t.Fatalf("%s: expected Available=true", name)
		}

		res, err := ad.WakeRich(context.Background(), harness.WakePayload{
			Runtime:    name,
			ThreadID:   "thread-42",
			Message:    "Check build status",
			WorkingDir: workDir,
		})
		if err != nil {
			t.Fatalf("%s WakeRich error: %v", name, err)
		}
		if !res.OK || res.Status != "completed" {
			t.Fatalf("%s WakeRich unexpected status: %+v", name, res)
		}
		if gotBin != "/usr/local/bin/"+name {
			t.Fatalf("%s bin = %q", name, gotBin)
		}
		if gotDir != workDir {
			t.Fatalf("%s dir = %q, want %q", name, gotDir, workDir)
		}

		switch name {
		case "claude":
			if gotStdin != "Check build status" || !containsSeq(gotArgs, "--resume", "thread-42") {
				t.Fatalf("claude unexpected args=%v stdin=%q", gotArgs, gotStdin)
			}
			if res.ThreadID != "sess-claude-1" || res.Said != "Hello from claude" {
				t.Fatalf("claude unexpected result: %+v", res)
			}
		case "codex":
			if gotStdin != "Check build status" || !containsSeq(gotArgs, "exec", "resume") || !containsSeq(gotArgs, "thread-42", "-") {
				t.Fatalf("codex unexpected args=%v stdin=%q", gotArgs, gotStdin)
			}
			if res.ThreadID != "thread-42" || res.Said != "Codex plain reply" {
				t.Fatalf("codex unexpected result: %+v", res)
			}
		case "opencode":
			if !containsSeq(gotArgs, "--session", "thread-42") || !containsSeq(gotArgs, "--", "Check build status") {
				t.Fatalf("opencode unexpected args=%v", gotArgs)
			}
		case "kimi":
			if !containsSeq(gotArgs, "--session", "thread-42") || !containsSeq(gotArgs, "-p", "Check build status") {
				t.Fatalf("kimi unexpected args=%v", gotArgs)
			}
			if res.ThreadID != "sess-kimi-1" || res.Said != "Kimi reply" {
				t.Fatalf("kimi unexpected JSONL parse: %+v", res)
			}
		case "grok":
			if !containsSeq(gotArgs, "--resume", "thread-42") || !containsSeq(gotArgs, "-p", "Check build status") {
				t.Fatalf("grok unexpected args=%v", gotArgs)
			}
		}

		// Flag injection in ThreadID must be rejected uniformly.
		if _, err := ad.WakeRich(context.Background(), harness.WakePayload{
			Runtime:  name,
			ThreadID: "--evil-flag",
			Message:  "hi",
		}); err == nil || !strings.Contains(err.Error(), "thread_id") {
			t.Fatalf("%s: expected thread_id validation error, got %v", name, err)
		}
	}
}

func containsSeq(slice []string, a, b string) bool {
	for i := 0; i+1 < len(slice); i++ {
		if slice[i] == a && slice[i+1] == b {
			return true
		}
	}
	return false
}

func TestSanitizeClaimLabel(t *testing.T) {
	if got := sanitizeClaimLabel("", "mac"); got != "mac" {
		t.Fatalf("empty label fallback = %q, want mac", got)
	}
	if got := sanitizeClaimLabel("", "user@host:22+dev"); got != "user-host-22-dev" {
		t.Fatalf("sanitized machine_id = %q, want user-host-22-dev", got)
	}
	if got := sanitizeClaimLabel("", ""); got != "opskit-host" {
		t.Fatalf("both empty = %q, want opskit-host", got)
	}
	if got := sanitizeClaimLabel(strings.Repeat("a", 50), "mac"); len(got) != 40 {
		t.Fatalf("long label len = %d, want 40", len(got))
	}
}
