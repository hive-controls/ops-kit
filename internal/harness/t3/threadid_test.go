package t3_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
)

// childID is the shape of a thread T3 starts for a delegated task (129 bytes).
const childID = "thread:delegated-task:command%3Amcp%3A0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0%3Adelegate-task%3A1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"

// A delegated child's id is wakeable: percent only as %XX, no leading dash,
// at most 256 bytes.
func TestValidThreadIDTakesADelegatedChild(t *testing.T) {
	for _, ok := range []string{childID, "thr-1", "mcp:9e8d7c6b-5a49-4382-9170-6f5e4d3c2b1a", "a" + strings.Repeat("%3A", 85)} {
		if got, err := t3.ValidThreadID(" " + ok + " "); err != nil || got != ok {
			t.Errorf("ValidThreadID(%q) = %q, %v; want it taken", ok, got, err)
		}
	}
	for _, bad := range []string{"", "-x", "%3Aa", "a%", "a%3", "a%zz", "a%%41", "a b", "a;b", "a/b", "a..b", "a&b", "a" + strings.Repeat("b", 256)} {
		if _, err := t3.ValidThreadID(bad); err == nil {
			t.Errorf("ValidThreadID(%q) took it, want it refused", bad)
		}
	}
}

// On Windows the child's id reaches T3's own exe as one argument, as it is:
// the .cmd launcher is read, never run, so cmd.exe cannot expand %...%.
func TestWakeOfAChildOnWindowsSkipsCmdExe(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".t3", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "t3.cmd"), []byte("@echo off\r\n\"C:\\T3\\T3 Code.exe\" \"C:\\T3\\cli.js\" %*\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wk := t3.NewWakeAdapter(home)
	wk.GOOS = "windows"
	wk.LookPath = func(string) (string, error) { return "", errors.New("not on path") }
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	var bin string
	var args []string
	wk.EnvRunner = func(_ context.Context, b string, a []string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		bin, args = b, a
		return []byte(`{"status":"completed","threadId":"` + childID + `"}`), nil
	}
	if _, err := wk.WakeRich(context.Background(), harness.WakePayload{ThreadID: childID, Message: "hi"}); err != nil {
		t.Fatal(err)
	}
	if bin != `C:\T3\T3 Code.exe` || !slices.Contains(args, childID) {
		t.Fatalf("ran %q %q, want T3's exe with the id %q as one argument", bin, args, childID)
	}
}

// A .bat launcher would run through cmd.exe: it is refused, and nothing runs.
func TestBatLauncherIsRefused(t *testing.T) {
	wk := t3.NewWakeAdapter(t.TempDir())
	wk.GOOS = "windows"
	wk.LookPath = func(string) (string, error) { return `C:\tools\t3.bat`, nil }
	wk.LookupEnv = func(string) (string, bool) { return "", false }
	wk.EnvRunner = func(_ context.Context, b string, _ []string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		t.Fatalf("ran %q", b)
		return nil, nil
	}
	_, err := wk.WakeRich(context.Background(), harness.WakePayload{ThreadID: childID, Message: "hi"})
	if err == nil || !strings.Contains(err.Error(), "cmd.exe") {
		t.Fatalf("err = %v, want a refusal that names cmd.exe", err)
	}
	if _, err := wk.StartSession(context.Background(), harness.StartRequest{WorkingDir: t.TempDir(), Message: "hi"}); err == nil || !strings.Contains(err.Error(), "cmd.exe") {
		t.Fatalf("start err = %v, want a refusal that names cmd.exe", err)
	}
}

// On a real Windows machine, with the real runner: a launcher .cmd whose exe
// is this test binary gets the child's id unchanged, although the environment
// holds a variable cmd.exe puts in place of %3Amcp%.
func TestWakeOfAChildOnRealWindowsArrivesUnchanged(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	dir := filepath.Join(home, ".t3", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := "@echo off\r\n\"" + self + "\" \"-test.run=^TestHelperEchoArgs$\" %*\r\n"
	cmdPath := filepath.Join(dir, "t3.cmd")
	if err := os.WriteFile(cmdPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "args.json")
	wk := t3.NewWakeAdapter(home)
	wk.LookPath = func(string) (string, error) { return "", errors.New("not on path") }
	wk.Environ = func() []string {
		return append(os.Environ(), "OPSKIT_T3_ECHO_ARGS="+out, "3Amcp=EXPANDED")
	}
	if err := wk.Wake(context.Background(), harness.WakePayload{ThreadID: childID, Message: "hi"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, childID) {
		t.Fatalf("the exe got %q, want the id %q unchanged", got, childID)
	}
	// The control: the same launcher run through cmd.exe changes the id.
	c := exec.Command(cmdPath, "thread", "send", childID, "-")
	c.Env = wk.Environ()
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("control: %v: %s", err, b)
	}
	if raw, err = os.ReadFile(out); err != nil || json.Unmarshal(raw, &got) != nil || slices.Contains(got, childID) {
		t.Fatalf("control: cmd.exe passed %q (%v); the test cannot tell the two paths apart", got, err)
	}
}

// TestHelperEchoArgs is the T3 CLI of the test above: it writes its arguments.
func TestHelperEchoArgs(t *testing.T) {
	out := os.Getenv("OPSKIT_T3_ECHO_ARGS")
	if out == "" {
		t.Skip("helper process only")
	}
	raw, _ := json.Marshal(os.Args[1:])
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
