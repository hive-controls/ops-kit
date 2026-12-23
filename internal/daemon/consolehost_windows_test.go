//go:build windows

package daemon

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const consoleHostHelperEnv = "OPSKIT_TEST_CONSOLE_HOST_HELPER_DIR"

// TestFollowConsoleHostEndsWhenHostIsKilled starts this test binary the way the
// login task starts the daemon (conhost.exe --headless <binary> ...), then kills
// the console host as `schtasks /End` does. The helper's context must end, so a
// stopped task never leaves a daemon running.
func TestFollowConsoleHostEndsWhenHostIsKilled(t *testing.T) {
	if os.Getenv(consoleHostHelperEnv) != "" {
		t.Skip("helper process")
	}
	conhost := filepath.Join(os.Getenv("SystemRoot"), "System32", "conhost.exe")
	if _, err := os.Stat(conhost); err != nil {
		t.Skipf("no console host: %v", err)
	}
	dir := t.TempDir()
	host := exec.Command(conhost, "--headless", os.Args[0], "-test.run=^TestFollowConsoleHostHelper$", "-test.count=1")
	host.Env = append(os.Environ(), consoleHostHelperEnv+"="+dir)
	// Given a standard input that ends at once (the null device, the default),
	// the headless console host exits before starting the helper. Task
	// Scheduler gives it none; an open pipe that stays empty behaves the same.
	stdin, keepOpen, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = keepOpen.Close(); _ = stdin.Close() }()
	host.Stdin = stdin
	host.Stdout = io.Discard
	if err := host.Start(); err != nil {
		t.Fatalf("start console host: %v", err)
	}
	defer func() { _ = host.Process.Kill(); _, _ = host.Process.Wait() }()

	readyPath := filepath.Join(dir, "ready")
	raw := waitForFile(t, readyPath, hangGuard)
	helperPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("helper pid %q: %v", raw, err)
	}
	defer func() {
		if p, err := os.FindProcess(helperPID); err == nil {
			_ = p.Kill()
		}
	}()

	if err := host.Process.Kill(); err != nil {
		t.Fatalf("kill console host: %v", err)
	}
	_, _ = host.Process.Wait()
	waitForFile(t, filepath.Join(dir, "done"), hangGuard)
}

// TestFollowConsoleHostHelper runs only inside the console host started above.
func TestFollowConsoleHostHelper(t *testing.T) {
	dir := os.Getenv(consoleHostHelperEnv)
	if dir == "" {
		t.Skip("run by TestFollowConsoleHostEndsWhenHostIsKilled")
	}
	ctx, cancel := FollowConsoleHost(context.Background())
	defer cancel()
	if err := publishFile(filepath.Join(dir, "ready"), []byte(strconv.Itoa(os.Getpid()))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		_ = os.WriteFile(filepath.Join(dir, "done"), nil, 0o600)
	case <-time.After(hangGuard):
		t.Fatalf("the context hung: it did not end in %s after the console host exited", hangGuard)
	}
}

// publishFile makes p appear with all of data at once: it writes a file beside p and renames it to p. The test reads p
// as soon as it exists, and os.WriteFile creates the file before it writes to it, so a read between the two would see
// it empty.
func publishFile(p string, data []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// TestFollowConsoleHostWithoutHost checks that a daemon not started by the
// console host (for example `opskit daemon run` in a terminal) runs on.
func TestFollowConsoleHostWithoutHost(t *testing.T) {
	if os.Getenv(consoleHostHelperEnv) != "" {
		t.Skip("helper process")
	}
	ctx, cancel := FollowConsoleHost(context.Background())
	select {
	case <-ctx.Done():
		t.Fatal("context ended although the parent is not the console host")
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	if ctx.Err() == nil {
		t.Fatal("cancel did not end the context")
	}
}

func waitForFile(t *testing.T, p string, limit time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		raw, err := os.ReadFile(p)
		if err == nil {
			return raw
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared in %s: the helper that writes it hung", filepath.Base(p), limit)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
