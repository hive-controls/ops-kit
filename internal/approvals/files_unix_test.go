//go:build unix

package approvals

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of the trust file, a request file or the audit log is refused at once; nothing blocks on it.
// (Not run on Windows, which has no FIFO in a folder.) It never skips: CI runs go test without -v, so a passing
// package on Linux and macOS is the proof that this test ran.
func TestApprovalsFilesRefuseAFIFO(t *testing.T) {
	within := func(name string, f func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: reading a FIFO blocked", name)
		}
	}
	dir := t.TempDir()
	if err := syscall.Mkfifo(TrustPath(dir), 0o600); err != nil {
		t.Fatal("cannot make a FIFO here:", err)
	}
	within("trust file", func() error { _, err := LoadTrust(dir); return err })

	dir = t.TempDir()
	r := newTestRequest(t, dir)
	if err := syscall.Mkfifo(filepath.Join(RequestsDir(dir), r.RequestID+".json"), 0o600); err != nil {
		if err := ensureDir(dir, RequestsDir(dir)); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(RequestsDir(dir), r.RequestID+".json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	within("request file", func() error { _, err := LoadRecord(dir, r.RequestID); return err })

	dir = t.TempDir()
	if err := ensureDir(dir, Dir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(AuditPath(dir), 0o600); err != nil {
		t.Fatal(err)
	}
	within("audit log", func() error { return appendAudit(dir, AuditEvent{At: "2026-01-01T00:00:00Z", Event: "dropped"}) })
}
