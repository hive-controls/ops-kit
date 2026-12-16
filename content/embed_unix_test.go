//go:build !windows

package content_test

import (
	"syscall"
	"testing"
)

func createTestFIFO(t *testing.T, p string) bool {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
		return false
	}
	return true
}
