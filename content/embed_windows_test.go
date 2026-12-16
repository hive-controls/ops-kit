//go:build windows

package content_test

import "testing"

func createTestFIFO(t *testing.T, _ string) bool {
	t.Helper()
	return false
}
