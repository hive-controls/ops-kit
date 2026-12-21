//go:build unix

package approvals

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// K11 for the token, where a folder can refuse a new file (POSIX permissions): the error the daemon logs for a
// token that cannot be written names no path.
func TestTokenWriteErrorNamesNoPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not bind root")
	}
	over := filepath.Join(t.TempDir(), ".opskit")
	if err := os.MkdirAll(over, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(over, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(over, 0o700) })
	r := newRequestFor(t, armedInput())
	err := WriteRemoteToken(over, r, testNow.Add(time.Minute), testNow)
	if err == nil {
		t.Fatal("a token was written into a folder that refuses new files")
	}
	if strings.Contains(err.Error(), filepath.Dir(over)) {
		t.Fatalf("the token write error names a path: %v", err)
	}
}
