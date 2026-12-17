package policy

import (
	"strconv"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
)

// TestGlobNeverListsTheNetwork: a glob under a UNC or //host path is kept as written, never listed: listing it
// would make the hook wait on another host (seconds on Windows, for a name that does not resolve) and send it
// credentials. The host name is new on each run, so no cached answer hides the wait.
func TestGlobNeverListsTheNetwork(t *testing.T) {
	host := "h" + strconv.FormatInt(time.Now().UnixNano(), 36)
	s := newScan(formats.PolicyConfig{}, map[string]bool{}, t.TempDir())
	for _, w := range []string{`\\` + host + `\share\*.txt`, "//" + host + "/share/*.txt", `\\` + host + `\s*`} {
		start := time.Now()
		got := s.expand(".", w)
		if d := time.Since(start); len(got) != 1 || got[0] != w || d > 500*time.Millisecond {
			t.Errorf("%s: %q after %v", w, got, d)
		}
	}
}
