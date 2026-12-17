package policy

import (
	"strconv"
	"strings"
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

// TestGuardNameOfIsStable: a glob that matches files of both kinds names both, whatever the map's order.
func TestGuardNameOfIsStable(t *testing.T) {
	for i := 0; i < 50; i++ {
		for glob, want := range map[string]string{"*": "trust ledger or daemon token", "daemon.*": "daemon token", "trusted-*.json": "trust ledger"} {
			if got, ok := guardNameOf(glob); !ok || got != want {
				t.Fatalf("%s: got %q, want %q", glob, got, want)
			}
		}
	}
}

// TestPipelineReadOnce: pipe-to-shell reads each stage of a pipeline once, however long the pipeline is; reading the
// left side again at every | costs the square of its length (seconds for a 30 KB text).
func TestPipelineReadOnce(t *testing.T) {
	for _, n := range []int{10, 2000} {
		s := newScan(formats.PolicyConfig{}, map[string]bool{}, t.TempDir())
		s.evalShell(strings.Repeat("sh | ", n)+"sh", map[string]string{}, 0, t.TempDir())
		if s.pipeStages != n+1 {
			t.Errorf("%d stages: read %d", n+1, s.pipeStages)
		}
	}
}
