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
// credentials. What is listed and looked up is recorded, so the test reads what the code did, not how long it took.
func TestGlobNeverListsTheNetwork(t *testing.T) {
	var listed []string
	was := listGlob
	listGlob = func(pattern string) ([]string, error) {
		listed = append(listed, pattern)
		return was(pattern)
	}
	t.Cleanup(func() { listGlob = was })
	looked := recordLookups(t)
	host := "h" + strconv.FormatInt(time.Now().UnixNano(), 36)
	dir := t.TempDir()
	s := newScan(formats.PolicyConfig{}, map[string]bool{}, dir)
	for _, w := range []string{`\\` + host + `\share\*.txt`, "//" + host + "/share/*.txt", `\\` + host + `\s*`} {
		if got := s.expand(".", w); len(got) != 1 || got[0] != w || len(listed) != 0 {
			t.Errorf("%s: %q, listed %q", w, got, listed)
		}
	}
	if all := looked(); lookedAt(all, host) {
		t.Errorf("the resolver looked up a glob on the network: %q", all)
	}
	// A local glob is listed: the checks above see a listing.
	if s.expand(dir, "*.txt"); len(listed) != 1 {
		t.Errorf("a local glob was not listed (%q): the check above sees nothing", listed)
	}
}

// TestBraceExpansionStopsAtItsWork: a word full of braces and commas (JSON text, or many groups) is expanded within
// braceWork characters scanned and 64 names, however many alternatives its groups multiply to: counted, not timed.
func TestBraceExpansionStopsAtItsWork(t *testing.T) {
	json := "[" + strings.Repeat(`{"id": 1, "tags": ["x", "y"]},`, 22) + "{}]"
	for _, w := range []string{json, strings.Repeat("{a,b}", 40), strings.Repeat("{a,b,{c,d}}", 30)} {
		work := braceWork
		out := expandBracesWork(w, 64, &work)
		// The last step that finds the work spent is charged too: one word's length past the bound at most.
		if spent := braceWork - work; len(out) == 0 || len(out) > 64 || spent > braceWork+len(w)+1 {
			t.Errorf("%.30s: %d names, scanned %d characters, want 1 to 64 names within %d", w, len(out), spent, braceWork+len(w)+1)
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
