package policy

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// fill makes n empty files named format(i) in dir.
func fill(t *testing.T, dir, format string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf(format, i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A removal of two full glob listings in one call is judged in full: a glob word whose whole listing is judged as
// writes is not counted again as a guard-named read. Three full listings pass the cap and are refused.
func TestTwoFullListingsAreJudged(t *testing.T) {
	was := addedTimeout
	addedTimeout = time.Hour // counted, not timed
	t.Cleanup(func() { addedTimeout = was })
	root := t.TempDir()
	repo, data := filepath.Join(root, "repo"), filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(data, ApprovalsDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	fill(t, filepath.Join(repo, "a"), "f%04d", 4096)
	fill(t, filepath.Join(repo, "b"), "f%04d", 4095)
	fill(t, filepath.Join(repo, "c"), "f%04d", 4096)
	fill(t, filepath.Join(repo, "build"), "f%d", 10)
	for _, c := range []struct {
		name    string
		d       Dialect
		cmd     string
		refused bool
	}{
		{"4,096 + 4,095", DialectBash, "rm -rf a/* b/*", false},
		{"4,096 + 4,096", DialectBash, "rm -rf a/* c/*", false},
		{"Remove-Item", DialectPowerShell, `Remove-Item -Recurse -Force a\*, build\*`, false},
		{"three", DialectBash, "rm -rf a/*; rm -rf b/*; rm -rf c/*", true},
		{"three in one", DialectBash, "rm -rf a/* b/* c/*", true},
	} {
		s := addedScan(c.d, c.cmd, repo, data)
		if got := refusedBy(s, ruleAnalysisBudget); got != c.refused {
			t.Errorf("%s: analysis-budget refusal %v, want %v (judged %d paths)", c.name, got, c.refused, s.x.paths)
		}
	}
}

// addedPhaseScan is a scan in the added phase, as runAdded starts it, for one call's judgements.
func addedPhaseScan(repo, data string) *scan {
	s := newScan(formats.PolicyConfig{}, effectiveDisabledRules(nil), repo)
	s.dataDir = data
	x := s.phase()
	x.canons, x.memo, x.deadline = map[string]*paths.Canonicalizer{}, paths.NewMemo(), time.Now().Add(time.Hour)
	x.judged, x.ovFolder = map[judgedKey]judgedResult{}, map[string][]string{}
	s.extra = true
	return s
}

// inFull drops a glob word only when every name it lists is among the writes, from a listing that was not cut: a
// removal's glob is dropped (each listed name is judged as a write), a copy's source glob is kept (cp only reads
// it), and a removal's glob whose listing stopped at 4,096 names is kept, so a guard file past the cut is still found
// by reading the word.
func TestInFullDropsOnlyAGlobListedAndWrittenInFull(t *testing.T) {
	repo, data := linkedGuardEnv(t)
	check := func(name, norm string, args []string, kept bool) {
		t.Helper()
		s := addedPhaseScan(repo, data)
		ws := s.writes(norm, args, repo)
		got := s.inFull(repo, ws, []string{"lnk/*"})
		if (len(got) == 1) != kept {
			t.Errorf("%s: reads after inFull %q, want the glob word kept %v", name, got, kept)
		}
	}
	check("rm", "rm", []string{"-rf", "lnk/*"}, false)
	check("cp", "cp", []string{"-r", "lnk/*", "build"}, true)
	fill(t, data, "a%04d", 4100) // 4,100 names that sort before the guard files: the listing stops before them
	check("rm of a cut listing", "rm", []string{"-rf", "lnk/*"}, true)
}

// A glob that can list a guard file is still refused, whoever finds it: a listed guard file judged as a write of the
// name (rm), a copy's source glob read (cp), and a listing cut at 4,096 names, past which the guard files lie.
func TestAGlobThatCanListAGuardFileIsStillJudged(t *testing.T) {
	was := addedTimeout
	addedTimeout = time.Hour
	t.Cleanup(func() { addedTimeout = was })
	repo, data := linkedGuardEnv(t)
	pre := names(200, "t%d")
	for _, c := range []struct{ name, cmd, verb string }{
		{"listed", "rm -rf " + pre + " lnk/*", "writes"},
		{"a copy's source", "cp -r " + pre + " lnk/* " + "out", "reads"},
	} {
		s := addedScan(DialectBash, c.cmd, repo, data)
		if r := reasonOf(s, ruleOverrideTamper); !strings.Contains(r, c.verb) || refusedBy(s, ruleAnalysisBudget) {
			t.Errorf("%s: want override-tamper (%s), got %q (findings %v)", c.name, c.verb, r, s.findings)
		}
	}
	// 4,100 names that sort before the guard files: the listing stops before them.
	fill(t, data, "a%04d", 4100)
	s := addedScan(DialectBash, "rm -rf "+pre+" lnk/*", repo, data)
	if r := reasonOf(s, ruleOverrideTamper); !strings.Contains(r, "reads") || refusedBy(s, ruleAnalysisBudget) {
		t.Errorf("cut listing: want override-tamper (reads), got %q (findings %v)", r, s.findings)
	}
}

// Copy-Item and Move-Item -Destination on the network is never looked at (S6): the hook does not stat a network
// path. A local destination is.
func TestDestinationOnTheNetworkIsNotLookedAt(t *testing.T) {
	var seen []string
	was := statDir
	statDir = func(p string) (fs.FileInfo, error) {
		seen = append(seen, filepath.ToSlash(p))
		return was(p)
	}
	t.Cleanup(func() { statDir = was })
	repo, data := linkedGuardEnv(t)
	host := "h" + strconv.FormatInt(time.Now().UnixNano(), 36)
	dests := []string{"//" + host + "/share/y"}
	if runtime.GOOS == "windows" {
		dests = append(dests, `\\`+host+`\share\y`)
	}
	for _, d := range dests {
		for _, cmd := range []string{"Move-Item x -Destination ", "Copy-Item x -Destination "} {
			seen = nil
			start := time.Now()
			addedScan(DialectPowerShell, cmd+d, repo, data)
			for _, p := range seen {
				if strings.HasPrefix(p, "//") {
					t.Errorf("%s%s: looked at %s", cmd, d, p)
				}
			}
			if el := time.Since(start); el > 500*time.Millisecond {
				t.Errorf("%s%s took %v", cmd, d, el)
			}
		}
	}
	seen = nil
	addedScan(DialectPowerShell, "Move-Item x -Destination build", repo, data)
	if len(seen) == 0 {
		t.Errorf("a local -Destination was not looked at: the check above sees nothing")
	}
}
