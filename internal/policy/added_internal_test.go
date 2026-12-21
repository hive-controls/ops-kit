package policy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// addedScan reads one call as Decide does and returns its scan, for what the added phase did.
func addedScan(d Dialect, cmd, cwd, data string) *scan {
	s := newScan(formats.PolicyConfig{}, effectiveDisabledRules(nil), cwd)
	s.dataDir = data
	s.evalText(d, cmd, cwd)
	s.runAdded()
	return s
}

func refusedBy(s *scan, rule string) bool {
	for _, f := range s.findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

// The added phase judges each path once per call (the judged memo) and at most addedMaxPaths paths: counted, not
// timed (the deadline is lifted here). A glob written a hundred times is judged once per name it lists; a call that
// would need more than the cap is refused, never left half judged and allowed.
func TestAddedPhaseJudgesEachPathOnceAndAtMostTheCap(t *testing.T) {
	was := addedTimeout
	addedTimeout = time.Hour
	t.Cleanup(func() { addedTimeout = was })
	root := t.TempDir()
	repo, data := filepath.Join(root, "repo"), filepath.Join(root, "data")
	for _, d := range []string{filepath.Join(repo, "many"), filepath.Join(repo, "build"), filepath.Join(data, ApprovalsDirName)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const n = 512
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(repo, "many", fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	over := make([]string, addedMaxPaths+808)
	for i := range over {
		over[i] = fmt.Sprintf("t%d", i)
	}
	globs := strings.Repeat("many/* ", 100)
	psCount := n + 1
	if runtime.GOOS != "windows" {
		psCount = n + 2
	}
	for _, c := range []struct {
		name    string
		d       Dialect
		cmd     string
		paths   int // judged paths
		refused bool
	}{
		// Each name a glob lists is judged once, whatever the repeats; and the word many/* once, as a read (a glob
		// can list a guard file's name).
		{"find", DialectBash, "find " + globs + "-delete", n + 1, false},
		{"rm", DialectBash, "rm -rf " + globs, n + 1, false},
		// The same glob in two commands of one call: the second is judged from the memo.
		{"rm twice", DialectBash, "rm -rf many/*; rm -rf many/*", n + 1, false},
		// Distinct plain names past the cap in a removal: refused before its writes are listed.
		{"rm of many words", DialectBash, "rm -f " + strings.Join(over, " ") + " " + strings.Join(over, " "), 0, true},
		// On Linux and macOS "many\*" as written lists nothing (one name), and its second reading lists the n names,
		// each judged as removed only: a command that only removes makes none of them (psCount).
		{"Remove-Item", DialectPowerShell, "Remove-Item -Recurse -Force " + strings.Repeat(`many\*, `, 99) + `many\*`, psCount, false},
		// mklink: the link "a", and each listed name, linked (an absolute name: only as written).
		{"mklink", DialectBash, "mklink /J a " + globs, n + 2, false},
		// ln -s into build: each new name build/<name>, and each listed name, linked.
		{"ln -s", DialectBash, "ln -s " + globs + "build", 2*n + 1, false},
		// More distinct writes than the cap: refused before any is judged.
		{"over the cap", DialectBash, "touch " + strings.Join(over, " "), 0, true},
		// The cap is the call's: a second command whose new paths pass what the first left is refused before it is
		// judged, after the first was judged in full.
		{"over the cap in two", DialectBash, "touch " + strings.Join(over[:5000], " ") + "; touch " + strings.Join(over[5000:], " "), 5000, true},
	} {
		s := addedScan(c.d, c.cmd, repo, data)
		if s.x == nil {
			t.Fatalf("%s: the added phase did not run", c.name)
		}
		if s.x.paths != c.paths || s.x.paths > addedMaxPaths {
			t.Errorf("%s: judged %d paths, want %d (at most %d)", c.name, s.x.paths, c.paths, addedMaxPaths)
		}
		if got := refusedBy(s, ruleAnalysisBudget); got != c.refused {
			t.Errorf("%s: analysis-budget refusal %v, want %v (findings %v)", c.name, got, c.refused, s.findings)
		}
	}
}

// Past the added resolver's limits the overrides folder is still known by its text: "~/.opskit" is the folder
// itself (X12). Here the added resolver can look nothing up, and the home folder is reached through a link, so its
// as-written form differs from its resolved one: only the text check finds it.
func TestOverridesFolderTextPastTheResolverLimits(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, hl := filepath.Join(root, "home"), filepath.Join(root, "hl")
	if err := os.MkdirAll(filepath.Join(home, ".opskit"), 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", hl, home).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v: %s", err, out)
		}
	} else if err := os.Symlink(home, hl); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", hl)
	t.Setenv("USERPROFILE", hl)
	s := newScan(formats.PolicyConfig{}, map[string]bool{}, root)
	s.extra = true
	s.x = &addedPhase{
		mainRes: map[string]string{}, globs: map[string][]string{}, memo: paths.NewMemo(), judged: map[judgedKey]judgedResult{},
		deadline: time.Now().Add(-time.Second), // spent: no lookup finishes
		ovFolder: map[string][]string{root: {foldPath(filepath.ToSlash(filepath.Join(home, ".opskit")))}},
	}
	s.x.canons = map[string]*paths.Canonicalizer{root: paths.NewCanonicalizer(paths.Options{Cwd: root, Home: hl, Deadline: s.x.deadline, Memo: s.x.memo})}
	for _, p := range []string{"~/.opskit", "$HOME/.opskit", `~\.opskit`} {
		if what, ok := s.judgeWriteAs(root, written{path: p}); !ok || what != "override token folder" {
			t.Errorf("%q past the resolver's limits: want the override token folder, got %q %v", p, what, ok)
		}
	}
}

// The second reading of a PowerShell word is charged to the analysis budget before it is judged, and once the budget
// is spent a word has its first reading only: the second reading never runs past the budget.
func TestSecondReadingIsChargedFirst(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a backslash has one reading on Windows")
	}
	s := newScan(formats.PolicyConfig{}, effectiveDisabledRules(nil), t.TempDir())
	s.extra, s.psSpell = true, true
	if got := s.pathReadings(`a\b`); len(got) != 2 {
		t.Fatalf("pathReadings before the budget is spent: got %q, want two readings", got)
	}
	s.work = psBudget - psCostWord/2
	if s.chargeReadings([]string{`a\b`, "c"}) {
		t.Fatal("chargeReadings past the budget: got true, want false")
	}
	if !s.overBudget || !refusedBy(s, ruleAnalysisBudget) {
		t.Fatal("chargeReadings past the budget: want the analysis-budget refusal")
	}
	if got := s.pathReadings(`a\b`); len(got) != 1 {
		t.Fatalf("pathReadings once the budget is spent: got %q, want the first reading only", got)
	}
}
