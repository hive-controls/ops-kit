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

// testAnalysisTimeout is the analysis budget's time limit of this package's tests about decisions: counted, not
// timed, so a call is read the same on a fast machine, a slow one and under the race detector. No test run lasts an
// hour (go test stops a binary after 10 minutes unless told otherwise). The limit's own refusal has its own tests
// (TestDeadlineRefusalHasItsOwnReason, TestMainResolverHasTheDecisionsTimeLimit).
const testAnalysisTimeout = time.Hour

// addedScan reads one call as Decide does and returns its scan, for what the added phase did, with the time limit no
// test reaches.
func addedScan(d Dialect, cmd, cwd, data string) *scan {
	return addedScanWithin(testAnalysisTimeout, d, cmd, cwd, data)
}

// addedScanWithin is addedScan with the analysis budget's time limit given (Request.AnalysisTimeout).
func addedScanWithin(timeout time.Duration, d Dialect, cmd, cwd, data string) *scan {
	s := newScan(formats.PolicyConfig{}, effectiveDisabledRules(nil), cwd)
	s.dataDir, s.timeout = data, timeout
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
	if testing.Short() {
		t.Skip("slow, left to make check and CI: the added phase judges each path once and at most the path cap")
	}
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
	psCount := n
	if runtime.GOOS != "windows" {
		psCount = n + 1
	}
	for _, c := range []struct {
		name    string
		d       Dialect
		cmd     string
		paths   int // judged paths
		refused bool
	}{
		// Each name a glob lists is judged once, whatever the repeats. The word many/* is not judged again as a read:
		// each name it lists is judged as a write (inFull).
		{"find", DialectBash, "find " + globs + "-delete", n, false},
		{"rm", DialectBash, "rm -rf " + globs, n, false},
		// The same glob in two commands of one call: the second is judged from the memo.
		{"rm twice", DialectBash, "rm -rf many/*; rm -rf many/*", n, false},
		// cp only reads its sources: the word many/* is judged as a read, besides the n names copied into build.
		{"cp", DialectBash, "cp -r " + globs + "build", n + 1, false},
		// Distinct plain names past the cap in a removal: refused before its writes are listed.
		{"rm of many words", DialectBash, "rm -f " + strings.Join(over, " ") + " " + strings.Join(over, " "), 0, true},
		// On Linux and macOS "many\*" as written lists nothing (one name, removed), and its second reading lists the n
		// names, each judged as removed only: a command that only removes makes none of them (psCount).
		{"Remove-Item", DialectPowerShell, "Remove-Item -Recurse -Force " + strings.Repeat(`many\*, `, 99) + `many\*`, psCount, false},
		// mklink: the link "a", and each listed name, linked (an absolute name: only as written).
		{"mklink", DialectBash, "mklink /J a " + globs, n + 1, false},
		// ln -s into build: each new name build/<name>, and each listed name, linked.
		{"ln -s", DialectBash, "ln -s " + globs + "build", 2 * n, false},
		// More distinct writes than the cap: refused before any is judged.
		{"over the cap", DialectBash, "touch " + strings.Join(over, " "), 0, true},
		// The cap is the call's: a second command whose new paths pass what the first left is refused before it is
		// judged, after the first was judged in full.
		{"over the cap in two", DialectBash, "touch " + strings.Join(over[:5000], " ") + "; touch " + strings.Join(over[5000:], " "), 5000, true},
	} {
		// The calls are independent (each its own scan; the folders are only read), so they are read side by side.
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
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
		})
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

// linkedGuardEnv makes a repository whose folder lnk is a link to the data directory, which holds the trust ledger
// and the daemon token.
func linkedGuardEnv(t *testing.T) (repo, data string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, data = filepath.Join(root, "repo"), filepath.Join(root, "data")
	for _, d := range []string{repo, filepath.Join(data, ApprovalsDirName)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"trusted-hooks.json", "daemon.token"} {
		if err := os.WriteFile(filepath.Join(data, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lnk := filepath.Join(repo, "lnk")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", lnk, data).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v: %s", err, out)
		}
	} else if err := os.Symlink(data, lnk); err != nil {
		t.Fatal(err)
	}
	return repo, data
}

// names are n words that spend main's resolver budget before the guarded path: main cannot follow the link.
func names(n int, format string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return strings.Join(out, " ")
}

func reasonOf(s *scan, rule string) string {
	for _, f := range s.findings {
		if f.RuleID == rule {
			return f.Reason
		}
	}
	return ""
}

// A path main could not finish, which the added resolver cannot finish either (its lookup cap lowered here), refuses
// the call: a write through a link to the trust ledger after many names (B3), and a guard-named read of the daemon
// token through the same link after many guard-named reads (B15). The reason is the count refusal's.
func TestUnfinishedReResolutionRefusesTheCall(t *testing.T) {
	repo, data := linkedGuardEnv(t)
	was := addedMaxLookups
	addedMaxLookups = 1
	t.Cleanup(func() { addedMaxLookups = was })
	for _, c := range []struct{ name, cmd string }{
		{"write", "touch " + names(200, "t%d") + " && echo x > lnk/trusted-hooks.json"},
		{"guard-named read", "cat " + names(200, "a%d/daemon.token") + " lnk/daemon.token"},
	} {
		s := addedScan(DialectBash, c.cmd, repo, data)
		if got := reasonOf(s, ruleAnalysisBudget); got != analysisBudgetReason {
			t.Errorf("%s: want the analysis-budget refusal with the count reason, got %q (findings %v)", c.name, got, s.findings)
		}
	}
}

// A refusal the added phase's deadline causes has its own reason: the call took too long to read in full.
func TestDeadlineRefusalHasItsOwnReason(t *testing.T) {
	repo, data := linkedGuardEnv(t)
	s := addedScanWithin(-time.Second, DialectBash, "touch "+names(200, "t%d")+" && echo x > lnk/trusted-hooks.json", repo, data) // spent before the call is read
	if got := reasonOf(s, ruleAnalysisBudget); got != analysisTimeReason {
		t.Errorf("want the analysis-budget refusal with the time reason, got %q (findings %v)", got, s.findings)
	}
}

// The analysis budget has one time limit per decision, Request.AnalysisTimeout: main's resolver of each working
// folder has it as the added phase does, and a request that sets none has the production limit of 1 second. So a
// test can lift it (its outcome then does not depend on the machine's speed) or spend it (the refusal itself), and
// no caller that leaves it unset gets anything but the production limit.
func TestMainResolverHasTheDecisionsTimeLimit(t *testing.T) {
	if paths.DefaultTimeout != time.Second {
		t.Fatalf("the production limit is %v, want 1 s (ADR-0009 Decision 6)", paths.DefaultTimeout)
	}
	if s := newScan(formats.PolicyConfig{}, effectiveDisabledRules(nil), ""); s.timeout != paths.DefaultTimeout {
		t.Fatalf("a scan starts with the limit %v, want the production %v", s.timeout, paths.DefaultTimeout)
	}
	dir := t.TempDir()
	for _, c := range []struct {
		timeout    time.Duration
		understood bool
	}{{testAnalysisTimeout, true}, {-time.Second, false}} {
		s := newScan(formats.PolicyConfig{}, effectiveDisabledRules(nil), dir)
		s.timeout = c.timeout
		r := s.canon(dir).Canonicalize(filepath.Join(dir, "x"))
		if r.Understood() != c.understood || !c.understood && r.Reason != paths.ReasonDeadline {
			t.Errorf("main's resolver with the limit %v: %+v, want understood %v (else past the deadline)", c.timeout, r, c.understood)
		}
	}
	// Decide gives the request's limit to the scan: spent, a removal is refused for taking too long. The secret-file
	// checks have the same limit, and past it the path counts as secret, a permanent finding that leads the refusal;
	// the analysis-budget finding is the other.
	d := Decide(Request{ToolName: "Bash", Command: "rm -f build/old.txt", Dialect: DialectBash, Cwd: dir, RepoRoot: dir, AnalysisTimeout: -time.Second})
	rules := map[string]bool{}
	for _, f := range d.Findings() {
		rules[f.RuleID] = true
	}
	if res := d.Commit(); res.Decision != DecisionDeny || !rules[ruleAnalysisBudget] || !rules[ruleSecretFileAccess] {
		t.Errorf("a spent limit: want a refusal with the analysis-budget and the secret-file-access findings, got %s %s (%s), findings %v", res.Decision, res.RuleID, res.Reason, d.Findings())
	}
	if res := Evaluate(Request{ToolName: "Bash", Command: "rm -f build/old.txt", Dialect: DialectBash, Cwd: dir, RepoRoot: dir, AnalysisTimeout: testAnalysisTimeout}); res.Decision != DecisionAllow {
		t.Errorf("a lifted limit: want allowed, got %s %s (%s)", res.Decision, res.RuleID, res.Reason)
	}
}
