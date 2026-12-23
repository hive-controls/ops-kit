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
	if testing.Short() {
		t.Skip("slow, left to make check and CI: two full glob listings in one removal are judged, three are refused at the cap")
	}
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
		{"4,096 + 4,095 and one more name", DialectBash, "rm -rf a/* b/*; rm -f x", false}, // the glob words are not counted
		{"4,096 + 4,096", DialectBash, "rm -rf a/* c/*", false},
		{"Remove-Item", DialectPowerShell, `Remove-Item -Recurse -Force a\*, build\*`, false},
		{"three", DialectBash, "rm -rf a/*; rm -rf b/*; rm -rf c/*", true},
		{"three in one", DialectBash, "rm -rf a/* b/* c/*", true},
	} {
		// The calls are independent (each its own scan; the folders are only read), so they are read side by side.
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := addedScan(c.d, c.cmd, repo, data)
			if got := refusedBy(s, ruleAnalysisBudget); got != c.refused {
				t.Errorf("%s: analysis-budget refusal %v, want %v (judged %d paths)", c.name, got, c.refused, s.x.paths)
			}
		})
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

// inFull frees a glob word from the count only when every name it lists is among the writes, from a listing that was
// not cut: a removal's glob is free (each listed name is judged as a write), a copy's source glob is counted (cp only
// reads it), and a removal's glob whose listing stopped at 4,096 names is counted, so the cap still bounds the work
// past the cut.
func TestInFullFreesOnlyAGlobListedAndWrittenInFull(t *testing.T) {
	repo, data := linkedGuardEnv(t)
	check := func(name, norm string, args []string, free bool) {
		t.Helper()
		s := addedPhaseScan(repo, data)
		ws := s.writes(norm, args, repo)
		if got := s.inFull(repo, ws, []string{"lnk/*"}); got["lnk/*"] != free {
			t.Errorf("%s: free reads %v, want the glob word free %v", name, got, free)
		}
	}
	check("rm", "rm", []string{"-rf", "lnk/*"}, true)
	check("cp", "cp", []string{"-r", "lnk/*", "build"}, false)
	fill(t, data, "a%04d", 4100) // 4,100 names that sort before the guard files: the listing stops before them
	check("rm of a cut listing", "rm", []string{"-rf", "lnk/*"}, false)
}

// A glob that can list a guard file is still refused, whoever finds it: a listed guard file judged as a write of the
// name (rm), a copy's source glob read (cp), and a listing cut at 4,096 names, past which the guard files lie.
func TestAGlobThatCanListAGuardFileIsStillJudged(t *testing.T) {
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

// A guard-named glob through a link to the data directory, after 200 names that spend main's own resolver, is still
// read in the added phase and refused for good, even when every name Go's listing finds is also a write: Go's
// listing matches case, PowerShell does not, and some writes (tar -C, unzip -d, mkdir) are judged more weakly than a
// read. Only the word's count at the cap is dropped (inFull), never its judgement.
func TestAGlobListedInFullIsStillReadAfterMainsResolverRanOut(t *testing.T) {
	B, P := DialectBash, DialectPowerShell
	for _, c := range []struct {
		d               Dialect
		text            string
		tx, noApprovals bool
	}{
		{P, `Remove-Item lnk\TRUSTED-HOOKS.JSO?`, false, false},
		{P, `Remove-Item -Force lnk\DAEMON.TOK*`, false, false},
		{P, `Move-Item lnk\DAEMON.TOK* build`, false, false},
		{P, `Remove-Item lnk\Trusted-Hooks*`, false, false},
		{P, `New-Item lnk\DAEMON.TOKE?`, false, false},
		{B, "rm -rf lnk/T*", true, false},
		{B, "tar -xf x.tar -C lnk/trusted-hooks.jso?", false, false},
		{B, "unzip x.zip -d lnk/*", false, true},
		{B, "mkdir lnk/DAEMON.TOKE?", false, false},
	} {
		repo, data := linkedGuardEnv(t)
		home := filepath.Join(filepath.Dir(repo), "home")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		if c.tx {
			if err := os.WriteFile(filepath.Join(data, "Tx"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if c.noApprovals {
			if err := os.Remove(filepath.Join(data, ApprovalsDirName)); err != nil {
				t.Fatal(err)
			}
		}
		pre, tool := "rm -f "+names(200, "t%d")+"; ", "Bash"
		if c.d == P {
			pre, tool = "Remove-Item "+strings.ReplaceAll(names(200, "t%d"), " ", ",")+"; ", "PowerShell"
		}
		res := Evaluate(Request{ToolName: tool, Command: pre + c.text, Dialect: c.d, Cwd: repo, RepoRoot: repo, DataDir: data, AnalysisTimeout: testAnalysisTimeout})
		if res.Decision != DecisionDeny || res.RuleID != ruleOverrideTamper || res.Overridable {
			t.Errorf("%s <200> %s: want the permanent override-tamper refusal, got %s %s (%s)", tool, c.text, res.Decision, res.RuleID, res.Reason)
		}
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
	looked := recordLookups(t) // the resolver's lookups too
	repo, data := linkedGuardEnv(t)
	host := "h" + strconv.FormatInt(time.Now().UnixNano(), 36)
	dests := []string{"//" + host + "/share/y"}
	if runtime.GOOS == "windows" {
		dests = append(dests, `\\`+host+`\share\y`)
	}
	for _, d := range dests {
		for _, cmd := range []string{"Move-Item x -Destination ", "Copy-Item x -Destination "} {
			seen = nil
			addedScan(DialectPowerShell, cmd+d, repo, data)
			for _, p := range seen {
				if strings.HasPrefix(p, "//") {
					t.Errorf("%s%s: looked at %s", cmd, d, p)
				}
			}
		}
	}
	if all := looked(); lookedAt(all, host) {
		t.Errorf("the resolver looked up a destination on the network: %q", all)
	}
	seen = nil
	k0 := len(looked())
	addedScan(DialectPowerShell, "Move-Item x -Destination build", repo, data)
	resolved := false // the resolver's lookups are slash-separated on every system (paths.fsOps)
	for _, p := range looked()[k0:] {
		resolved = resolved || strings.HasSuffix(strings.ToLower(p), "/build")
	}
	if len(seen) == 0 || !resolved {
		t.Errorf("a local -Destination was not looked at (by the guard: %d, by the resolver: %v): the checks above see nothing", len(seen), resolved)
	}
}

// The exception class as the code defines it: glob words whose listed names are all judged as writes are read but not
// counted at the path cap, however many there are. 8,193 distinct guard-named words that each list the same ordinary
// file, removed in one call, are allowed with no finding (main refused them at the cap); 17,000 pass the lookup limit
// and are refused as too large. Counted, not timed: the deadline is lifted.
func TestManyGlobWordsListingTheSameNameAreReadNotCounted(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: many glob words that list one name are read, not counted, up to the lookup limit")
	}
	root := t.TempDir()
	repo, data := filepath.Join(root, "repo"), filepath.Join(root, "data")
	for _, d := range []string{filepath.Join(data, ApprovalsDirName), filepath.Join(repo, "small2")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "small2", "Tx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	words := func(n int, sep string) string {
		w := make([]string, n)
		for i := range w {
			w[i] = fmt.Sprintf("small2/[T%d]*", i) // guard-named ([t…]* can match trusted-hooks.json); lists small2/Tx
		}
		return strings.Join(w, sep)
	}
	for _, c := range []struct {
		d       Dialect
		cmd     string
		refused bool
	}{
		{DialectBash, "rm -rf " + words(8193, " "), false},
		{DialectBash, "rm -rf " + words(8193, " ") + "; rm -f x", false},
		{DialectPowerShell, "Remove-Item -Force " + words(8193, ","), false},
		{DialectBash, "rm -rf " + words(17000, " "), true},
		{DialectPowerShell, "Remove-Item -Force " + words(17000, ","), true},
	} {
		tool := map[Dialect]string{DialectBash: "Bash", DialectPowerShell: "PowerShell"}[c.d]
		name := fmt.Sprintf("%s %.40s… (%d bytes)", tool, c.cmd, len(c.cmd))
		// The calls are independent (each its own decision; the folders are only read, the home folder is set above for
		// all of them), so they are read side by side.
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Decide(Request{ToolName: tool, Command: c.cmd, Dialect: c.d, Cwd: repo, RepoRoot: repo, DataDir: data, AnalysisTimeout: testAnalysisTimeout})
			res := d.Commit()
			if c.refused {
				if res.Decision != DecisionDeny || res.RuleID != ruleAnalysisBudget {
					t.Errorf("%s: want the analysis-budget refusal, got %s %s (%s)", name, res.Decision, res.RuleID, res.Reason)
				}
			} else if res.Decision != DecisionAllow || len(d.Findings()) != 0 {
				t.Errorf("%s: want allow with no finding, got %s %s (findings %v)", name, res.Decision, res.RuleID, d.Findings())
			}
		})
	}
}
