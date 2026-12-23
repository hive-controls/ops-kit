package policy

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
)

// lookupStall is how long every file-system lookup takes in these tests, on the stall seam's clock rather than the
// wall clock: longer than the production limit of one check (paths.DefaultTimeout), shorter than testAnalysisTimeout.
const lookupStall = time.Minute

// stalledDecision decides req with every lookup taking lookupStall (paths.StallLookupsForTest), and returns the result
// with the findings, how many lookups were made and how many of them outlived their deadline.
func stalledDecision(t *testing.T, req Request) (res Result, findings []Finding, lookups, late int) {
	t.Helper()
	var mu sync.Mutex
	restore := paths.StallLookupsForTest(lookupStall, func(_ string, l bool) {
		mu.Lock()
		defer mu.Unlock()
		lookups++
		if l {
			late++
		}
	})
	d := Decide(req)
	restore() // every lookup it left blocked has finished: none counts after this
	mu.Lock()
	defer mu.Unlock()
	return d.Commit(), d.Findings(), lookups, late
}

// TestSecretChecksHaveTheDecisionsTimeLimit: every secret-file check of a decision is bounded by the decision's own
// time limit (Request.AnalysisTimeout), each from when it starts, so a test's answer comes from the code, not from how
// fast the machine is. With every lookup stalled for a minute, a decision whose limit is an hour allows a plain path
// and refuses a secret one at each place a path is checked (a tool's path, a command's argument, a redirection, an
// inline script, a dot-env template, PowerShell's literal names), and no check gives up early. With the limit left at
// zero (the opskit binary's: 1 second for each check) the same stall makes the checks give up, and a path past its
// deadline counts as secret, as before.
func TestSecretChecksHaveTheDecisionsTimeLimit(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"notes.txt", ".env.example"} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A link with an innocent name to a secret file: only a lookup shows it is secret.
	linkErr := os.Symlink(".env", filepath.Join(repo, "innocent.txt"))
	if linkErr != nil {
		t.Logf("cannot create a symbolic link here (%v): the cases that need one are not run", linkErr)
	}
	type check struct {
		where, tool, cmd string
		dialect          Dialect
		paths            []string
		secret           bool // want a secret-file-access refusal
		link             bool // needs innocent.txt
		resolves         bool // a path past its deadline counts as secret here (the name scan judges names only)
	}
	checks := []check{
		{where: "a tool's path", tool: "Read", paths: []string{"notes.txt"}, resolves: true},
		{where: "a tool's path", tool: "Read", paths: []string{".env"}, secret: true},
		{where: "a tool's path", tool: "Read", paths: []string{"innocent.txt"}, secret: true, link: true},
		{where: "a command's argument", tool: "Bash", dialect: DialectBash, cmd: "cat notes.txt", resolves: true},
		{where: "a command's argument", tool: "Bash", dialect: DialectBash, cmd: "cat innocent.txt", secret: true, link: true},
		{where: "a redirection", tool: "Bash", dialect: DialectBash, cmd: "wc -l < notes.txt", resolves: true},
		{where: "a redirection", tool: "Bash", dialect: DialectBash, cmd: "wc -l < innocent.txt", secret: true, link: true},
		{where: "an inline script", tool: "Bash", dialect: DialectBash, cmd: `python3 -c "print(open('notes.txt').read())"`, resolves: true},
		{where: "an inline script", tool: "Bash", dialect: DialectBash, cmd: `python3 -c "print(open('innocent.txt').read())"`, secret: true, link: true},
		{where: "a dot-env template in an inline script", tool: "Bash", dialect: DialectBash, cmd: `python3 -c "print(open('.env.example').read())"`, resolves: true},
		{where: "PowerShell's literal names", tool: "PowerShell", dialect: DialectPowerShell, cmd: `[IO.File]::ReadAllText('.env.example')`},
	}
	for _, c := range checks {
		if c.link && linkErr != nil {
			continue
		}
		what := c.where + ": " + c.cmd
		if c.cmd == "" {
			what = c.where + ": " + c.tool + " " + c.paths[0]
		}
		for _, lim := range []time.Duration{testAnalysisTimeout, 0} {
			res, findings, lookups, late := stalledDecision(t, Request{ToolName: c.tool, Paths: c.paths, Command: c.cmd, Dialect: c.dialect,
				Cwd: repo, RepoRoot: repo, AnalysisTimeout: lim})
			secretFound := false
			for _, f := range findings {
				secretFound = secretFound || f.RuleID == ruleSecretFileAccess
			}
			switch {
			case lim != 0 && c.secret:
				if res.Decision != DecisionDeny || res.RuleID != ruleSecretFileAccess {
					t.Errorf("%s, limit %v: want the secret-file-access refusal, got %s %s (%s)", what, lim, res.Decision, res.RuleID, res.Reason)
				}
			case lim != 0:
				if res.Decision != DecisionAllow {
					t.Errorf("%s, limit %v, every lookup taking %v: want allow, got %s %s (%s)", what, lim, lookupStall, res.Decision, res.RuleID, res.Reason)
				}
				if lookups == 0 {
					t.Errorf("%s: the decision made no lookup, so it tests no check's limit", what)
				}
			case !c.secret:
				// The binary's limit: the same stall outlives it, and where the path is resolved, a path past its
				// deadline counts as secret. The name scan judges names only: a template past its deadline loses its
				// exemption, and its name is still not a secret file's.
				if late == 0 || c.resolves && (res.Decision != DecisionDeny || !secretFound) {
					t.Errorf("%s, the binary's limit, every lookup taking %v: want lookups past their deadline (%d of %d) and, where the path is resolved (%v), a refusal with it counted as secret, got %s %s (%s)",
						what, lookupStall, late, lookups, c.resolves, res.Decision, res.RuleID, res.Reason)
				}
			}
			if lim != 0 && late != 0 {
				t.Errorf("%s, limit %v: %d of %d lookups outlived their deadline: a check had less than the decision's time limit", what, lim, late, lookups)
			}
		}
	}
}
