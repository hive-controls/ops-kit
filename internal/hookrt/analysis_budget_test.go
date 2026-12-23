package hookrt_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/hookrt"
)

// spentAnalysisTimeout is an analysis-budget time limit spent before the call is read: the floor's refusal for taking
// too long, made without racing the clock.
const spentAnalysisTimeout = -time.Second

// The policy floor's analysis-budget time limit decides nothing in a test about decisions (testAnalysisTimeout), so its
// own refusal is tested here, without the clock deciding: a limit spent before the call is read refuses the call with
// analysis-budget, never allows it, on the plain path (no trust file) and on both phone-approval paths (no rule
// listed, armed), and the three refusals agree as the differential requires: the same refusal, its one phone-approval
// line aside, and nothing offered (analysis-budget is on the never list). With a limit no test reaches, the same call
// is allowed, byte for byte the same on all three.
//
// It also pins why the differential gives every machine one limit: one machine's reading past the limit and another's
// within it answer the same call with a refusal and an allow, the difference the differential reported on a loaded
// machine when each reading raced the production limit on its own.
func TestSpentAnalysisTimeRefusesOnEveryPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	none, noRule, armed := newNetMachine(t, base, "none"), newNetMachine(t, base, "no-rule"), newNetMachine(t, base, "armed")
	for _, m := range []netMachine{noRule, armed} {
		var rules []string
		if m.name == "armed" {
			rules = approvals.PhoneRules()
		}
		writeTrustFile(t, m.data, rules...)
		pinPhone(t, m.data)
		writeReport(t, m.data, true)
	}
	machines := []*netMachine{&none, &noRule, &armed}
	for _, m := range machines {
		if err := os.MkdirAll(filepath.Join(m.repo, "build"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	setBudget := func(d time.Duration) {
		for _, m := range machines {
			m.budget = d
		}
	}
	// Each command writes a path the guard judges and no secret check reads (mkdir is no secret reader in either
	// dialect), so past the limit analysis-budget is the call's only finding: its own rule, not a secret finding's
	// permanent one, is what keeps it from being offered. A path a secret check reads counts as secret past the same
	// limit, and that permanent finding would lead (TestMainResolverHasTheDecisionsTimeLimit, internal/policy).
	for _, c := range []struct{ mode, text string }{
		{"powershell", "mkdir build/x"}, // the measured shell: the armed machine runs its offering path
		{"bash", "mkdir -p build/x"},
	} {
		where := c.mode + " " + c.text

		// Within the limit: allowed, the same answer on every machine.
		setBudget(testAnalysisTimeout)
		code0, out0 := none.run(c.mode, c.text)
		if d, _, _ := netReason(t, out0); d == "deny" {
			t.Fatalf("%s: refused within the limit: %s", where, out0)
		}
		for _, m := range machines[1:] {
			if code, out := m.run(c.mode, c.text); code != code0 || out != out0 {
				t.Errorf("%s, %s: within the limit the answer differs: %q, with no trust file %q", where, m.name, out, out0)
			}
		}

		// Past the limit: refused with analysis-budget on every machine, the refusals agreeing.
		setBudget(spentAnalysisTimeout)
		code0, out0 = none.run(c.mode, c.text)
		d0, r0, rest0 := netReason(t, out0)
		if d0 != "deny" || !strings.HasPrefix(r0, "[analysis-budget] ") || !strings.Contains(r0, "too long") || strings.Contains(r0, "phone approval") {
			t.Fatalf("%s: past the limit, with no trust file, want the analysis-budget refusal for taking too long, got %s", where, out0)
		}
		for _, m := range machines[1:] {
			code, out := m.run(c.mode, c.text)
			d, r, rest := netReason(t, out)
			line, ok := strings.CutPrefix(r, r0+"\n")
			if code != code0 || d != "deny" || rest != rest0 || !ok || strings.Contains(line, "\n") || !strings.HasPrefix(line, "phone approval: not offered") {
				t.Errorf("%s, %s: past the limit the refusal is not the plain one with one phone-approval line: %q, with no trust file %q", where, m.name, out, out0)
			}
		}
		if entries, err := os.ReadDir(approvals.InboxDir(armed.data)); err == nil && len(entries) > 0 || err != nil && !os.IsNotExist(err) {
			t.Errorf("%s: a refusal for taking too long was offered for phone approval (%d inbox files, %v)", where, len(entries), err)
		}

		// One limit per machine: a reading past it and one within it disagree on the same call.
		noRule.budget, armed.budget = spentAnalysisTimeout, testAnalysisTimeout
		_, out1 := noRule.run(c.mode, c.text)
		_, out2 := armed.run(c.mode, c.text)
		d1, _, _ := netReason(t, out1)
		d2, _, _ := netReason(t, out2)
		if d1 != "deny" || d2 == "deny" {
			t.Errorf("%s: with the no-rule machine past the limit and the armed one within it, want a refusal and an allow, got %q and %q", where, out1, out2)
		}
	}

	// The daemon's re-reading of a call (Rederive) has the same limit: past it the floor refuses the call with
	// analysis-budget; within it the floor does not refuse it at all.
	call := approvals.CommandInput{Tool: "run_command", Command: "Remove-Item build/old.txt", Cwd: armed.repo, Harness: "antigravity"}
	for _, c := range []struct {
		budget  time.Duration
		refused bool
	}{{spentAnalysisTimeout, true}, {testAnalysisTimeout, false}} {
		derive := hookrt.Rederive(hookrt.Options{Resolver: armed.res, DataDir: armed.data, HomeDir: armed.home, DialectGOOS: "windows", AnalysisTimeout: c.budget})
		got, err := derive(call)
		budget := false
		for _, f := range got.Findings {
			budget = budget || f.RuleID == "analysis-budget"
		}
		if c.refused && (err != nil || !budget) || !c.refused && err == nil {
			t.Errorf("Rederive with the limit %v: findings %v, error %v; want refused with analysis-budget: %v", c.budget, got.Findings, err, c.refused)
		}
	}
}
