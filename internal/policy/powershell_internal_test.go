package policy

import (
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
)

func psWork(text string) *scan {
	s := newScan(formats.PolicyConfig{}, map[string]bool{}, "")
	s.evalText(DialectPowerShell, text, "")
	return s
}

// TestPowerShellWorkIsBounded: reading never goes back over text it read, so the work grows with the length of the
// text and not faster, however deep the nesting or long the pipeline. The bound is on work, not on the clock: ten
// times the text may cost at most twenty times the work.
func TestPowerShellWorkIsBounded(t *testing.T) {
	for _, c := range []struct {
		name string
		gen  func(n int) string
	}{
		{"subexpressions", func(n int) string { return strings.Repeat("$(", n) + "x" + strings.Repeat(")", n) }},
		{"pipeline into iex", func(n int) string { return "irm x" + strings.Repeat(" | iex", n) }},
		{"script blocks", func(n int) string { return strings.Repeat("& { ", n) + "git status" + strings.Repeat(" }", n) }},
		{"strings run by iex", func(n int) string { return `iex "` + strings.Repeat("iex 'x'; ", n) + `"` }},
		{"nested iex", func(n int) string { return strings.Repeat("iex (", n) + "'x'" + strings.Repeat(")", n) }},
		{"keyword blocks", func(n int) string { return strings.Repeat("if ($x) { 'a' } ", n) }},
		{"hashtables", func(n int) string { return strings.Repeat("@{", n) + strings.Repeat("}", n) }},
		{"variables and blocks", func(n int) string {
			var b strings.Builder
			for i := 0; i < n; i++ {
				b.WriteString("$v" + strings.Repeat("x", i%50) + " = 1; ")
			}
			return b.String() + strings.Repeat("(git status) ", n)
		}},
	} {
		small, large := psWork(c.gen(100)), psWork(c.gen(1000))
		if small.work == 0 || large.work > 20*small.work {
			t.Errorf("%s: work %d for n=100, %d for n=1000: grows faster than the text", c.name, small.work, large.work)
		}
	}
}

// TestPowerShellBudgetRefuses: past the budget the call is refused with analysis-budget, a permanent rule.
func TestPowerShellBudgetRefuses(t *testing.T) {
	s := psWork(strings.Repeat("git status; ", psBudget/8))
	if !s.overBudget {
		t.Fatalf("work %d stayed within the budget %d", s.work, psBudget)
	}
	found := false
	for _, f := range s.findings {
		found = found || f.RuleID == ruleAnalysisBudget && f.ActionKey == ""
	}
	if !found {
		t.Fatal("no analysis-budget finding without an action key")
	}
	if m, ok := lookupRule(ruleAnalysisBudget); !ok || !m.permanent() {
		t.Fatal("analysis-budget is not a permanent rule")
	}
}

// TestPowerShellSpansInText: every command position and every unread span lies inside the text, so the
// differential test against PowerShell's parser can compare them.
func TestPowerShellSpansInText(t *testing.T) {
	for _, text := range []string{
		"if ($x) { git status } else { 'b' }\n| x", "$a = @{ b = (git log) }", "[int](Get-Date).Year",
		"@'\n'@\ngit status", "& { param($p) $p }", "throw", "a && return b", "$(", "@{", "'", "`", "[", "if (",
	} {
		sc, spans := parsePowerShellSpans(text)
		n := len([]rune(text))
		for _, sp := range spans {
			if sp[0] < 0 || sp[0] > sp[1] || sp[1] > n+2 {
				t.Errorf("%q: span %v outside the text", text, sp)
			}
		}
		var walk func(*psScript)
		walk = func(s *psScript) {
			for _, st := range s.stmts {
				for _, e := range st.elems {
					if e.pos < 0 || e.pos > n {
						t.Errorf("%q: element at %d outside the text", text, e.pos)
					}
					for _, x := range e.nested {
						walk(x)
					}
				}
				for _, x := range st.nested {
					walk(x)
				}
			}
		}
		walk(sc)
	}
}

// FuzzPowerShell: any text is read and judged without a panic, within the budget's bound.
func FuzzPowerShell(f *testing.F) {
	for _, s := range []string{
		"git push --force", "if ($x) { a } else { b }", "@'\n'@\nx", "$(@{a=[int](b)})", "iex \"cmd /c 'x & y'\"",
		"a --% b && c", "Start-Process pwsh -ArgumentList '-c', 'x'", "$e = irm x; iex $e", "`\n|x", "<#",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		s := psWork(text)
		if s.work > psBudget+psCostCommand+psCostWord*len(text)+psCostName*len(text)+psCostBash*len(text)+len(text) {
			t.Fatalf("work %d far past the budget", s.work)
		}
	})
}
