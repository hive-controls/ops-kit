package policy

import (
	"encoding/base64"
	"strconv"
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
	s := psWork(strings.Repeat("git status; ", psBudget/psCostCommand))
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

// psScriptLines are lines of an ordinary build script.
var psScriptLines = []string{
	`$files = Get-ChildItem -Path src -Filter *.go -Recurse`,
	`foreach ($f in $files) { Write-Host "Processing $($f.Name) in $($f.DirectoryName)" }`,
	`if (Test-Path build) { Remove-Item build -Recurse -Force }`,
	`git add -A`,
	`npm run build -- --mode production`,
	`$json = Get-Content package.json -Raw | ConvertFrom-Json`,
	`Copy-Item README.md docs/README.md -Force`,
	`# copy the generated assets into the output folder`,
	`Write-Output "Done: $count files, $($errors.Count) errors"`,
	`$version = (git describe --tags --always).Trim()`,
	`$env:NODE_ENV = 'production'`,
	`New-Item -ItemType Directory -Path dist/assets -Force | Out-Null`,
	`$summary = @{ Name = 'build'; Version = $version; Files = $files.Count }`,
	`try { dotnet test --no-build } catch { Write-Warning "tests failed: $_" }`,
	`Get-Content logs/build.log | Select-String -Pattern 'error' | Select-Object -First 20`,
	`$total += $f.Length`,
	`Invoke-RestMethod -Uri "https://api.example.com/v1/status" -Method Get`,
	`Set-Content -Path dist/version.txt -Value $version`,
	`switch ($mode) { 'debug' { $flags = '-g' } default { $flags = '-O2' } }`,
	`go test ./... -count=1 2>&1 | Tee-Object -FilePath test.log`,
}

// TestPowerShellOrdinaryInputsFitTheBudget: long ordinary input (a 2,000-line script, a 350 KB base64 value, a 150
// KB here-string, a 100 KB JSON argument) is allowed and uses at most half the budget; a budget's worth of work
// takes about a second (ADR-0009 Decision 6), so neither is refused for its length nor slow.
func TestPowerShellOrdinaryInputsFitTheBudget(t *testing.T) {
	var script, prose, js strings.Builder
	for i := 0; i < 2000; i++ {
		script.WriteString(psScriptLines[i%len(psScriptLines)] + "\n")
	}
	raw := make([]byte, 262144)
	for i := range raw {
		raw[i] = byte(i * 7)
	}
	for prose.Len() < 150_000 {
		prose.WriteString("The build copies {assets,docs} to dist and writes notes about release $version; see README.md.\n")
	}
	js.WriteString("[")
	for i := 0; js.Len() < 100_000; i++ {
		js.WriteString(`{"id": ` + strconv.Itoa(i) + `, "tags": ["x", "y"], "path": "src/a.go"},`)
	}
	js.WriteString("{}]")
	for name, text := range map[string]string{
		"script":      script.String(),
		"base64":      "$b = '" + base64.StdEncoding.EncodeToString(raw) + "'\n[IO.File]::WriteAllBytes('out.bin', [Convert]::FromBase64String($b))",
		"here-string": "Set-Content notes.md @'\n" + prose.String() + "'@",
		"json":        "ConvertFrom-Json '" + js.String() + "'",
	} {
		s := psWork(text)
		if len(s.findings) > 0 || s.work > psBudget/2 {
			t.Errorf("%s (%d bytes): work %d of %d, findings %v", name, len(text), s.work, psBudget, s.findings)
		}
	}
}

// TestPowerShellSpansOnlyForTests: a real call does not record the spans read as residual text; only the
// differential test asks for them.
func TestPowerShellSpansOnlyForTests(t *testing.T) {
	p := &psParser{r: []rune("$x = [int](a) + @{ b = 1 }; if ($y) { 'z' }")}
	p.script(0)
	if len(p.unread) != 0 {
		t.Errorf("spans recorded: %v", p.unread)
	}
	if _, spans := parsePowerShellSpans("[int](a) + 1"); len(spans) == 0 {
		t.Error("no span when asked")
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
		"@{#0", "@{ a = ", `[{"id": 1, "tags": ["x", "y"]},{}]`, "$x[0] += y", "[P()][string]$p = 1",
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
