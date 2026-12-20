package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// plainGrammarBase gives, for each row of plainGrammar, a passing text to put one option into: the words before the
// option and the words after it. An option whose value is the operand replaces the words after it.
var plainGrammarBase = map[string][2]string{
	"git push":        {"git push", "origin feature"},
	"git commit":      {"git commit", "-m x"},
	"git add":         {"git add", "src"},
	"git reset":       {"git reset", "HEAD"},
	"git clean":       {"git clean", "src"},
	"git checkout":    {"git checkout", "src"},
	"git restore":     {"git restore", "src"},
	"git stash drop":  {"git stash drop", ""},
	"git stash clear": {"git stash clear", ""},
	"git branch":      {"git branch", "old"},
	"rm":              {"rm", "build"},
	"rmdir":           {"rmdir", "build"},
	"Remove-Item":     {"Remove-Item", "build"},
}

// plainShapeSample is a value of each shape that passes.
var plainShapeSample = map[plainShape]string{
	shapePath: "src", shapeRef: "main", shapeRemote: "origin", shapeRefspec: "main", shapeMessage: "x",
}

// plainHelpFiles names, for each row, the saved help output of the installed tool (testdata/plaingate; each file's
// first line names the tool's version).
var plainHelpFiles = map[string]string{
	"git push": "git-push.txt", "git commit": "git-commit.txt", "git add": "git-add.txt", "git reset": "git-reset.txt",
	"git clean": "git-clean.txt", "git checkout": "git-checkout.txt", "git restore": "git-restore.txt",
	"git stash drop": "git-stash.txt", "git stash clear": "git-stash.txt", "git branch": "git-branch.txt",
	"rm": "rm.txt", "rmdir": "rmdir.txt", "Remove-Item": "remove-item.txt",
}

func plainText(r *plainRow, opt string, replacesOperand bool) string {
	base := plainGrammarBase[r.command]
	after := base[1]
	if replacesOperand {
		after = ""
	}
	return strings.Join(slices.DeleteFunc([]string{base[0], opt, after}, func(s string) bool { return s == "" }), " ")
}

// plainOptionTexts are, for each row, texts that use each spelling of each option the way the table says it takes
// its value (and, where names match in any case, in two other cases).
func plainOptionTexts(r *plainRow) []string {
	var out []string
	for _, o := range r.options {
		for _, n := range o.names {
			spellings := []string{n}
			if r.anyCase {
				spellings = append(spellings, strings.ToLower(n), strings.ToUpper(n))
			}
			for _, s := range spellings {
				switch o.takes {
				case takesJoined:
					s += "=" + plainShapeSample[o.value]
				case takesNext:
					s += " " + plainShapeSample[o.value]
				}
				out = append(out, plainText(r, s, o.operand))
			}
		}
	}
	return out
}

var plainHelpOption = regexp.MustCompile(`(?:^|[\s\[(|,])(--?(?:\[no-\])?[A-Za-z0-9][A-Za-z0-9-]*)`)

// plainHelpSpellings reads the option spellings in a saved help file: git's and coreutils' "-x, --[no-]name" (both
// forms of a "[no-]"), and for Remove-Item each parameter and alias.
func plainHelpSpellings(t *testing.T, file string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "plaingate", file))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if file == "remove-item.txt" {
			for _, f := range strings.Fields(line) {
				seen["-"+f] = true
			}
			continue
		}
		for _, m := range plainHelpOption.FindAllStringSubmatch(line, -1) {
			s := m[1]
			if dash, name, ok := strings.Cut(s, "[no-]"); ok {
				seen[dash+name] = true
				seen[dash+"no-"+name] = true
				continue
			}
			seen[s] = true
		}
	}
	if len(seen) < 3 {
		t.Fatalf("%s: found only %d options; the reader is broken", file, len(seen))
	}
	return sortedKeys(seen)
}

// plainDriftTexts are the texts the drift tests generate: those that must pass and those that must be refused.
func plainDriftTexts(t *testing.T) (pass, refuse map[Dialect][]string) {
	pass, refuse = map[Dialect][]string{}, map[Dialect][]string{}
	for i := range plainGrammar {
		r := &plainGrammar[i]
		if _, ok := plainGrammarBase[r.command]; !ok {
			t.Fatalf("plainGrammarBase has no base text for %q", r.command)
		}
		var bad []string
		// Every documented option of the installed tool that the table does not hold, in each way it could take a
		// value: alone, "=x" and " x".
		for _, s := range plainHelpSpellings(t, plainHelpFiles[r.command]) {
			if r.find(s, false) == nil {
				bad = append(bad, plainText(r, s, false), plainText(r, s+" x", false))
			}
			if r.find(s, true) == nil {
				bad = append(bad, plainText(r, s+"=x", false))
			}
		}
		// Every shorter prefix of a long option the table holds (git, coreutils and PowerShell accept a unique one).
		for _, o := range r.options {
			for _, n := range o.names {
				least := 3
				if r.anyCase {
					least = 2
				}
				for k := least; k < len(n); k++ {
					if p := n[:k]; strings.HasPrefix(n, "--") || r.anyCase {
						if r.find(p, false) == nil && r.find(p, true) == nil {
							bad = append(bad, plainText(r, p, false))
						}
					}
				}
			}
		}
		for _, d := range r.shells {
			pass[d] = append(pass[d], plainText(r, "", false))
			pass[d] = append(pass[d], plainOptionTexts(r)...)
			refuse[d] = append(refuse[d], bad...)
		}
	}
	return pass, refuse
}

// The table and the code cannot drift: every option in the table passes as the table spells it, and every documented
// option of git, rm, rmdir and Remove-Item that the table does not hold (from the tools' own help output), and every
// shorter prefix of a long option, is refused.
func TestPlainGrammarMatchesTheTools(t *testing.T) {
	pass, refuse := plainDriftTexts(t)
	n := 0
	for _, d := range []Dialect{DialectBash, DialectPowerShell} {
		for _, text := range pass[d] {
			if _, err := PlainTextGate(d, text); err != nil {
				t.Errorf("%s: %q (an option as the table spells it) refused: %v", dn(d), text, err)
			}
		}
		for _, text := range refuse[d] {
			n++
			if _, err := PlainTextGate(d, text); err == nil {
				t.Errorf("%s: %q (an option the table does not hold) passed", dn(d), text)
			}
		}
	}
	if n < 500 {
		t.Errorf("only %d generated texts to refuse; the help files are not being read", n)
	}
}

// Each shape, by words that pass and words that do not.
func TestPlainShapes(t *testing.T) {
	cases := map[plainShape][2][]string{
		shapePath: {
			{"build", "src/app.go", `C:\work\build`, "C:/work", "/var/lib/x", `\x`, ".", ".git", "build/", "a b/c d",
				`C:\Program Files (x86)\Old Tool`, "node_modules/@types", "a+b", "x-"},
			{"/", `\`, "//", `\\`, "///", "C:/", `C:\`, "C:", "C://", `C:\\`, "/..", "..", `C:\..`, "a/..", "-x", "-",
				"--", `\\server\share`, "//server/share", `\\?\C:\x`, `\\.\C:`, "//?/C:/x",
				"", `build\`, "./build", "../x", "a/./b", "a/../b", "//x", `\\server\share`, "a//b", "a.",
				"a /b", "a/ b", "~", "~/x", "a*", "a?", "[a]", "{a}", "$x", "%x%", "a:b", "::$DATA", "a,b", "a=b", "a#b",
				"a;b", "a  b", "HKLM:\\x", "Env:\\x"}},
		shapeRef: {
			{"main", "HEAD", "origin/main", "feature/x-y_z", "v1.2.3", "abc1234", "refs/heads/main"},
			{"", "-x", ".x", "x.", "a..b", "a//b", "a/", "/a", "x.lock", "HEAD~1", "HEAD^", "@", "stash@{0}", "a:b", "a b",
				"+main", ":main", "a/.b"}},
		shapeRemote: {
			{"origin", "upstream", "my-fork", "fork_2", "2nd"},
			{"", ".", "-x", "_x", "fork.2", "evil.git", "x.bundle", "a b", "ext::sh", "file:///x", "/tmp/x", "../x",
				"a/b", "a:b", "https://example.invalid/x"}},
		shapeRefspec: {
			{"main", "HEAD:main", "feature:refs/heads/feature"},
			{":main", "+main", "+a:b", "a:", ":", "a:b:c", "a..b:c"}},
		shapeMessage: {
			{"x", "fix: a thing (#12)", "see notes, v1.2", `a\b`},
			{"", "-x", " x", "#x", "it's", `a"b`, "a$b", "a  b", `a\`, "(x)"}},
	}
	for shape, c := range cases {
		for _, w := range c[0] {
			if !plainShapes[shape].ok(w) {
				t.Errorf("%s: %q refused", shape, w)
			}
		}
		for _, w := range c[1] {
			if plainShapes[shape].ok(w) {
				t.Errorf("%s: %q passed", shape, w)
			}
		}
	}
	for _, r := range plainGrammar {
		for _, run := range r.operands {
			if _, ok := plainShapes[run.shape]; !ok {
				t.Errorf("%s: unknown shape %q", r.command, run.shape)
			}
		}
		for _, o := range r.options {
			if _, ok := plainShapes[o.value]; o.takes != takesNothing && !ok {
				t.Errorf("%s %s: unknown shape %q", r.command, o.names[0], o.value)
			}
		}
	}
}

// The PowerShell reader refuses a parameter with a value attached ("-Name:value") on its own, not only because the
// second, strict reading disagrees with it.
func TestPlainPowerShellRefusesAttachedValues(t *testing.T) {
	for _, text := range []string{"Remove-Item -Path:build", "Remove-Item -Recurse:build x", "git push -f:x origin main"} {
		sc := (&psParser{r: []rune(text), spans: true}).script(0)
		if len(sc.stmts) != 1 {
			t.Fatalf("%q: %d statements", text, len(sc.stmts))
		}
		if _, err := psPlainStmt(sc.stmts[0]); err == nil {
			t.Errorf("%q: the PowerShell reader passed a parameter with an attached value", text)
		}
	}
}

// The gate is narrower than it was: over every text of every gate test, the corpora and the generated drift texts,
// in both shells, it passes nothing the frozen copy of the gate on origin/main refused. With -v it lists each text the
// old gate passed and the new one refuses.
func TestPlainTextGateIsNarrower(t *testing.T) {
	var texts []string
	for _, cs := range [][]gateCase{plainBasicRefused, plainRegressionCorpus, plainOrdinaryRefused, plainMorePasses} {
		for _, c := range cs {
			texts = append(texts, c.text)
		}
	}
	for _, c := range plainPositiveCorpus {
		texts = append(texts, c.text)
	}
	for _, c := range plainShapeCases {
		texts = append(texts, c.text)
	}
	for _, m := range []map[string]string{plainBashKindSamples, plainPSKindRefused, plainPSKindAllowed} {
		for _, k := range sortedKeys(m) {
			texts = append(texts, m[k])
		}
	}
	texts = append(texts, plainFuzzSeeds...)
	pass, refuse := plainDriftTexts(t)
	for _, d := range []Dialect{DialectBash, DialectPowerShell} {
		texts = append(texts, pass[d]...)
		texts = append(texts, refuse[d]...)
	}
	slices.Sort(texts)
	texts = slices.Compact(texts)
	narrowed := 0
	for _, d := range []Dialect{DialectBash, DialectPowerShell} {
		for _, text := range texts {
			_, oldErr := frozenPlainTextGate(d, text)
			_, newErr := PlainTextGate(d, text)
			switch {
			case newErr == nil && oldErr != nil:
				t.Errorf("%s: %q passes, but the gate on origin/main refused it: %v", dn(d), text, oldErr)
			case newErr != nil && oldErr == nil:
				narrowed++
				if testing.Verbose() {
					t.Logf("narrowed %s: %q: %v", dn(d), text, strings.TrimPrefix(newErr.Error(), ErrNotPlain.Error()+": "))
				}
			}
		}
	}
	t.Logf("%d texts, in two shells; %d passed before and are refused now", len(texts), narrowed)
}

const (
	plainGrammarBegin = "<!-- plain-grammar: begin. Written from plainGrammar in internal/policy/plaintext.go; TestPlainGrammarMatchesSecurityMD fails when the two differ, and OPSKIT_UPDATE_PLAIN_GRAMMAR=1 rewrites it. -->"
	plainGrammarEnd   = "<!-- plain-grammar: end -->"
)

var plainShapeNouns = map[plainShape][2]string{
	shapePath: {"path", "paths"}, shapeRef: {"ref name", "ref names"}, shapeRemote: {"remote name", "remote names"},
	shapeRefspec: {"refspec", "refspecs"}, shapeMessage: {"message", "messages"},
}

// renderPlainGrammar writes plainGrammar and plainShapes as the Markdown that SECURITY.md holds.
func renderPlainGrammar() string {
	var b strings.Builder
	b.WriteString(plainGrammarBegin + "\n\n")
	for _, r := range plainGrammar {
		shells := map[int]string{1: "bash", 2: "bash and PowerShell"}[len(r.shells)]
		if slices.Equal(r.shells, plainPS) {
			shells = "PowerShell"
		}
		fmt.Fprintf(&b, "- **`%s`** (%s): %s.", r.command, shells, r.does)
		if len(r.aliases) > 0 {
			fmt.Fprintf(&b, " Also by the names `%s`.", strings.Join(r.aliases, "`, `"))
		}
		var runs []string
		for _, run := range r.operands {
			noun := plainShapeNouns[run.shape]
			switch {
			case run.min == 1 && run.max == 1:
				runs = append(runs, "one "+noun[0])
			case run.min == 0 && run.max == 1:
				runs = append(runs, "at most one "+noun[0])
			case run.min == 1:
				runs = append(runs, "one or more "+noun[1])
			default:
				runs = append(runs, "any number of "+noun[1])
			}
		}
		if len(runs) == 0 {
			b.WriteString(" No operands.")
		} else {
			fmt.Fprintf(&b, " Operands: %s.", strings.Join(runs, ", then "))
		}
		if r.dashDash {
			b.WriteString(" `--` ends the options.")
		}
		if r.group {
			b.WriteString(" One-letter options may share a word.")
		}
		if r.anyCase {
			b.WriteString(" Option names in any case.")
		}
		if r.posix {
			b.WriteString(" Options come before the operands.")
		}
		b.WriteString("\n")
		if len(r.options) == 0 {
			b.WriteString("  - no options\n")
		}
		for _, o := range r.options {
			var names []string
			for _, n := range o.names {
				switch o.takes {
				case takesJoined:
					n += "=<" + plainShapeNouns[o.value][0] + ">"
				case takesNext:
					n += " <" + plainShapeNouns[o.value][0] + ">"
				}
				names = append(names, "`"+n+"`")
			}
			note := ""
			if o.repeat {
				note = " (may be given more than once)"
			}
			fmt.Fprintf(&b, "  - %s: %s%s\n", strings.Join(names, ", "), o.does, note)
		}
	}
	b.WriteString("\nThe operand shapes:\n\n")
	for _, s := range []plainShape{shapePath, shapeRef, shapeRemote, shapeRefspec, shapeMessage} {
		fmt.Fprintf(&b, "- **%s**: %s\n", plainShapeNouns[s][0], plainShapes[s].doc)
	}
	b.WriteString("\n" + plainGrammarEnd)
	return b.String()
}

// SECURITY.md lists the grammar as the code holds it.
func TestPlainGrammarMatchesSecurityMD(t *testing.T) {
	path := filepath.Join("..", "..", "SECURITY.md")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(data), "\r\n", "\n")
	i, j := strings.Index(doc, plainGrammarBegin), strings.Index(doc, plainGrammarEnd)
	if i < 0 || j < i {
		t.Fatalf("SECURITY.md has no grammar block between %q and %q", plainGrammarBegin, plainGrammarEnd)
	}
	want := renderPlainGrammar()
	got := doc[i : j+len(plainGrammarEnd)]
	if got == want {
		return
	}
	if os.Getenv("OPSKIT_UPDATE_PLAIN_GRAMMAR") == "1" {
		if err := os.WriteFile(path, []byte(doc[:i]+want+doc[j+len(plainGrammarEnd):]), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Log("rewrote the grammar block in SECURITY.md")
		return
	}
	t.Errorf("SECURITY.md's grammar block differs from plainGrammar; run with OPSKIT_UPDATE_PLAIN_GRAMMAR=1. Want:\n%s", want)
}

// TestPlainGrammarGivesReasons holds every row and option of plainGrammar to a real reason: the text SECURITY.md
// prints for it, so an entry cannot be added with an empty or stand-in reason.
func TestPlainGrammarGivesReasons(t *testing.T) {
	security := renderPlainGrammar()
	check := func(what, does string) {
		t.Helper()
		lower := strings.ToLower(does)
		switch {
		case len(strings.Fields(does)) < 3:
			t.Errorf("%s: the reason %q says too little", what, does)
		case strings.Contains(lower, "todo") || strings.Contains(lower, "tbd") || strings.Contains(lower, "fixme") ||
			strings.Contains(lower, "placeholder") || strings.Contains(lower, "xxx") || strings.Contains(lower, "..."):
			t.Errorf("%s: the reason %q is a stand-in", what, does)
		case !strings.Contains(security, does):
			t.Errorf("%s: the reason %q is not what SECURITY.md prints", what, does)
		}
	}
	for _, r := range plainGrammar {
		check(r.command, r.does)
		for _, o := range r.options {
			check(r.command+" "+strings.Join(o.names, ","), o.does)
		}
	}
}
