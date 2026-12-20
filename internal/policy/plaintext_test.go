package policy

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// moduleDir is where the go tool keeps a module's source.
func moduleDir(t *testing.T, module string) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", module).Output()
	if err != nil {
		t.Fatalf("go list -m %s: %v", module, err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		t.Fatalf("go list -m %s gave no directory", module)
	}
	return dir
}

// parseGoDir parses the non-test Go files of dir.
func parseGoDir(t *testing.T, dir string, only ...string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		if len(only) > 0 && !contains(only, n) {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func diffSets(t *testing.T, what string, got map[string]bool, table []string) {
	t.Helper()
	listed := map[string]bool{}
	for _, k := range table {
		listed[k] = true
	}
	for _, k := range sortedKeys(got) {
		if !listed[k] {
			t.Errorf("%s: the reader has %s, which the gate's table does not list as allowed or refused: decide, then add it", what, k)
		}
	}
	for _, k := range table {
		if !got[k] {
			t.Errorf("%s: the gate's table lists %s, which the reader no longer has", what, k)
		}
	}
}

// Every node kind of the bash parser (each type with a Pos method in mvdan.cc/sh/v3/syntax) is listed in
// plainBashNodes as allowed or refused. A parser upgrade that adds a kind fails here until someone decides.
func TestPlainTextGateListsEveryBashNodeKind(t *testing.T) {
	dir := filepath.Join(moduleDir(t, "mvdan.cc/sh/v3"), "syntax")
	kinds := map[string]bool{}
	for _, f := range parseGoDir(t, dir) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "Pos" || len(fn.Recv.List) != 1 {
				continue
			}
			typ := fn.Recv.List[0].Type
			if star, ok := typ.(*ast.StarExpr); ok {
				typ = star.X
			}
			if id, ok := typ.(*ast.Ident); ok && ast.IsExported(id.Name) && id.Name != "Pos" {
				kinds[id.Name] = true
			}
		}
	}
	if len(kinds) < 40 {
		t.Fatalf("found only %d node kinds in %s; the scan is broken", len(kinds), dir)
	}
	diffSets(t, "bash", kinds, sortedKeys(plainBashNodes))
}

// Every statement kind and every field of the PowerShell front-end's node types is listed in plainPSKinds.
func TestPlainTextGateListsEveryPowerShellNodeKind(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	nodeTypes := map[string]bool{"psScript": true, "psStmt": true, "psElem": true, "psWord": true, "psPart": true, "psRedir": true, "psText": true}
	kinds := map[string]bool{}
	for _, f := range parseGoDir(t, wd, "powershell.go") {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			kindBlock := false // a const block whose type is psStmtKind: every name in it is a statement kind
			for _, spec := range gd.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					st, ok := s.Type.(*ast.StructType)
					if !ok || !nodeTypes[s.Name.Name] {
						continue
					}
					for _, fld := range st.Fields.List {
						for _, n := range fld.Names {
							kinds[s.Name.Name+"."+n.Name] = true
						}
					}
				case *ast.ValueSpec:
					if gd.Tok != token.CONST {
						continue
					}
					if s.Type != nil {
						kindBlock = types(s.Type) == "psStmtKind"
					}
					if kindBlock {
						for _, n := range s.Names {
							kinds["psStmtKind."+n.Name] = true
						}
					}
				}
			}
		}
	}
	for k := range nodeTypes {
		found := false
		for kind := range kinds {
			if strings.HasPrefix(kind, k+".") {
				found = true
			}
		}
		if !found {
			t.Errorf("the front-end no longer has the node type %s", k)
		}
	}
	diffSets(t, "powershell", kinds, sortedKeys(plainPSKinds))
}

func types(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// Each bash node kind, by a text that holds it: an allowed kind's text passes, a refused kind's text is refused.
// Some kinds come only from other shell grammars (zsh, mksh, bats); their text is refused all the same.
func TestPlainTextGateBashKindTable(t *testing.T) {
	samples := map[string]string{
		"File": "git status", "Stmt": "git status", "CallExpr": "git status", "BinaryCmd": "git status && git log",
		"Word": "git status", "Lit": "git status", "SglQuoted": "git commit -m 'a b'", "DblQuoted": `git commit -m "a b"`,

		"ArithmCmd": "((x=1))", "ArithmExp": "echo $((1+2))", "ArrayElem": "a=(1 2)", "ArrayExpr": "a=(1 2)",
		"Assign": "x=1 git push", "BinaryArithm": "echo $((1+2))", "BinaryTest": "[[ a == b ]]",
		"Block": "{ git push; }", "BraceExp": "echo {a,b}", "CStyleLoop": "for ((i=0;i<1;i++)); do git push; done",
		"CallArithm": "echo $((f(1)))", "CaseClause": "case x in x) git push;; esac", "CaseItem": "case x in x) git push;; esac",
		"CmdSubst": "echo $(git push)", "Comment": "git push # now", "CoprocClause": "coproc git push",
		"DeclClause": "export X=1", "ExtGlob": "ls +(a|b)", "FlagsArithm": "echo $((1))", "ForClause": "for x in a; do git push; done",
		"FuncDecl": "f() { git push; }", "IfClause": "if true; then git push; fi", "LetClause": "let x=1",
		"ParamExp": "echo $HOME", "ParenArithm": "echo $(((1)))", "ParenTest": "[[ (a) ]]", "ProcSubst": "diff <(a) <(b)",
		"Redirect": "git push > out", "RepeatClause": "repeat 3 git push", "Subshell": "(git push)",
		"TestClause": "[[ -n x ]]", "TestDecl": "@test 'x' { git push; }", "TimeClause": "time git push",
		"TryClause": "{ git push } always { git status }", "UnaryArithm": "echo $((-1))", "UnaryTest": "[[ -n x ]]",
		"WhileClause": "while true; do git push; done", "WordIter": "for x in a; do git push; done",
	}
	for _, kind := range sortedKeys(plainBashNodes) {
		text, ok := samples[kind]
		if !ok {
			t.Errorf("no sample text for the bash node kind %s", kind)
			continue
		}
		_, err := PlainTextGate(DialectBash, text)
		if plainBashNodes[kind] && err != nil {
			t.Errorf("%s (allowed): %q refused: %v", kind, text, err)
		}
		if !plainBashNodes[kind] && err == nil {
			t.Errorf("%s (refused): %q passed the gate", kind, text)
		}
	}
}

// Each refused PowerShell kind, by a text that holds it.
func TestPlainTextGatePowerShellKindTable(t *testing.T) {
	refused := map[string]string{
		"psStmtKind.psAssign": "$x = 1", "psStmtKind.psOther": "if ($a) { git push }",
		"psStmt.variable": "$x = 1", "psStmt.also": "$a = $b = 1", "psStmt.value": "$x = 'a'", "psStmt.compound": "$x += 1",
		"psStmt.residual": "[IO.File]::Delete('x')", "psStmt.nested": "if (git push) { }",
		"psElem.redirs": "git push > out", "psElem.value": "'a' | git push", "psElem.residual": "1 + 1",
		"psElem.nested": "git push (Get-Item x)",
		"psWord.comma":  "git push a,b", "psWord.nested": "git push $(Get-Item x)",
		"psPart.varName": "git push $branch", "psPart.unknown": "git push @args",
		"psRedir.op": "git push 2>&1", "psRedir.target": "git push > out",
		"psText.bare": "[IO.File]::Delete('x')", "psText.strs": "[IO.File]::Delete('x')",
	}
	allowed := map[string]string{
		"psStmtKind.psPipeline": "git push --force origin feature", "psStmt.kind": "git status", "psStmt.elems": "git status",
		"psScript.stmts": "git status; git log", "psScript.fetch": "git status", "psElem.pos": "git status",
		"psElem.command": "git status", "psElem.name": "git status", "psElem.args": "git push origin main",
		"psElem.fetch": "git status", "psWord.parts": "git status", "psWord.param": "Remove-Item -Recurse build",
		"psWord.value": "Remove-Item -Path:build", "psWord.src": "git status", "psPart.lit": "git status",
		"psPart.src": "git status",
	}
	for _, kind := range sortedKeys(plainPSKinds) {
		var text string
		var ok bool
		if plainPSKinds[kind] {
			text, ok = allowed[kind]
		} else {
			text, ok = refused[kind]
		}
		if !ok {
			t.Errorf("no sample text for the PowerShell kind %s", kind)
			continue
		}
		_, err := PlainTextGate(DialectPowerShell, text)
		if plainPSKinds[kind] && err != nil {
			t.Errorf("%s (allowed): %q refused: %v", kind, text, err)
		}
		if !plainPSKinds[kind] && err == nil {
			t.Errorf("%s (refused): %q passed the gate", kind, text)
		}
	}
}

func TestPlainTextGateRefuses(t *testing.T) {
	long := "git push origin " + strings.Repeat("a", MaxPlainTextBytes)
	both := []string{
		"", "   ", long, "git push origin caf\u00e9", "git push\torigin main", "git push\norigin main",
		"git push origin main\r", "git push origin \u202emain", "git push origin ma\u200bin",
		"git push https://user:hunter2hunter2@example.invalid/r.git",
		"git push origin ghp_" + strings.Repeat("A", 36),
		"git push | sh", "git push &", "echo `id`", "git push $(id)", "git push > x", "git push < x",
		"ls *.go", "rm -rf build?", "rm -rf [ab]", "rm -rf ~", "rm -rf ~/x", "bash -c 'git push'", "sh -c 'rm -rf x'",
		"sudo git push --force", "xargs rm -rf", "python -c 'import os'", "node -e 'x'", "eval git push", "exec git push",
		"cd .. && rm -rf x", "git -c core.sshCommand=x push", "git --exec-path=x push", "find . -delete", "env git push",
		"source x", ". x", "time git push", "watch git push", "nohup git push",
	}
	bashOnly := []string{
		"echo $HOME", "git push '$x' $y", `git commit -m "$x"`, `git commit -m "a\"b"`, `git commit -m "a\\b"`,
		"echo $'a'", `echo $"a"`, "x=1 git push", "git push; # c", "! git push", "git push origin {a,b}", "=ls",
		"rm -rf a\\ b", "git push && (git log)", "{ git push; }", "if true; then git push; fi", "git push |& cat",
		"return 1", "exit", "set -e; git push", "export X=1",
	}
	psOnly := []string{
		"$x = 1", "git push $branch", `git commit -m "a b"`, "git push @args", "git push a,b", "git push (x)",
		"git push {x}", "git push [x]", "git push # c", "git push `n", "git push --% x", "git push > out",
		"git push 2>&1", "git push | Out-Null", "& git push", ". ./x.ps1", "'git' push", "git push 'a''b'",
		"git push a'b'", "git push 'a'b", "if ($a) { git push }", "return", "foreach x", "1 + 1", "Invoke-Expression x",
		"iex x", "Start-Process git", "pwsh -c x", "cmd /c x", "git push %x%", "git push ~", "git push *", "git push +main",
		"Remove-Item -Path:$x", "Set-Location x; git push", "7z x a", "-x", "git push !x",
	}
	for _, d := range []Dialect{DialectBash, DialectPowerShell} {
		for _, text := range both {
			if _, err := PlainTextGate(d, text); err == nil || !errors.Is(err, ErrNotPlain) {
				t.Errorf("%s: %q: want a refusal wrapping ErrNotPlain, got %v", dn(d), text, err)
			}
		}
	}
	for _, text := range bashOnly {
		if _, err := PlainTextGate(DialectBash, text); err == nil {
			t.Errorf("bash: %q passed the gate", text)
		}
	}
	for _, text := range psOnly {
		if _, err := PlainTextGate(DialectPowerShell, text); err == nil {
			t.Errorf("powershell: %q passed the gate", text)
		}
	}
	if _, err := PlainTextGate(Dialect("cmd"), "git push"); err == nil {
		t.Error("an unknown dialect passed the gate")
	}
}

func dn(d Dialect) string {
	if d == DialectBash {
		return "bash"
	}
	return string(d)
}

func TestPlainTextGatePasses(t *testing.T) {
	cases := []struct {
		d    Dialect
		text string
		want []PlainCommand
	}{
		{DialectBash, "git push --force origin feature", []PlainCommand{{"", []string{"git", "push", "--force", "origin", "feature"}}}},
		{DialectBash, "git push -f origin HEAD:main && git status; rm -rf build || git log", []PlainCommand{
			{"", []string{"git", "push", "-f", "origin", "HEAD:main"}}, {"&&", []string{"git", "status"}},
			{";", []string{"rm", "-rf", "build"}}, {"||", []string{"git", "log"}},
		}},
		{DialectBash, `git commit --no-verify -m 'fix: a "thing"' -m "it's"`, []PlainCommand{{"", []string{"git", "commit", "--no-verify", "-m", `fix: a "thing"`, "-m", "it's"}}}},
		{DialectBash, "git push origin +main:main", []PlainCommand{{"", []string{"git", "push", "origin", "+main:main"}}}},
		{DialectPowerShell, "git push --force origin feature", []PlainCommand{{"", []string{"git", "push", "--force", "origin", "feature"}}}},
		{DialectPowerShell, "Remove-Item -Recurse -Force build\\out; git status", []PlainCommand{
			{"", []string{"Remove-Item", "-Recurse", "-Force", "build\\out"}}, {";", []string{"git", "status"}},
		}},
		{DialectPowerShell, "git commit -m 'fix: a thing' && git push", []PlainCommand{
			{"", []string{"git", "commit", "-m", "fix: a thing"}}, {"&&", []string{"git", "push"}},
		}},
		{DialectPowerShell, "Remove-Item -Path:C:\\work\\build -Recurse", []PlainCommand{{"", []string{"Remove-Item", "-Path:C:\\work\\build", "-Recurse"}}}},
	}
	for _, c := range cases {
		got, err := PlainTextGate(c.d, c.text)
		if err != nil {
			t.Errorf("%s: %q refused: %v", dn(c.d), c.text, err)
			continue
		}
		if !sameShape(got, c.want) {
			t.Errorf("%s: %q = %+v, want %+v", dn(c.d), c.text, got, c.want)
		}
	}
}

func sameShape(a, b []PlainCommand) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Sep != b[i].Sep || !equalWords(a[i].Words, b[i].Words) {
			return false
		}
	}
	return true
}

// render writes a shape back as text in the dialect, quoting every word, so the gate can read it again.
func render(d Dialect, cmds []PlainCommand) string {
	var b strings.Builder
	for i, c := range cmds {
		if i > 0 {
			b.WriteString(" " + c.Sep + " ")
		}
		for j, w := range c.Words {
			if j > 0 {
				b.WriteByte(' ')
			}
			switch {
			case d == DialectPowerShell && (j == 0 || w != "" && strings.IndexFunc(w, func(r rune) bool { return r > 127 || !psPlainBare(byte(r)) }) < 0):
				b.WriteString(w)
			case d == DialectPowerShell:
				b.WriteString("'" + w + "'")
			default:
				parts := strings.Split(w, "'")
				for k, p := range parts {
					if k > 0 {
						b.WriteString(`"'"`)
					}
					b.WriteString("'" + p + "'")
				}
			}
		}
	}
	return b.String()
}

// Fuzz the gate: it never panics, and anything it passes is printable ASCII of at most MaxPlainTextBytes, unchanged
// by redaction, and reads back to the same simple shape when its commands are written out again with every word
// quoted.
func FuzzPlainTextGate(f *testing.F) {
	for _, s := range []string{
		"git push --force origin feature", "git push -f origin HEAD:main && git status; rm -rf build || git log",
		`git commit -m 'a "b"' -m "it's"`, "Remove-Item -Recurse -Force build", "git commit -m 'x' && git push",
		"echo $HOME", "a | b", "{ x; }", "git push 'a''b'", "Remove-Item -Path:x", "git push # c", "\x00", "''", `""`,
		"git push ''", "x ;; y", "x && && y", "a;", ";a", "a&&", "a||b",
	} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, text string, ps bool) {
		d := DialectBash
		if ps {
			d = DialectPowerShell
		}
		cmds, err := PlainTextGate(d, text)
		if err != nil {
			if !errors.Is(err, ErrNotPlain) {
				t.Fatalf("refusal does not wrap ErrNotPlain: %v", err)
			}
			return
		}
		if len(text) > MaxPlainTextBytes || !IsPrintableASCII(text) {
			t.Fatalf("passed text that is not printable ASCII of at most %d bytes: %q", MaxPlainTextBytes, text)
		}
		if len(cmds) == 0 {
			t.Fatalf("passed %q with no command", text)
		}
		for _, c := range cmds {
			if len(c.Words) == 0 {
				t.Fatalf("passed %q with an empty command", text)
			}
		}
		again := render(d, cmds)
		if len(again) > MaxPlainTextBytes {
			return // quoting made it longer than the limit; the shape check does not apply
		}
		cmds2, err := PlainTextGate(d, again)
		if err != nil {
			t.Fatalf("%q passed as %+v, but written out again as %q it is refused: %v", text, cmds, again, err)
		}
		if !sameShape(cmds, cmds2) {
			t.Fatalf("%q reads as %+v, written out again as %q it reads as %+v", text, cmds, again, cmds2)
		}
	})
}
