package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// scanAllowed are the names starting with Approvals or Dialect that non-test code may use as a composite-literal key
// or assign, each with why. The source scan below flags every other such name, so a seam added later (or one set
// from a flag or an environment variable inside a function) needs no edit here to be caught. Each name must still
// be used, so the list cannot go stale.
var scanAllowed = map[string]string{
	"ApprovalsDerive": "the daemon's intake reads each inbox file through the hook's own reading (shippedSets)",
	"Dialect":         "a plain data field (the shell dialect of a call, a request or a table row), never an option",
}

// testOnlyFuncs are the exported functions that only tests may call, each with why. The source scan flags a use of
// one in a non-test Go file; each must still be declared, so the list cannot go stale.
var testOnlyFuncs = map[string]string{
	"SetRecordsLockClock":   "replaces the records lock's clock: a caller could take away the hook's bound on its wait",
	"SetBinaryProbeForTest": "replaces the MCP server's own executable and its start time, which tell it it is stale",
	"StallLookupsForTest":   "replaces the file system and the deadline's timer of the resolver every secret check and guard uses",
}

// goneSeams were the seams that forced the phone-approval state past the switch the binary shipped off. The switch
// is gone, so they are too: the tests arm a machine the way a person does. None may come back under its old name.
var goneSeams = []string{"ApprovalsInput", "ApprovalsState"}

// shippedSets are the Approvals* and Dialect* fields the shipped binary does set, each with why.
var shippedSets = map[string]string{
	// The daemon's intake re-derives every inbox file through the hook's own reading; its hook options are
	// checked by the same rule (shippedDaemonOptions returns them).
	"daemon.Options.ApprovalsDerive": "the hook's own reading of a call, for the intake of the inbox",
}

// checkSeams fails for every field of the struct v whose name starts with Approvals or Dialect and that is set,
// unless shippedSets names it; an allowed field must be set, so the allow-list cannot go stale. It returns how
// many such fields the struct has.
func checkSeams(t *testing.T, name string, v any) int {
	t.Helper()
	rv := reflect.ValueOf(v)
	n := 0
	for i := range rv.NumField() {
		f := rv.Type().Field(i)
		if !strings.HasPrefix(f.Name, "Approvals") && !strings.HasPrefix(f.Name, "Dialect") {
			continue
		}
		n++
		key := name + "." + f.Name
		_, allowed := shippedSets[key]
		switch zero := rv.Field(i).IsZero(); {
		case allowed && zero:
			t.Errorf("%s is in the allow-list but the shipped binary no longer sets it", key)
		case !allowed && !zero:
			t.Errorf("the shipped binary sets the test seam %s", key)
		}
	}
	return n
}

// TestShippedCommandsSetNoPhoneApprovalSeam pins that the shipped binary sets no phone-approval test seam. It calls
// the functions the commands build their options with: shippedHookOptions (the hook command) and
// shippedDaemonOptions (the daemon command, and the hook options of its inner Rederive), and checks by reflection
// that every Approvals* and Dialect* field is zero, but for shippedSets, and that hookrt.Options.Now is nil. A
// source scan then checks that no non-test Go file of the module uses a name starting with Approvals or Dialect as
// a composite-literal key or assigns one, but for scanAllowed, and that none sets Now in a hookrt.Options literal
// or assigns .Now in a file of hookrt or one that imports it, so no other code path (a flag, an environment
// variable, a config key) sets a seam either. The policy floor's analysis-budget time limit (AnalysisTimeout, of
// hookrt.Options and policy.Request) is a test seam too: the shipped options leave it zero (the production limit of
// 1 second), and non-test code never assigns it and sets it as a key only to carry another AnalysisTimeout through.
// No non-test file uses a function of testOnlyFuncs either.
func TestShippedCommandsSetNoPhoneApprovalSeam(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	hopts := shippedHookOptions("antigravity", "PreToolUse")
	if n := checkSeams(t, "hookrt.Options", hopts); n < 1 {
		t.Errorf("hookrt.Options has %d Approvals*/Dialect* fields, want at least 1", n)
	}
	dopts, rederive := shippedDaemonOptions(shippedDaemonInput{HomeDir: home, DataDir: data})
	if n := checkSeams(t, "daemon.Options", dopts); n < 3 {
		t.Errorf("daemon.Options has %d Approvals*/Dialect* fields, want at least 3", n)
	}
	checkSeams(t, "hookrt.Options", rederive)
	if hopts.Now != nil || rederive.Now != nil {
		t.Error("the shipped binary sets hookrt.Options.Now: the hook's clock is a test seam")
	}
	if hopts.AnalysisTimeout != 0 || rederive.AnalysisTimeout != 0 {
		t.Error("the shipped binary sets hookrt.Options.AnalysisTimeout: the analysis budget's time limit is a test seam")
	}
	for _, v := range []any{hopts, dopts} {
		rt := reflect.TypeOf(v)
		for _, name := range goneSeams {
			if _, ok := rt.FieldByName(name); ok {
				t.Errorf("%s has the field %s again: a seam that forces the phone-approval state", rt, name)
			}
		}
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	fset := token.NewFileSet()
	files := 0
	used, declared := map[string]int{}, map[string]bool{}
	testOnly := func(pos token.Pos, name string) {
		if _, ok := testOnlyFuncs[name]; ok {
			t.Errorf("%s: uses %s, a function only tests may call", fset.Position(pos), name)
		}
	}
	seam := func(pos token.Pos, what, name string) {
		if !strings.HasPrefix(name, "Approvals") && !strings.HasPrefix(name, "Dialect") {
			return
		}
		if _, ok := scanAllowed[name]; ok {
			used[name]++
			return
		}
		t.Errorf("%s: %s %s, a name of the phone-approval seams that scanAllowed does not list", fset.Position(pos), what, name)
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || n == "vendor" || (strings.HasPrefix(n, ".") && p != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			return perr
		}
		files++
		// hookOptions reports whether a composite literal's type is hookrt.Options; nearHook whether the file is
		// hookrt's own or imports it, where an assignment to .Now may be one to hookrt.Options.Now.
		inHookrt := f.Name.Name == "hookrt"
		nearHook := inHookrt
		for _, im := range f.Imports {
			if strings.HasSuffix(strings.Trim(im.Path.Value, `"`), "/internal/hookrt") {
				nearHook = true
			}
		}
		hookOptions := func(typ ast.Expr) bool {
			switch e := typ.(type) {
			case *ast.SelectorExpr:
				pkg, ok := e.X.(*ast.Ident)
				return ok && pkg.Name == "hookrt" && e.Sel.Name == "Options"
			case *ast.Ident:
				return inHookrt && e.Name == "Options"
			}
			return false
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				declared[x.Name.Name] = true
			case *ast.SelectorExpr: // pkg.F or a method, called or taken as a value
				testOnly(x.Sel.Pos(), x.Sel.Name)
			case *ast.CallExpr: // F called in its own package
				if id, ok := x.Fun.(*ast.Ident); ok {
					testOnly(id.Pos(), id.Name)
				}
			case *ast.CompositeLit:
				for _, el := range x.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					// A bare identifier key is a struct field (a map key with a variable name is checked too: harmless).
					if id, ok := kv.Key.(*ast.Ident); ok {
						seam(kv.Pos(), "sets", id.Name)
						if id.Name == "Now" && hookOptions(x.Type) {
							t.Errorf("%s: sets hookrt.Options.Now, the hook's clock, a test seam", fset.Position(kv.Pos()))
						}
						if sel, ok := kv.Value.(*ast.SelectorExpr); id.Name == "AnalysisTimeout" && (!ok || sel.Sel.Name != "AnalysisTimeout") {
							t.Errorf("%s: sets AnalysisTimeout, the analysis budget's time limit, a test seam (only carrying one through is allowed)", fset.Position(kv.Pos()))
						}
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok {
						seam(sel.Pos(), "assigns", sel.Sel.Name)
						if sel.Sel.Name == "Now" && nearHook {
							t.Errorf("%s: assigns .Now in a file of hookrt or one that imports it: hookrt.Options.Now is a test seam", fset.Position(sel.Pos()))
						}
						if sel.Sel.Name == "AnalysisTimeout" {
							t.Errorf("%s: assigns .AnalysisTimeout, the analysis budget's time limit, a test seam", fset.Position(sel.Pos()))
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("only %d Go files were read; the scan did not find the module", files)
	}
	for name := range scanAllowed {
		if used[name] == 0 {
			t.Errorf("scanAllowed lists %s but no non-test code uses it any more", name)
		}
	}
	for name := range testOnlyFuncs {
		if !declared[name] {
			t.Errorf("testOnlyFuncs lists %s but no non-test code declares it any more", name)
		}
	}
}
