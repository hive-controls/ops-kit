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

// phoneSeams are the test seams of the phone-approval path, for the source scan below. The reflection check covers
// every Approvals* and Dialect* field, so a seam added later needs no edit here. None of them decides a state: the
// dialect seam picks a row of the measured table for the e2e tests on Linux and macOS, and the daemon's two only
// time a pass.
var phoneSeams = map[string]bool{"DialectGOOS": true, "ApprovalsBeforeCounter": true, "ApprovalsTick": true}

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
// that every Approvals* and Dialect* field is zero, but for shippedSets. A source scan then checks that no non-test
// Go file of the module names one of today's seams as a composite-literal key or assigns one, so no other code
// path (a flag, an environment variable, a config key) sets one either.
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
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				// A bare identifier key is a struct field (a map key with a variable name is flagged too: harmless).
				if id, ok := x.Key.(*ast.Ident); ok && phoneSeams[id.Name] {
					t.Errorf("%s: sets the test seam %s", fset.Position(x.Pos()), id.Name)
				}
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && phoneSeams[sel.Sel.Name] {
						t.Errorf("%s: assigns the test seam %s", fset.Position(sel.Pos()), sel.Sel.Name)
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
}
