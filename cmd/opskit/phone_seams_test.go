package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/hookrt"
)

// phoneSeams are the test seams of the phone-approval path: hookrt.Options.ApprovalsInput, ApprovalsState and
// DialectGOOS, and daemon.Options.ApprovalsState, ApprovalsBeforeCounter and ApprovalsTick. The shipped binary
// sets none of them.
var phoneSeams = map[string]bool{"ApprovalsInput": true, "ApprovalsState": true, "DialectGOOS": true, "ApprovalsBeforeCounter": true, "ApprovalsTick": true}

// setHookSeams names the phone-approval seams set in o.
func setHookSeams(o hookrt.Options) []string {
	var set []string
	if o.ApprovalsInput != nil {
		set = append(set, "ApprovalsInput")
	}
	if o.ApprovalsState != nil {
		set = append(set, "ApprovalsState")
	}
	if o.DialectGOOS != "" {
		set = append(set, "DialectGOOS")
	}
	return set
}

// TestShippedCommandsSetNoPhoneApprovalSeam pins that nothing outside test code sets a phone-approval seam. The
// options the shipped hook command and the shipped daemon's re-derivation build hold every seam at its zero
// value. And no non-test Go file of the module names a seam field as a key of a composite literal or assigns one:
// that covers the daemon command's daemon.Options literal, and any flag, environment variable or config key,
// which would have to set the field in code.
func TestShippedCommandsSetNoPhoneApprovalSeam(t *testing.T) {
	if set := setHookSeams(shippedHookOptions("antigravity", "PreToolUse")); len(set) != 0 {
		t.Errorf("the shipped hook command sets %v", set)
	}
	if set := setHookSeams(shippedRederiveOptions(t.TempDir(), t.TempDir())); len(set) != 0 {
		t.Errorf("the shipped daemon's re-derivation sets %v", set)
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
