package policy_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// limitTests are the tests whose subject is the analysis budget's time limit itself, by file and function: they set
// their own limit (spent, lifted, or a machine's own), each with why. Each must still set one, so the list cannot go
// stale.
var limitTests = map[string]string{
	"internal/hookrt/analysis_budget_test.go:TestSpentAnalysisTimeRefusesOnEveryPath":           "a spent limit refuses on every path, and Rederive",
	"internal/hookrt/approvals_net_test.go:run":                                                 "a differential machine's own limit, testAnalysisTimeout unless a limit test sets it",
	"internal/policy/added_internal_test.go:TestMainResolverHasTheDecisionsTimeLimit":           "a spent and a lifted limit reach the resolver",
	"internal/policy/secret_timeout_internal_test.go:TestSecretChecksHaveTheDecisionsTimeLimit": "a lifted limit and the binary's reach every secret check, under a stall",
}

// TestDecisionTestsLiftTheAnalysisTime holds every test of the module to a time limit no test run reaches, so that no
// test's outcome depends on how fast the machine is. A test makes a decision through policy.Request (Decide, Evaluate)
// or hookrt.Options (Run, Rederive): every such literal in a _test.go file must set AnalysisTimeout, to the package's
// testAnalysisTimeout, but in limitTests; and none may be declared as a zero value (var x policy.Request, new(...)),
// which would leave the production limit in place unseen. The scan reads source, not a running decision: production
// code keeps no record of the limits tests use. Decisions a test reaches only through the shipped command's own
// options (cmd/opskit, shippedHookOptions and shippedDaemonOptions) or through the MCP proxy (internal/mcp) keep the
// production limit of 1 second, by design: the binary never sets the field (TestShippedCommandsSetNoPhoneApprovalSeam).
func TestDecisionTestsLiftTheAnalysisTime(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	fset := token.NewFileSet()
	files, literals := 0, 0
	used := map[string]bool{}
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
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			return perr
		}
		files++
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		pkg := strings.TrimSuffix(f.Name.Name, "_test")
		target := func(typ ast.Expr) (string, bool) {
			switch e := typ.(type) {
			case *ast.SelectorExpr:
				if x, ok := e.X.(*ast.Ident); ok && (x.Name == "policy" && e.Sel.Name == "Request" || x.Name == "hookrt" && e.Sel.Name == "Options") {
					return x.Name + "." + e.Sel.Name, true
				}
			case *ast.Ident:
				if pkg == "policy" && e.Name == "Request" || pkg == "hookrt" && e.Name == "Options" {
					return pkg + "." + e.Name, true
				}
			}
			return "", false
		}
		for _, decl := range f.Decls {
			fn := ""
			if fd, ok := decl.(*ast.FuncDecl); ok {
				fn = fd.Name.Name
			}
			key := rel + ":" + fn
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					name, ok := target(x.Type)
					if !ok {
						return true
					}
					literals++
					var val ast.Expr
					for _, el := range x.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "AnalysisTimeout" {
								val = kv.Value
							}
						}
					}
					switch id, isIdent := val.(*ast.Ident); {
					case val == nil:
						t.Errorf("%s: a %s that does not set AnalysisTimeout: its decision would race the production limit (set testAnalysisTimeout)", fset.Position(x.Pos()), name)
					case isIdent && id.Name == "testAnalysisTimeout":
					case limitTests[key] != "":
						used[key] = true
					default:
						t.Errorf("%s: a %s with its own AnalysisTimeout in %s, which is not a test of the limit (limitTests)", fset.Position(x.Pos()), name, key)
					}
				case *ast.ValueSpec:
					if name, ok := target(x.Type); ok && len(x.Values) == 0 {
						t.Errorf("%s: a %s declared as a zero value: it carries the production limit unseen (write a literal that sets AnalysisTimeout)", fset.Position(x.Pos()), name)
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
						if name, ok := target(x.Args[0]); ok {
							t.Errorf("%s: new(%s) carries the production limit unseen (write a literal that sets AnalysisTimeout)", fset.Position(x.Pos()), name)
						}
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 || literals < 150 {
		t.Fatalf("read %d test files and %d decision literals: the scan did not find the module's tests", files, literals)
	}
	for k := range limitTests {
		if !used[k] {
			t.Errorf("limitTests lists %s but it no longer sets its own limit", k)
		}
	}
}
