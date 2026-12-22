package policy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
)

var permanentFloor = []string{"secret-file-access", "override-tamper"}

func TestRuleTableShapeAndPermanentFloor(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range ruleTable {
		if m.ID == "" || m.ID != strings.TrimSpace(m.ID) || seen[m.ID] {
			t.Fatalf("invalid or duplicate rule id %q", m.ID)
		}
		seen[m.ID] = true
	}
	for _, id := range permanentFloor {
		m, ok := lookupRule(id)
		if !ok || m.Overridable || m.Disableable {
			t.Fatalf("%s must be registered as neither overridable nor disableable, got %+v ok=%v", id, m, ok)
		}
	}
}

func TestEffectiveDisabledRulesStripsPermanentAndUnknown(t *testing.T) {
	got := effectiveDisabledRules([]string{
		" secret-file-access ", "override-tamper", "git-force-push", "20-drop.md", "", "rtk-compaction", "git-gate-pre-push",
	})
	want := map[string]bool{"git-force-push": true, "rtk-compaction": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("EffectiveDisabledRules = %v, want %v", got, want)
	}
}

func TestAuditDisabledRulesClassifiesEntries(t *testing.T) {
	a := AuditDisabledRules([]string{"override-tamper", " secret-file-access", "git-force-push", "20-drop.md", "20-drop.md", "", "git-gate-pre-commit"})
	if !reflect.DeepEqual(a.Permanent, []string{"override-tamper", "secret-file-access"}) || !reflect.DeepEqual(a.NotDisableable, []string{"git-gate-pre-commit"}) {
		t.Fatalf("Permanent = %v NotDisableable = %v", a.Permanent, a.NotDisableable)
	}
	if !reflect.DeepEqual(a.Unrecognized, []string{"20-drop.md"}) {
		t.Fatalf("Unrecognized = %v", a.Unrecognized)
	}
}

func TestCreateOverrideDerivesRefusalFromRuleTable(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	for _, m := range ruleTable {
		for _, id := range []string{m.ID, " " + m.ID + " "} {
			_, _, err := CreateOverride(dir, id, "k", scope, "why", time.Minute, time.Now())
			if m.Overridable && err != nil {
				t.Fatalf("%q should be overridable: %v", id, err)
			}
			if !m.Overridable && err == nil {
				t.Fatalf("%q must refuse override creation", id)
			}
		}
	}
}

// Negative control for the floor: a repo that lists the permanent rules in disabled_rules must still be blocked,
// through the real Evaluate path, for every way each rule is reached (tool path, command, redirection, inline script).
func TestEvaluatePermanentFloorSurvivesDisabledRules(t *testing.T) {
	cwd := t.TempDir()
	pol := formats.PolicyConfig{DisabledRules: permanentFloor}
	cases := []struct {
		name string
		req  Request
		rule string
	}{
		{"secret tool path", Request{Paths: []string{".env"}, AnalysisTimeout: testAnalysisTimeout}, "secret-file-access"},
		{"secret command arg", Request{Command: "cat .env", AnalysisTimeout: testAnalysisTimeout}, "secret-file-access"},
		{"secret redirection", Request{Command: "echo x > .env", AnalysisTimeout: testAnalysisTimeout}, "secret-file-access"},
		{"secret inline script", Request{Command: `python3 -c "print(open('.env').read())"`, AnalysisTimeout: testAnalysisTimeout}, "secret-file-access"},
		{"override-tamper tool path", Request{Paths: []string{".opskit/override.abc.json"}, AnalysisTimeout: testAnalysisTimeout}, "override-tamper"},
		{"override-tamper command arg", Request{Command: "rm .opskit/override.abc.json", AnalysisTimeout: testAnalysisTimeout}, "override-tamper"},
		{"override-tamper redirection", Request{Command: "echo {} > .opskit/override.abc.json", AnalysisTimeout: testAnalysisTimeout}, "override-tamper"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.req.Cwd, tc.req.RepoRoot = cwd, cwd
			baseline := Evaluate(tc.req)
			if baseline.Decision != DecisionDeny || baseline.RuleID != tc.rule {
				t.Fatalf("baseline (no disabled_rules) should deny %s, got %+v", tc.rule, baseline)
			}
			tc.req.Policy = pol
			got := Evaluate(tc.req)
			if got.Decision != DecisionDeny || got.RuleID != tc.rule || got.Overridable {
				t.Fatalf("disabled_rules must not lift %s, got %+v", tc.rule, got)
			}
		})
	}

	// Positive control: the same mechanism still disables rules that are meant to be disableable.
	allowed := Evaluate(Request{Command: "git push -f origin feat/x", Cwd: cwd, RepoRoot: cwd, Policy: formats.PolicyConfig{DisabledRules: []string{"git-force-push"}}, AnalysisTimeout: testAnalysisTimeout})
	if allowed.Decision != DecisionAllow {
		t.Fatalf("disableable rule git-force-push should be switchable off, got %+v", allowed)
	}
}

// Drift guard: the rule table and the rule-evaluation source must agree. Every emitted RuleID is registered, every
// `disabled["x"]` lookup names a Disableable rule (a lookup on a permanent rule would be dead code that implies it
// can be switched off), every Disableable rule is actually honoured somewhere, and findings carry no Overridable
// literal (the table alone decides).
//
// It resolves string literals and package-level string constants. It FAILS LOUDLY on a rule ID or disabled[] index
// it cannot resolve (computed IDs, variables) and on unkeyed ruleFinding literals. It still cannot see: findings
// built outside package policy, rule IDs smuggled through other types or reflection, a disabled-set variable
// renamed away from `disabled`, and rules enforced by other packages (internal/gitgate, the MCP proxy's own
// secret-path pre-check), which only the table's git-gate entries and review cover.
func TestRuleTableMatchesEvaluationSource(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	consts := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							consts[n.Name], _ = strconv.Unquote(lit.Value)
						}
					}
				}
			}
		}
	}
	resolve := func(e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				v, err := strconv.Unquote(x.Value)
				return v, err == nil
			}
		case *ast.Ident:
			v, ok := consts[x.Name]
			return v, ok
		}
		return "", false
	}

	emitted := map[string]bool{}
	gated := map[string]bool{}
	for _, f := range parsed {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.IndexExpr:
				isDisabled := false
				switch xx := x.X.(type) {
				case *ast.Ident: // disabled[...]
					isDisabled = xx.Name == "disabled"
				case *ast.SelectorExpr: // s.disabled[...] in the scan methods
					isDisabled = xx.Sel.Name == "disabled"
				}
				if isDisabled {
					if v, ok := resolve(x.Index); ok {
						gated[v] = true
					} else {
						t.Errorf("%s: disabled[...] index is not a literal or constant; drift test cannot check it", fset.Position(x.Pos()))
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "RuleID" && i < len(x.Rhs) {
						if v, ok := resolve(x.Rhs[i]); ok {
							emitted[v] = true
						} else {
							t.Errorf("%s: RuleID assigned a non-literal/constant; drift test cannot check it", fset.Position(x.Pos()))
						}
					}
				}
			case *ast.CompositeLit:
				id, isFinding := x.Type.(*ast.Ident)
				if !isFinding || id.Name != "ruleFinding" {
					return true
				}
				for _, el := range x.Elts {
					if _, keyed := el.(*ast.KeyValueExpr); !keyed {
						t.Errorf("%s: unkeyed ruleFinding literal; drift test cannot check it", fset.Position(x.Pos()))
					}
				}
				for _, el := range x.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					key, _ := kv.Key.(*ast.Ident)
					if key == nil {
						continue
					}
					switch key.Name {
					case "RuleID":
						if v, ok := resolve(kv.Value); ok {
							emitted[v] = true
						} else {
							t.Errorf("%s: RuleID is not a literal or constant; drift test cannot check it", fset.Position(kv.Pos()))
						}
					case "Overridable":
						if id, ok := kv.Value.(*ast.Ident); ok && (id.Name == "true" || id.Name == "false") {
							t.Errorf("%s: Overridable literal is dead data; the rule table decides", fset.Position(kv.Pos()))
						}
					}
				}
			}
			return true
		})
	}
	for id := range emitted {
		if _, ok := lookupRule(id); !ok {
			t.Errorf("rule %q is emitted by the engine but missing from the rule table", id)
		}
	}
	for id := range gated {
		if m, ok := lookupRule(id); !ok || !m.Disableable {
			t.Errorf("source consults disabled[%q] but the rule table does not mark it Disableable", id)
		}
	}
	var ungated []string
	for _, m := range ruleTable {
		if m.Disableable && !gated[m.ID] {
			ungated = append(ungated, m.ID)
		}
	}
	sort.Strings(ungated)
	if len(ungated) > 0 {
		t.Errorf("rules marked Disableable but never honoured in source: %v", ungated)
	}
	// Sanity: the scan must actually see the engine, or it would pass vacuously.
	for _, id := range permanentFloor {
		if !emitted[id] {
			t.Errorf("drift scan never saw floor rule %q being emitted; the scan is blind", id)
		}
	}
}
