package cockpit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The read fallback's "same address" is scheme, host and port, as the README
// and readTierToken's comment say: a default port written out is another
// address.
func TestSameOriginComparesSchemeHostAndPort(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://x.example", "https://x.example", true},
		{"https://X.Example", "HTTPS://x.example", true},
		{"https://x.example:8443", "https://x.example:8443", true},
		{"https://x.example", "https://x.example:443", false},
		{"http://x.example", "http://x.example:80", false},
		{"https://x.example:8080", "https://x.example:9090", false},
		{"http://x.example", "https://x.example", false},
		{"https://x.example", "https://y.example", false},
	} {
		if got := sameOrigin(tc.a, tc.b); got != tc.want {
			t.Errorf("sameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// The read token is resolved to authorize a request in one place only,
// readTierToken, so no read can bypass its rule. ReadCredentialAvailable, the
// read token line of `opskit cockpit status`, is the one other caller: it reports
// whether the read token resolves and never sends it. Every other getToken call
// names the machine tier with the literal true.
func TestReadTierIsResolvedOnlyByTheReadRule(t *testing.T) {
	allowed := map[string]bool{"readTierToken": true, "ReadCredentialAvailable": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "getToken" || len(call.Args) < 2 {
					return true
				}
				if id, ok := call.Args[1].(*ast.Ident); ok && id.Name == "true" {
					return true
				}
				found[fn.Name.Name] = true
				return true
			})
		}
	}
	var bad []string
	for name := range found {
		if !allowed[name] {
			bad = append(bad, name)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 || !found["readTierToken"] {
		t.Fatalf("getToken is called for the read tier outside readTierToken: %v (readTierToken found: %v)", bad, found["readTierToken"])
	}
}
