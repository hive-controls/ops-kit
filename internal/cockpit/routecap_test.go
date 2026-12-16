package cockpit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// alwaysAttempted are the routes no capability gates: the handshake itself, the
// human sign-in (a browser's), the event ingest the kit never calls, and the wake
// stream (every server serves it; stream.typed only changes how events read).
var alwaysAttempted = map[string]string{
	"RouteMeta":              "the handshake that says what is offered",
	"RouteSession":           "the browser's sign-in",
	"RouteEvents":            "never called by the kit",
	"RouteFleetEventsStream": "served by every server",
}

// Every Route* constant of cockpitapi is either mapped to a capability by
// capabilityOfRoute or on the explicit list above. A route added with neither
// would be called whatever the handshake says, so it fails here instead.
func TestEveryRouteIsGatedByACapabilityOrListedAsAlwaysAttempted(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "cockpitapi", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("cannot read cockpitapi sources: %v (%d files)", err, len(files))
	}
	routes := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if !strings.HasPrefix(n.Name, "Route") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, _ := strconv.Unquote(lit.Value)
					routes[n.Name] = v
				}
			}
		}
	}
	if len(routes) < 25 {
		t.Fatalf("found only %d Route constants; the scan is broken: %v", len(routes), routes)
	}
	for name, value := range routes {
		capability := capabilityOfRoute(value)
		_, listed := alwaysAttempted[name]
		switch {
		case capability == "" && !listed:
			t.Errorf("%s (%s) is neither mapped to a capability in capabilityOfRoute nor on the always-attempted list", name, value)
		case capability != "" && listed:
			t.Errorf("%s (%s) is both mapped to %q and listed as always attempted", name, value, capability)
		}
	}
	for name := range alwaysAttempted {
		if _, ok := routes[name]; !ok {
			t.Errorf("always-attempted entry %s is not a route constant any more", name)
		}
	}
}
