package cockpit_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// nodesFake serves only RouteFleetNodes, enough for the two order-of-checks
// cases (conformance_nodeorder_test.go). It is a test double of the suite, not
// a model of a Cockpit: its document rule is only the part of
// InventoryNameRule the cases break ("/" in a name).
type nodesFake struct {
	brk   map[string]bool
	mu    sync.Mutex
	nodes map[string]cockpitapi.Node
}

// nodesOrderBrokenRules maps each rule the fake can break to the case that
// must then fail.
var nodesOrderBrokenRules = []struct{ rule, caseName string }{
	// The fake reads the document before the binding, so a push naming another
	// machine with an invalid document is 400.
	{"nodes-document-before-binding", "node-push-binding-is-checked-before-the-document"},
	// The fake never checks the document, so an invalid one of its own machine is
	// stored.
	{"nodes-document-unchecked", "node-push-of-its-own-machine-with-an-invalid-document-is-400"},
}

func (f *nodesFake) refuse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(cockpitapi.ErrorBody{Error: msg})
}

func (f *nodesFake) documentOK(req cockpitapi.NodePushRequest) bool {
	if f.brk["nodes-document-unchecked"] {
		return true
	}
	for _, r := range req.Inventory.Repos {
		if r.Slug == "" || strings.ContainsAny(r.Slug, `/\:`) {
			return false
		}
	}
	return true
}

func (f *nodesFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	known := tok == fkRead || tok == fkMachine || tok == fkAdmin
	if !known {
		f.refuse(w, http.StatusUnauthorized, "unknown token")
		return
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, cockpitapi.RouteFleetNodes+"/"):
		f.mu.Lock()
		n, ok := f.nodes[strings.TrimPrefix(r.URL.Path, cockpitapi.RouteFleetNodes+"/")]
		f.mu.Unlock()
		if !ok {
			f.refuse(w, http.StatusNotFound, "no such node")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(n)
	case r.Method == http.MethodPost && r.URL.Path == cockpitapi.RouteFleetNodes:
		if tok == fkRead {
			f.refuse(w, http.StatusForbidden, "a machine token is needed")
			return
		}
		var req cockpitapi.NodePushRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			f.refuse(w, http.StatusBadRequest, "not a node push")
			return
		}
		if f.brk["nodes-document-before-binding"] && !f.documentOK(req) {
			f.refuse(w, http.StatusBadRequest, "a name breaks the name rule")
			return
		}
		id := req.Inventory.MachineID
		if id == "" {
			id = fkMachineID
		}
		if tok == fkMachine && id != fkMachineID {
			f.refuse(w, http.StatusForbidden, "this token is bound to another machine")
			return
		}
		if !f.documentOK(req) {
			f.refuse(w, http.StatusBadRequest, "a name breaks the name rule")
			return
		}
		inv := req.Inventory
		inv.MachineID = id
		f.mu.Lock()
		f.nodes[id] = cockpitapi.Node{MachineID: id, Label: req.Label, Inventory: &inv}
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		f.refuse(w, http.StatusNotFound, "not served")
	}
}

func nodesOrderFakeSuite(t *testing.T, broken ...string) *suite {
	t.Helper()
	f := &nodesFake{brk: map[string]bool{}, nodes: map[string]cockpitapi.Node{}}
	for _, b := range broken {
		f.brk[b] = true
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	s := &suite{
		url: srv.URL, read: fkRead, machine: fkMachine, machineID: fkMachineID, admin: fkAdmin, login: fkLogin,
		origin: srv.URL, run: "selftest", rec: &recorder{}, caps: map[string]bool{cockpitapi.CapabilityFleetNodes: true},
	}
	s.raw = &http.Client{Transport: s.rec.transport("raw"), Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s
}

func nodesOrderCases() []roomCase {
	return []roomCase{
		{"node-push-binding-is-checked-before-the-document", nil, (*suite).caseNodeBindingBeforeDocument},
		{"node-push-of-its-own-machine-with-an-invalid-document-is-400", nil, (*suite).caseNodeOwnInvalidDocument},
	}
}

func TestConformanceNodeOrderCasesPassAgainstACorrectServer(t *testing.T) {
	s := nodesOrderFakeSuite(t)
	for _, c := range nodesOrderCases() {
		if rt := runRecorded(s, c); rt.failed() || rt.skipped {
			t.Errorf("%s: failed=%v skipped=%v against a server that keeps the order: %s", c.name, rt.failed(), rt.skipped, strings.Join(rt.errs, " | "))
		}
	}
}

func TestConformanceNodeOrderCasesFailWhenTheirRuleIsBroken(t *testing.T) {
	covered := map[string]bool{}
	for _, b := range nodesOrderBrokenRules {
		covered[b.caseName] = true
		s := nodesOrderFakeSuite(t, b.rule)
		for _, c := range nodesOrderCases() {
			rt := runRecorded(s, c)
			switch {
			case c.name == b.caseName && !rt.failed():
				t.Errorf("rule %q broken: case %s passed, want it to fail", b.rule, c.name)
			case c.name == b.caseName:
				t.Logf("rule %q broken: %s fails as it should: %s", b.rule, c.name, strings.Join(rt.errs, " | "))
			}
		}
	}
	for _, c := range nodesOrderCases() {
		if !covered[c.name] {
			t.Errorf("case %q has no negative control in nodesOrderBrokenRules", c.name)
		}
	}
}

// The identity family runs the two cases under the names the self-tests use.
func TestConformanceNodeOrderCasesAreInTheIdentityFamily(t *testing.T) {
	b, err := os.ReadFile("conformance_access_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, c := range nodesOrderCases() {
		if !strings.Contains(src, `"`+c.name+`"`) {
			t.Errorf("the identity family does not run %q", c.name)
		}
	}
}
