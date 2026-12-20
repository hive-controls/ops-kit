package cockpit_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// The order of checks of a node push (RouteFleetNodes, contract 1.9): the
// credential and the machine binding come before the document. The two cases
// send a document that breaks InventoryNameRule, once naming another machine
// (403, not 400) and once naming the token's own machine (400, nothing
// stored). Together they show that a 403 answers the binding whatever the
// document holds, and that the document is still checked once the binding is
// good. They run in the identity family and need fleet.nodes.

// badNameNode is a node push naming machineID whose one repo slug breaks
// InventoryNameRule, so the document alone is a 400.
func (s *suite) badNameNode(t testT, machineID string) []byte {
	t.Helper()
	req := s.nodeRequest(s.uniq("order"), []string{"fine", "a/b"}, false)
	req.Inventory.MachineID = machineID
	return mustJSON(t, req)
}

// nodeRepos reads the stored repo slugs of machineID with the read token, and
// whether the server holds a record of it.
func (s *suite) nodeRepos(t testT, machineID string) ([]string, bool) {
	t.Helper()
	r := s.doRaw(t, s.read, http.MethodGet, cockpitapi.RouteFleetNodes+"/"+url.PathEscape(machineID), nil, nil)
	switch r.Status {
	case http.StatusNotFound:
		return nil, false
	case http.StatusOK:
	default:
		t.Fatalf("GET node %s: status %d: %s", machineID, r.Status, clip(r.Body))
	}
	var n cockpitapi.Node
	if err := json.Unmarshal(r.Body, &n); err != nil {
		t.Fatalf("GET node %s: %v", machineID, err)
	}
	return slugs(n.Inventory), true
}

// caseNodeBindingBeforeDocument: a bound machine token, another machine's id
// and a document that is itself invalid is 403, not 400, and nothing is stored.
func (s *suite) caseNodeBindingBeforeDocument(t testT) {
	other := s.uniq("other-machine")
	r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteFleetNodes, s.badNameNode(t, other), nil)
	if r.Status != http.StatusForbidden {
		t.Errorf("a push naming another machine with an invalid document: status %d, want 403 (the binding is checked before the document): %s", r.Status, clip(r.Body))
	}
	if r.Status >= 400 {
		s.errorBody(t, r, s.machine)
	}
	if _, held := s.nodeRepos(t, other); held {
		t.Errorf("a refused push stored a node for %s", other)
	}
}

// caseNodeOwnInvalidDocument: the token's own machine id with the same invalid
// document is 400, and the stored node keeps what it had.
func (s *suite) caseNodeOwnInvalidDocument(t testT) {
	baseline := s.nodeRequest(s.uniq("order"), []string{"order-baseline"}, false)
	baseline.Inventory.MachineID = s.machineID
	if r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteFleetNodes, mustJSON(t, baseline), nil); r.Status < 200 || r.Status > 299 {
		t.Fatalf("a valid push of the token's own machine: status %d: %s", r.Status, clip(r.Body))
	}
	r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteFleetNodes, s.badNameNode(t, s.machineID), nil)
	if r.Status != http.StatusBadRequest {
		t.Errorf("a push of the token's own machine with an invalid document: status %d, want 400: %s", r.Status, clip(r.Body))
	}
	if r.Status >= 400 {
		s.errorBody(t, r, s.machine)
	}
	if got, _ := s.nodeRepos(t, s.machineID); !reflect.DeepEqual(got, []string{"order-baseline"}) {
		t.Errorf("after a refused push the node's repos are %v, want [order-baseline] (nothing of it is stored)", got)
	}
}
