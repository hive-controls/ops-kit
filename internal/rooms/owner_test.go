package rooms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// The table holds every owner action of the contract exactly once, under the
// command-line name the ADR and the UI spec give it.
func TestOwnerActionsAreEveryContractActionOnce(t *testing.T) {
	want := []string{
		cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRemoveMember, cockpitapi.RoomOwnerSend,
		cockpitapi.RoomOwnerForceTurn, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerMute,
		cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerSetBudget, cockpitapi.RoomOwnerDismiss,
		cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerDenyRequest,
	}
	seen := map[string]int{}
	for _, a := range OwnerActions {
		seen[a.Action]++
		if a.Verb != strings.ReplaceAll(a.Action, "_", "-") {
			t.Errorf("%s: verb %q, want %q", a.Action, a.Verb, strings.ReplaceAll(a.Action, "_", "-"))
		}
		if a.done == nil || a.Summary == "" {
			t.Errorf("%s: no summary or no done line", a.Verb)
		}
		if got, ok := FindOwnerAction(a.Verb); !ok || got.Action != a.Action {
			t.Errorf("FindOwnerAction(%q) = %v, %v", a.Verb, got.Action, ok)
		}
	}
	for _, w := range want {
		if seen[w] != 1 {
			t.Errorf("action %s appears %d times, want once", w, seen[w])
		}
	}
	if len(OwnerActions) != len(want) {
		t.Errorf("%d rows, want %d", len(OwnerActions), len(want))
	}
	// Only the two actions that cannot be undone ask for a typed yes.
	for _, a := range OwnerActions {
		if wantWarn := a.Verb == "close" || a.Verb == "delete-seat"; (a.Warning != nil) != wantWarn {
			t.Errorf("%s: warning set = %v, want %v", a.Verb, a.Warning != nil, wantWarn)
		}
	}
}

func TestOwnerCheckRefusesWhatCannotBeSent(t *testing.T) {
	ptr := func(n int) *int { return &n }
	act := func(verb string) OwnerAction {
		a, ok := FindOwnerAction(verb)
		if !ok {
			t.Fatalf("no action %s", verb)
		}
		return a
	}
	bad := []struct {
		verb string
		req  cockpitapi.RoomOwnerRequest
	}{
		{"create", cockpitapi.RoomOwnerRequest{}},
		{"create", cockpitapi.RoomOwnerRequest{Name: "n", Budget: ptr(cockpitapi.RoomMaxTurnBudget + 1)}},
		{"add-member", cockpitapi.RoomOwnerRequest{Room: "r"}},
		{"send", cockpitapi.RoomOwnerRequest{Room: "r", Text: "hi"}},
		{"send", cockpitapi.RoomOwnerRequest{Room: "r", ID: "own-1", Text: "  "}},
		{"set-budget", cockpitapi.RoomOwnerRequest{Room: "r"}},
		{"set-budget", cockpitapi.RoomOwnerRequest{Room: "r", Budget: ptr(-1)}},
		{"dismiss", cockpitapi.RoomOwnerRequest{Room: "r"}},
		{"dismiss", cockpitapi.RoomOwnerRequest{Room: "r", Seq: 3, TurnID: 4}},
		{"delete-seat", cockpitapi.RoomOwnerRequest{Room: "r"}},
		{"confirm-request", cockpitapi.RoomOwnerRequest{}},
	}
	for _, b := range bad {
		if err := act(b.verb).Check(b.req); !errors.Is(err, ErrOwnerInput) {
			t.Errorf("%s %+v: Check = %v, want ErrOwnerInput", b.verb, b.req, err)
		}
	}
	good := []struct {
		verb string
		req  cockpitapi.RoomOwnerRequest
	}{
		{"create", cockpitapi.RoomOwnerRequest{Name: "n", Budget: ptr(0)}},
		{"send", cockpitapi.RoomOwnerRequest{Room: "r", ID: "own-1", Text: "hi"}},
		{"set-budget", cockpitapi.RoomOwnerRequest{Room: "r", Budget: ptr(cockpitapi.RoomMaxTurnBudget)}},
		{"dismiss", cockpitapi.RoomOwnerRequest{Room: "r", TurnID: 4}},
		{"pause", cockpitapi.RoomOwnerRequest{Room: "r"}},
	}
	for _, g := range good {
		if err := act(g.verb).Check(g.req); err != nil {
			t.Errorf("%s %+v: Check = %v, want nil", g.verb, g.req, err)
		}
	}
}

// ownerServer is a Cockpit that advertises caps and records the owner actions it
// is sent; status and body answer them.
type ownerServer struct {
	*httptest.Server
	mu     sync.Mutex
	caps   []string
	calls  []string
	auth   []string
	bodies []string
	status int
	answer string
}

func newOwnerServer(t *testing.T, caps ...string) *ownerServer {
	s := &ownerServer{caps: caps, status: http.StatusOK, answer: `{"room":"r1"}`}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r.URL.Path == cockpitapi.RouteMeta:
			_ = json.NewEncoder(w).Encode(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: s.caps})
		case strings.HasPrefix(r.URL.Path, cockpitapi.RouteRoomsOwner+"/"):
			body, _ := io.ReadAll(r.Body)
			s.calls = append(s.calls, r.Method+" "+r.URL.Path)
			s.auth = append(s.auth, r.Header.Get("Authorization"))
			s.bodies = append(s.bodies, string(body))
			w.WriteHeader(s.status)
			_, _ = io.WriteString(w, s.answer)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *ownerServer) client(dataDir string) *cockpit.Client {
	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok", "OPSKIT_COCKPIT_ADMIN_TOKEN": "admin-tok"}
	return cockpit.NewClient(cockpit.Config{APIURL: s.URL, IngestURL: s.URL, DataDir: dataDir, TestMode: true,
		EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
}

func TestOwnerIsSentOnlyToACockpitThatAdvertisesIt(t *testing.T) {
	closeRow, _ := FindOwnerAction("close")
	req := cockpitapi.RoomOwnerRequest{Room: "r1"}

	rooms := newOwnerServer(t, cockpitapi.CapabilityRooms)
	_, err := Owner(context.Background(), rooms.client(t.TempDir()), t.TempDir(), closeRow, req, func(string) bool { return true })
	var ns *cockpit.NotServedError
	if !errors.As(err, &ns) || ns.Capability != cockpitapi.CapabilityRoomsOwner || !strings.Contains(err.Error(), "does not offer the room owner actions") {
		t.Fatalf("a rooms-only Cockpit: %v, want a plain *NotServedError for rooms.owner", err)
	}
	if len(rooms.calls) != 0 {
		t.Fatalf("an owner action reached a Cockpit that does not offer it: %v", rooms.calls)
	}

	full := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	dir := t.TempDir()
	out, err := Owner(context.Background(), full.client(dir), dir, closeRow, req, func(string) bool { return true })
	if err != nil || out.Room != "r1" {
		t.Fatalf("Owner = %+v, %v", out, err)
	}
	if len(full.calls) != 1 || full.calls[0] != "POST /v1/rooms/owner/close" || full.auth[0] != "Bearer admin-tok" || full.bodies[0] != `{"room":"r1"}` {
		t.Fatalf("sent %v %v %v, want one POST to /v1/rooms/owner/close with the admin token", full.calls, full.auth, full.bodies)
	}

	// close cannot be undone: unconfirmed, or with no way to confirm, nothing is sent.
	before := len(full.calls)
	var shown string
	for _, confirm := range []func(string) bool{nil, func(w string) bool { shown = w; return false }} {
		if _, err := Owner(context.Background(), full.client(dir), dir, closeRow, req, confirm); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("an unconfirmed close: %v, want ErrNotConfirmed", err)
		}
	}
	if len(full.calls) != before || !strings.Contains(shown, "r1") || !strings.Contains(shown, "closed for good") {
		t.Fatalf("an unconfirmed close was sent (%v) or its warning %q does not say what happens", full.calls, shown)
	}

	// A request that cannot be sent reaches nothing, not even the handshake.
	if _, err := Owner(context.Background(), full.client(dir), dir, closeRow, cockpitapi.RoomOwnerRequest{}, nil); !errors.Is(err, ErrOwnerInput) {
		t.Fatalf("close with no room: %v", err)
	}
	if len(full.calls) != before {
		t.Fatal("an incomplete request was sent")
	}
}

func TestOwnerRefusalCarriesTheServersErrorAndHint(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	srv.status, srv.answer = http.StatusConflict, `{"error":"the room is closed","hint":"make another room"}`
	row, _ := FindOwnerAction("add-member")
	dir := t.TempDir()
	_, err := Owner(context.Background(), srv.client(dir), dir, row, cockpitapi.RoomOwnerRequest{Room: "r1", Seat: "alpha"}, nil)
	if err == nil || !strings.Contains(err.Error(), "the room is closed") || !strings.Contains(err.Error(), "make another room") {
		t.Fatalf("err = %v, want the server's error and hint", err)
	}
}

func TestOwnerGateSaysWhenTheCockpitCannotBeAsked(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRoomsOwner)
	c := srv.client("")
	srv.Close()
	err := OwnerGate(context.Background(), c, t.TempDir())
	if err == nil || errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), "cannot tell whether") {
		t.Fatalf("an unreachable Cockpit with no cached handshake: %v, want \"cannot tell\", not \"not served\"", err)
	}
}
