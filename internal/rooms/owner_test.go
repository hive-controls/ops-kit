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
		cockpitapi.RoomOwnerInvite, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRevokeInvite, cockpitapi.RoomOwnerSetLead,
		cockpitapi.RoomOwnerDiscuss, cockpitapi.RoomOwnerSetAlias,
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

// Every capability an owner action needs says what it offers, for the refusal on
// a Cockpit that does not advertise it.
func TestEveryOwnerCapabilityHasItsOffer(t *testing.T) {
	for _, a := range OwnerActions {
		if c := a.Capability(); c != "" && capabilityOffers[c] == "" {
			t.Errorf("%s needs %s, which has no entry in capabilityOffers", a.Verb, c)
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
		{"discuss", cockpitapi.RoomOwnerRequest{Room: "r"}},
		{"discuss", cockpitapi.RoomOwnerRequest{Room: "r", Minutes: ptr(-1)}},
		{"discuss", cockpitapi.RoomOwnerRequest{Room: "r", Minutes: ptr(cockpitapi.RoomMaxDiscussionMinutes + 1)}},
		{"discuss", cockpitapi.RoomOwnerRequest{Room: "r", Minutes: ptr(30)}},
		{"set-alias", cockpitapi.RoomOwnerRequest{Alias: "reviewer"}},
		{"set-alias", cockpitapi.RoomOwnerRequest{Seat: "s", Alias: "owner-helper"}},
		{"set-alias", cockpitapi.RoomOwnerRequest{Seat: "s", Alias: "all"}},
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
		{"discuss", cockpitapi.RoomOwnerRequest{Room: "r", Minutes: ptr(0)}},
		{"set-alias", cockpitapi.RoomOwnerRequest{Seat: "s", Alias: "reviewer"}},
		{"set-alias", cockpitapi.RoomOwnerRequest{Seat: "s"}},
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
	reqs   []cockpitapi.RoomRequestSummary
}

func newOwnerServer(t *testing.T, caps ...string) *ownerServer {
	s := &ownerServer{caps: caps, status: http.StatusOK, answer: `{"room":"r1"}`}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r.URL.Path == cockpitapi.RouteMeta:
			_ = json.NewEncoder(w).Encode(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: s.caps})
		case r.URL.Path == cockpitapi.RouteRoomsRequests:
			_ = json.NewEncoder(w).Encode(cockpitapi.RoomRequestListResponse{Requests: s.reqs})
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

func yes([]string) bool { return true }

func TestOwnerIsSentOnlyToACockpitThatAdvertisesIt(t *testing.T) {
	closeRow, _ := FindOwnerAction("close")
	req := cockpitapi.RoomOwnerRequest{Room: "r1"}

	rooms := newOwnerServer(t, cockpitapi.CapabilityRooms)
	_, err := Owner(context.Background(), rooms.client(t.TempDir()), t.TempDir(), closeRow, req, yes)
	var ns *cockpit.NotServedError
	if !errors.As(err, &ns) || ns.Capability != cockpitapi.CapabilityRoomsOwner || !strings.Contains(err.Error(), `does not advertise capability "rooms.owner"`) {
		t.Fatalf("a rooms-only Cockpit: %v, want a plain *NotServedError for rooms.owner", err)
	}
	if len(rooms.calls) != 0 {
		t.Fatalf("an owner action reached a Cockpit that does not offer it: %v", rooms.calls)
	}

	full := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	dir := t.TempDir()
	out, err := Owner(context.Background(), full.client(dir), dir, closeRow, req, yes)
	if err != nil || out.Room != "r1" {
		t.Fatalf("Owner = %+v, %v", out, err)
	}
	if len(full.calls) != 1 || full.calls[0] != "POST /v1/rooms/owner/close" || full.auth[0] != "Bearer admin-tok" || full.bodies[0] != `{"room":"r1"}` {
		t.Fatalf("sent %v %v %v, want one POST to /v1/rooms/owner/close with the admin token", full.calls, full.auth, full.bodies)
	}

	// A request that cannot be sent reaches nothing, not even the handshake.
	before := len(full.calls)
	if _, err := Owner(context.Background(), full.client(dir), dir, closeRow, cockpitapi.RoomOwnerRequest{}, nil); !errors.Is(err, ErrOwnerInput) {
		t.Fatalf("close with no room: %v", err)
	}
	if len(full.calls) != before {
		t.Fatal("an incomplete request was sent")
	}
}

// Every owner action, not only the ones that cannot be undone, is sent only
// after confirm said yes to its plan; a nil confirm refuses them all.
func TestEveryOwnerActionNeedsConfirmation(t *testing.T) {
	full := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites,
		cockpitapi.CapabilityRoomsDiscussion, cockpitapi.CapabilityRoomsAlias)
	dir := t.TempDir()
	for _, a := range OwnerActions {
		req := sampleOwnerRequest(a)
		var shown []string
		for _, confirm := range []func([]string) bool{nil, func(p []string) bool { shown = p; return false }} {
			if _, err := Owner(context.Background(), full.client(dir), dir, a, req, confirm); !errors.Is(err, ErrNotConfirmed) {
				t.Fatalf("%s unconfirmed: %v, want ErrNotConfirmed", a.Verb, err)
			}
		}
		if len(shown) == 0 || strings.TrimSpace(shown[0]) == "" {
			t.Errorf("%s: confirm was shown no plan", a.Verb)
		}
		if (a.Warning != nil) != strings.Contains(strings.Join(shown, "\n"), "cannot be undone") {
			t.Errorf("%s: plan %q; the cannot-be-undone line belongs to close and delete-seat only", a.Verb, shown)
		}
	}
	if len(full.calls) != 0 {
		t.Fatalf("unconfirmed actions were sent: %v", full.calls)
	}
}

// sampleOwnerRequest is a request each action accepts.
func sampleOwnerRequest(a OwnerAction) cockpitapi.RoomOwnerRequest {
	b := 3
	on := true
	zero := 0
	req := cockpitapi.RoomOwnerRequest{Room: "r1", Seat: "alpha", Name: "n", Text: "hi", ID: "own-1", Request: "q1", Budget: &b, On: &on, Minutes: &zero}
	if a.Action == cockpitapi.RoomOwnerDismiss {
		req.Seq = 4
	}
	if a.Action == cockpitapi.RoomOwnerInvite {
		req.Invites = []cockpitapi.InviteSpec{{Seat: "alpha", MachineID: "m-1"}}
	}
	req.Invite = "inv-1"
	return req
}

// The plan of a send shows the room, the text and who it mentions; the plan of
// a request decision shows the request as the Cockpit lists it.
func TestOwnerPlanShowsWhatHappens(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	srv.reqs = []cockpitapi.RoomRequestSummary{{ID: "q1", Status: "pending", Kind: "create", Name: "Release", Seat: "alpha", Note: "for the release",
		Purpose: "ship it", Members: []string{"beta", "gamma"}}}
	dir := t.TempDir()
	plan := func(verb string, req cockpitapi.RoomOwnerRequest) string {
		t.Helper()
		a, _ := FindOwnerAction(verb)
		var shown []string
		_, _ = Owner(context.Background(), srv.client(dir), dir, a, req, func(p []string) bool { shown = p; return false })
		return strings.Join(shown, "\n")
	}
	got := plan("send", cockpitapi.RoomOwnerRequest{Room: "r1", ID: "own-7", Text: "@beta and @Gamma, look\nsecond line @beta"})
	for _, want := range []string{"Post to room r1 as the owner (id own-7):", "  | @beta and @Gamma, look", "  | second line @beta", "It mentions @beta, @gamma: each one that is a member"} {
		if !strings.Contains(got, want) {
			t.Errorf("send plan %q lacks %q", got, want)
		}
	}
	if got := plan("send", cockpitapi.RoomOwnerRequest{Room: "r1", ID: "own-8", Text: "no one"}); !strings.Contains(got, "It mentions no seat: no turn starts.") {
		t.Errorf("send plan without mentions: %q", got)
	}
	got = plan("confirm-request", cockpitapi.RoomOwnerRequest{Request: "q1"})
	for _, want := range []string{"Approve this request:", "q1 [pending] create", "Release", "@alpha", "purpose: ship it", "members: beta, gamma", "note: for the release"} {
		if !strings.Contains(got, want) {
			t.Errorf("confirm-request plan %q lacks %q", got, want)
		}
	}
	if got := plan("deny-request", cockpitapi.RoomOwnerRequest{Request: "q9", Reason: "not now"}); !strings.Contains(got, "Deny request q9. Its details could not be read") || !strings.Contains(got, "not now") {
		t.Errorf("deny-request plan for an unknown request: %q", got)
	}
	if len(srv.calls) != 0 {
		t.Fatalf("unconfirmed actions were sent: %v", srv.calls)
	}
}

func TestOwnerRefusalCarriesTheServersErrorAndHint(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	srv.status, srv.answer = http.StatusConflict, `{"error":"the room is closed","hint":"make another room"}`
	row, _ := FindOwnerAction("add-member")
	dir := t.TempDir()
	_, err := Owner(context.Background(), srv.client(dir), dir, row, cockpitapi.RoomOwnerRequest{Room: "r1", Seat: "alpha"}, yes)
	if err == nil || !strings.Contains(err.Error(), "the room is closed") || !strings.Contains(err.Error(), "make another room") {
		t.Fatalf("err = %v, want the server's error and hint", err)
	}
}

func TestOwnerSaysWhenTheCockpitCannotBeAsked(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRoomsOwner)
	dir := t.TempDir()
	c := srv.client(dir)
	srv.Close()
	row, _ := FindOwnerAction("pause")
	_, err := Owner(context.Background(), c, dir, row, cockpitapi.RoomOwnerRequest{Room: "r1"}, yes)
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("an unreachable Cockpit with no cached handshake: %v, want it to say the Cockpit did not answer", err)
	}
}

// The 1.7 actions, and a budget above the old cap of 10, are refused with
// nothing sent on a Cockpit without rooms.invites, and sent on one with it.
func TestOwnerInviteActionsNeedTheCapability(t *testing.T) {
	ptr := func(n int) *int { return &n }
	cases := []struct {
		verb string
		req  cockpitapi.RoomOwnerRequest
	}{
		{"invite", cockpitapi.RoomOwnerRequest{Room: "r1", Seat: "alpha", Invites: []cockpitapi.InviteSpec{{Seat: "alpha", MachineID: "m-1"}}}},
		{"show-invite", cockpitapi.RoomOwnerRequest{Invite: "inv-1"}},
		{"revoke-invite", cockpitapi.RoomOwnerRequest{Invite: "inv-1"}},
		{"set-lead", cockpitapi.RoomOwnerRequest{Room: "r1"}},
		{"set-budget", cockpitapi.RoomOwnerRequest{Room: "r1", Budget: ptr(11)}},
		{"create", cockpitapi.RoomOwnerRequest{Name: "n", Budget: ptr(30)}},
	}
	old := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	cur := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites)
	for _, c := range cases {
		a, _ := FindOwnerAction(c.verb)
		dir := t.TempDir()
		if _, err := Owner(context.Background(), old.client(dir), dir, a, c.req, yes); err == nil || !strings.Contains(err.Error(), cockpitapi.CapabilityRoomsInvites) {
			t.Errorf("%s on a 1.6 Cockpit: %v, want a refusal naming rooms.invites", c.verb, err)
		}
		dir = t.TempDir()
		if _, err := Owner(context.Background(), cur.client(dir), dir, a, c.req, yes); err != nil {
			t.Errorf("%s on a 1.7 Cockpit: %v", c.verb, err)
		}
	}
	if len(old.calls) != 0 {
		t.Errorf("1.7 actions reached a 1.6 Cockpit: %v", old.calls)
	}
	if len(cur.calls) != len(cases) {
		t.Errorf("a 1.7 Cockpit got %v", cur.calls)
	}
	// A budget of 10 or less is still sent to a 1.6 Cockpit.
	a, _ := FindOwnerAction("set-budget")
	dir := t.TempDir()
	if _, err := Owner(context.Background(), old.client(dir), dir, a, cockpitapi.RoomOwnerRequest{Room: "r1", Budget: ptr(10)}, yes); err != nil || len(old.calls) != 1 {
		t.Errorf("set-budget 10 on a 1.6 Cockpit: %v, calls %v", err, old.calls)
	}
}

// A request that asks a daemon to start a session is approved in the browser
// only: confirm-request refuses it before the plan, and sends nothing. The plan
// of any other approval says who will lead and that invites open.
func TestOwnerConfirmOfADaemonStartIsForTheBrowser(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites)
	srv.reqs = []cockpitapi.RoomRequestSummary{
		{ID: "q1", Status: "pending", Kind: "create", Name: "Auth", Seat: "planner", Invites: []cockpitapi.InviteSpec{{Seat: "impl-a", MachineID: "m-1", Repo: "r", AutoStart: true}}},
		{ID: "q2", Status: "pending", Kind: "create", Name: "Auth", Seat: "planner", Members: []string{"db"}, Invites: []cockpitapi.InviteSpec{{Seat: "impl-b", MachineID: "m-1", Repo: "r", Brief: "tests"}}},
	}
	a, _ := FindOwnerAction("confirm-request")
	dir := t.TempDir()
	shown := false
	_, err := Owner(context.Background(), srv.client(dir), dir, a, cockpitapi.RoomOwnerRequest{Request: "q1"}, func([]string) bool { shown = true; return true })
	if !errors.Is(err, ErrApproveInBrowser) || shown || len(srv.calls) != 0 {
		t.Fatalf("confirm of a daemon start: %v, plan shown %v, calls %v; want ErrApproveInBrowser and nothing sent", err, shown, srv.calls)
	}
	var plan []string
	if _, err := Owner(context.Background(), srv.client(dir), dir, a, cockpitapi.RoomOwnerRequest{Request: "q2"}, func(p []string) bool { plan = p; return false }); !errors.Is(err, ErrNotConfirmed) {
		t.Fatal(err)
	}
	got := strings.Join(plan, "\n")
	for _, want := range []string{"members: db", "invite: @impl-b on m-1 in r: tests", "Approving makes @planner the room's lead", "Each invite opens with a line"} {
		if !strings.Contains(got, want) {
			t.Errorf("plan\n%s\nlacks %q", got, want)
		}
	}
}

// The invite action's reply carries the code: the owner is told the line to paste.
func TestOwnerInvitePrintsTheStartLine(t *testing.T) {
	srv := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites)
	srv.answer = `{"room":"r1","invites":[{"id":"inv-1","room":"r1","status":"open","code":"c0de-1","seat":"alpha","machine_id":"m-1"}]}`
	a, _ := FindOwnerAction("invite")
	dir := t.TempDir()
	req := cockpitapi.RoomOwnerRequest{Room: "r1", Seat: "alpha", Invites: []cockpitapi.InviteSpec{{Seat: "alpha", MachineID: "m-1"}}}
	out, err := Owner(context.Background(), srv.client(dir), dir, a, req, yes)
	if err != nil {
		t.Fatal(err)
	}
	done := a.Done(req, out)
	if !strings.Contains(done, `Paste this line into a new session: Join room r1 as @alpha: call room_manage(action="accept", code="c0de-1") and follow its NEXT line.`) {
		t.Errorf("invite said %q", done)
	}
	if srv.bodies[0] != `{"invites":[{"machine_id":"m-1","seat":"alpha"}],"room":"r1","seat":"alpha"}` {
		t.Errorf("invite sent %s", srv.bodies[0])
	}
}

// The 1.8 actions are refused with nothing sent on a Cockpit without their
// capability, each naming it, and sent on one with it.
func TestOwnerContract18ActionsNeedTheirCapability(t *testing.T) {
	zero := 0
	cases := []struct {
		verb, capability string
		req              cockpitapi.RoomOwnerRequest
	}{
		{"discuss", cockpitapi.CapabilityRoomsDiscussion, cockpitapi.RoomOwnerRequest{Room: "r1", Minutes: &zero}},
		{"set-alias", cockpitapi.CapabilityRoomsAlias, cockpitapi.RoomOwnerRequest{Seat: "alpha", Alias: "reviewer"}},
	}
	old := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites)
	for _, c := range cases {
		a, _ := FindOwnerAction(c.verb)
		dir := t.TempDir()
		if _, err := Owner(context.Background(), old.client(dir), dir, a, c.req, yes); err == nil || !strings.Contains(err.Error(), c.capability) {
			t.Errorf("%s on a 1.7 Cockpit: %v, want a refusal naming %s", c.verb, err, c.capability)
		}
		cur := newOwnerServer(t, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, c.capability)
		dir = t.TempDir()
		if _, err := Owner(context.Background(), cur.client(dir), dir, a, c.req, yes); err != nil || len(cur.calls) != 1 {
			t.Errorf("%s on a Cockpit with %s: %v, calls %v", c.verb, c.capability, err, cur.calls)
		}
	}
	if len(old.calls) != 0 {
		t.Errorf("1.8 actions reached a 1.7 Cockpit: %v", old.calls)
	}
}

// A send that mentions @all says what @all does: every member takes a turn on
// a Cockpit with rooms.all, and on one without it, that @all wakes no one.
func TestOwnerSendPlanSaysWhatAllDoes(t *testing.T) {
	send, _ := FindOwnerAction("send")
	req := cockpitapi.RoomOwnerRequest{Room: "r1", ID: "own-1", Text: "@all and @beta: please read"}
	for _, c := range []struct {
		caps []string
		want string
	}{
		{[]string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsAll}, "It mentions @all: every member of the room that has a session and is not muted takes a turn."},
		{[]string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner}, "This Cockpit does not offer @all (capability rooms.all): @all and @here wake no one."},
	} {
		srv := newOwnerServer(t, c.caps...)
		dir := t.TempDir()
		var shown []string
		_, _ = Owner(context.Background(), srv.client(dir), dir, send, req, func(p []string) bool { shown = p; return false })
		got := strings.Join(shown, "\n")
		if !strings.Contains(got, c.want) || !strings.Contains(got, "It mentions @beta:") || strings.Contains(got, "@all,") {
			t.Errorf("caps %v: plan\n%s\nwant %q and @beta listed alone", c.caps, got, c.want)
		}
	}
	here := cockpitapi.RoomOwnerRequest{Room: "r1", ID: "own-2", Text: "@here look"}
	if got := strings.Join(send.Plan(here, nil, nil), "\n"); !strings.Contains(got, "It mentions @all") || strings.Contains(got, "no turn starts") {
		t.Errorf("@here plan: %q, want it read as @all", got)
	}
}
