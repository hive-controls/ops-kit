package cockpit_test

// The rooms families (capabilities rooms and rooms.owner, contracts 1.5 and 1.6).
//
// Every case drives the real client of this package, and uses a raw request only
// where no client method reaches the behaviour (the owner actions, the paging of
// the transcript route, a request the client refuses to send). A case body is
// written against testT, so conformance_rooms_selftest_test.go can run each one
// against a small in-test server that breaks exactly one rule and see it fail.
//
// A room can only be made by its owner (RoomOwnerCreate), so the cases that need
// a room arrange it through the admin tier and are skipped, as "needs
// rooms.owner", against a server that advertises rooms alone. The cases that need
// no room (seat take, tier and machine-binding refusals) run with rooms alone.
//
// What the rooms families do not cover, and why: the seat routes join, leave,
// pass, pin, react and request/confirm, and the listed read, are not exercised
// (their rules are the generic ones of the tier matrix); the rooms wake event of
// a post is not asserted (the stream family checks only that a stale cursor is
// answered with one wake per type, rooms and relay included); the budget and
// mute owner actions have no case here (force_turn has one, for contract 1.6's
// forced turn, and dismiss is exercised by the ask case); a seat's MachineID of a
// malformed form is not checked on take (a seat is not readable, so what was
// stored cannot be observed); and neither the 20-minute expiry of a running turn
// nor the 24-hour cancellation of a queued turn whose seat has not checked in
// (RoomTurn) is driven, since the contract gives a client no way to move a
// server's clock and a run cannot wait that long.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// roomCase is one case of a rooms family: the capabilities it needs and its body.
type roomCase struct {
	name string
	caps []string
	run  func(s *suite, t testT)
}

// runRoomCases starts each case through suite.sub, skipping those whose
// capabilities the server does not advertise.
func (s *suite) runRoomCases(t *testing.T, cases []roomCase) {
	for _, c := range cases {
		s.sub(t, c.name, func(t *testing.T) {
			if m := s.missing(c.caps); len(m) > 0 {
				s.skip(t, needs(m[0]))
			}
			c.run(s, t)
		})
	}
}

func (s *suite) roomsFamily(t *testing.T)      { s.runRoomCases(t, s.roomCases()) }
func (s *suite) roomsOwnerFamily(t *testing.T) { s.runRoomCases(t, s.roomsOwnerCases()) }

// roomsRooms is the capability set of a case that needs a room: the room is
// arranged with the owner actions.
var roomsRooms = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner}

func (s *suite) roomCases() []roomCase {
	rooms := []string{cockpitapi.CapabilityRooms}
	return []roomCase{
		{"seat-take-resumes-per-session", rooms, (*suite).caseSeatTake},
		{"seat-routes-refuse-the-wrong-tier-and-machine", rooms, (*suite).caseSeatTiers},
		{"reserved-handles-are-refused", rooms, (*suite).caseReservedHandles},
		{"a-create-request-shows-what-it-proposes", rooms, (*suite).caseRequestProposal},
		{"post-is-idempotent", roomsRooms, (*suite).casePostIdempotent},
		{"only-a-seats-own-read-moves-its-cursor", roomsRooms, (*suite).caseReadCursors},
		{"a-seat-read-returns-the-newest-unread-and-counts-the-rest", roomsRooms, (*suite).caseReadSkipped},
		{"messages-pages", roomsRooms, (*suite).caseMessagesPages},
		{"detail-carries-seat-state-and-budget", roomsRooms, (*suite).caseDetail},
		{"an-ask-to-the-owner-is-answered-by-a-mention-or-dismissed", roomsRooms, (*suite).caseAsk},
		{"relay-claim-and-done", roomsRooms, (*suite).caseRelay},
		{"relay-claim-epoch-and-skew", roomsRooms, (*suite).caseRelayEpoch},
		{"wait-is-held-and-capped", roomsRooms, (*suite).caseWait},
		{"size-limits", roomsRooms, (*suite).caseSizeLimits},
	}
}

func (s *suite) roomsOwnerCases() []roomCase {
	owner := []string{cockpitapi.CapabilityRoomsOwner}
	return []roomCase{
		{"owner-actions-are-admin-or-human-only", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseOwnerTiers},
		{"owner-arranges-rooms-and-sends", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseOwnerArrange},
		{"owner-pause-and-close", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseOwnerPauseClose},
		{"owner-actions-with-a-human-session", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseOwnerHuman},
		{"a-forced-turn-starts-with-nothing-unread", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseForcedTurn},
		{"a-closed-room-refuses-owner-actions-but-close-and-dismiss", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseClosedRoomRefuses},
		{"close-remove-and-leave-end-a-running-turn", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseEndsRunningTurn},
		{"confirming-a-create-skips-seats-deleted-since", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseConfirmSkipsDeletedSeats},
		{"deleting-a-seat-denies-its-pending-requests", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseDeleteSeatDeniesRequests},
		{"approving-a-request-wakes-the-seat-that-asked", append([]string{cockpitapi.CapabilityRooms}, owner...), (*suite).caseApprovalWakesTheAsker},
	}
}

// roomTierProbes are the raw probes of the rooms family: every route a seat or
// the read tier calls, with an empty body.
func roomTierProbes() []tierProbe {
	body := []byte(`{}`)
	probes := []tierProbe{{http.MethodGet, cockpitapi.RouteRooms, nil, false}}
	for _, route := range []string{
		cockpitapi.RouteRoomsSeatsTake, cockpitapi.RouteRoomsPost, cockpitapi.RouteRoomsRead, cockpitapi.RouteRoomsBrief,
		cockpitapi.RouteRoomsBusy, cockpitapi.RouteRoomsWait, cockpitapi.RouteRoomsRelayClaim, cockpitapi.RouteRoomsRelayDone,
	} {
		probes = append(probes, tierProbe{http.MethodPost, route, body, true})
	}
	return probes
}

// roomsTierOps are the client calls of the tier matrix for the rooms routes.
func (s *suite) roomsTierOps() []tierOp {
	return []tierOp{
		{name: "rooms-list", call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			_, err := c.ListRooms(ctx, s.uniq("tier-seat"), false)
			return err
		}},
		{name: "rooms-take-seat", write: true, call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			resp, err := c.TakeSeat(ctx, s.takeRequest(s.uniq("tier-repo"), s.uniq("tier-sess"), cockpitapi.WakeKindPoll))
			if err == nil {
				s.trackSeat(resp.Seat.Handle)
			}
			return err
		}},
	}
}

// ---- arrangement ----------------------------------------------------------

// takeRequest is a seat registration of this run's machine for one session.
func (s *suite) takeRequest(repo, session, wake string) cockpitapi.TakeSeatRequest {
	req := cockpitapi.TakeSeatRequest{Repo: repo, MachineID: s.machineID, Runtime: "conformance", SessionID: session, WakeKind: wake}
	if wake == cockpitapi.WakeKindT3 {
		req.WakeAddress = "thread-" + session
	}
	return req
}

// newSeat takes a fresh seat (its own repo and session) and returns its handle.
func (s *suite) newSeat(t testT, wake string) string {
	t.Helper()
	resp, err := s.machineClient().TakeSeat(s.ctx(t), s.takeRequest(s.uniq("repo"), s.uniq("sess"), wake))
	if err != nil {
		t.Fatalf("TakeSeat: %v", err)
	}
	if resp.Seat.Handle == "" {
		t.Fatalf("TakeSeat answered no handle: %+v", resp)
	}
	s.trackSeat(resp.Seat.Handle)
	return resp.Seat.Handle
}

// trackSeat and trackRoom remember what the run made, for cleanupRooms.
func (s *suite) trackSeat(handle string) {
	s.madeMu.Lock()
	s.madeSeats = append(s.madeSeats, handle)
	s.madeMu.Unlock()
}

func (s *suite) trackRoom(id string) {
	s.madeMu.Lock()
	s.madeRooms = append(s.madeRooms, id)
	s.madeMu.Unlock()
}

// quiet sends one request and returns the status and body, for the cleanup, which
// has no test to fail: it is best effort and a refusal is only logged by its caller.
func (s *suite) quiet(token, method, route string, body any) (int, []byte) {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, s.url+route, rd)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.raw.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, out
}

// cleanupRooms ends what the run made on a live server: for each room it made, the
// turns still running are ended (a pass by the seat, a failed relay done), then the
// room is closed; then each seat it made is deleted. It runs when the run ends,
// after a failure too. Rooms and seats can only be removed through the owner
// actions, so without rooms.owner there is nothing it can do (and no case that
// makes a room has run).
func (s *suite) cleanupRooms() {
	s.madeMu.Lock()
	rooms, seats := append([]string(nil), s.madeRooms...), append([]string(nil), s.madeSeats...)
	s.madeRooms, s.madeSeats = nil, nil
	s.madeMu.Unlock()
	if !s.has(cockpitapi.CapabilityRoomsOwner) {
		return
	}
	owner := func(action string, req cockpitapi.RoomOwnerRequest) {
		s.quiet(s.admin, http.MethodPost, cockpitapi.RouteRoomsOwner+"/"+action, req)
	}
	for _, room := range rooms {
		if status, raw := s.quiet(s.read, http.MethodGet, cockpitapi.RouteRooms+"/"+url.PathEscape(room), nil); status == http.StatusOK {
			var d cockpitapi.RoomDetailResponse
			if json.Unmarshal(raw, &d) == nil {
				for _, tu := range d.Turns {
					if tu.Status != cockpitapi.TurnRunning {
						continue
					}
					s.quiet(s.machine, http.MethodPost, cockpitapi.RouteRoomsPass, cockpitapi.RoomTarget{Room: room, Seat: tu.Seat})
					s.quiet(s.machine, http.MethodPost, cockpitapi.RouteRoomsRelayDone, cockpitapi.RelayDonePayload{TurnID: tu.ID, MachineID: s.machineID, Reason: "conformance cleanup"})
				}
			}
		}
		owner(cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	}
	for _, seat := range seats {
		owner(cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: seat})
	}
}

// ownerRaw posts one owner action with the given token.
func (s *suite) ownerRaw(t testT, token, action string, req cockpitapi.RoomOwnerRequest, hdr map[string]string) rawResp {
	t.Helper()
	r := s.doRaw(t, token, http.MethodPost, cockpitapi.RouteRoomsOwner+"/"+action, mustJSON(t, req), hdr)
	if action == cockpitapi.RoomOwnerCreate && r.Status >= 200 && r.Status <= 299 {
		// Every room the run makes, whoever asked for it, is closed when the run ends.
		var out cockpitapi.RoomOwnerResponse
		if json.Unmarshal(r.Body, &out) == nil && out.Room != "" {
			s.trackRoom(out.Room)
		}
	}
	return r
}

// owner posts one owner action as the admin tier and requires success.
func (s *suite) owner(t testT, action string, req cockpitapi.RoomOwnerRequest) cockpitapi.RoomOwnerResponse {
	t.Helper()
	r := s.ownerRaw(t, s.admin, action, req, nil)
	if r.Status < 200 || r.Status > 299 {
		t.Fatalf("owner %s: status %d, want 2xx: %s", action, r.Status, clip(r.Body))
	}
	var out cockpitapi.RoomOwnerResponse
	mustUnmarshal(t, r.Body, &out)
	return out
}

// newRoom makes a listed-or-not room with the members, and returns its id.
func (s *suite) newRoom(t testT, members ...string) string {
	t.Helper()
	out := s.owner(t, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: s.uniq("room"), Purpose: "conformance", Members: members})
	if out.Room == "" {
		t.Fatal("create answered no room id")
	}
	return out.Room
}

// say sends an owner message and returns its seq.
func (s *suite) say(t testT, room, text string) int {
	t.Helper()
	out := s.owner(t, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, Text: text, ID: s.uniq("say")})
	if out.Seq < 1 {
		t.Fatalf("send answered seq %d", out.Seq)
	}
	return out.Seq
}

func target(room, seat string) cockpitapi.RoomTarget {
	return cockpitapi.RoomTarget{Room: room, Seat: seat}
}

func msgText(m cockpitapi.RoomMessageRecord) string {
	if m.Body != "" {
		return m.Body
	}
	return m.Text
}

func texts(ms []cockpitapi.RoomMessageRecord) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, msgText(m))
	}
	return out
}

func seqs(ms []cockpitapi.RoomMessageRecord) []int {
	out := make([]int, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Seq)
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// transcript reads the whole transcript with the read tier, newest page first
// request of the maximum size (a test room is far smaller).
func (s *suite) transcript(t testT, room string) cockpitapi.RoomMessagesResponse {
	t.Helper()
	out, err := s.readClient().GetRoomMessages(s.ctx(t), room, cockpit.RoomMessagesQuery{Limit: cockpitapi.RoomMessagesMaxLimit})
	if err != nil {
		t.Fatalf("GetRoomMessages(%s): %v", room, err)
	}
	return out
}

// countText counts the messages of the transcript with exactly this text.
func (s *suite) countText(t testT, room, text string) int {
	t.Helper()
	n := 0
	for _, m := range s.transcript(t, room).Messages {
		if msgText(m) == text {
			n++
		}
	}
	return n
}

func (s *suite) detail(t testT, room string) cockpitapi.RoomDetailResponse {
	t.Helper()
	d, err := s.readClient().GetRoom(s.ctx(t), room)
	if err != nil {
		t.Fatalf("GetRoom(%s): %v", room, err)
	}
	return d
}

func memberState(d cockpitapi.RoomDetailResponse, handle string) string {
	for _, m := range d.Members {
		if m.Handle == handle {
			return m.State
		}
	}
	return ""
}

func turnOf(d cockpitapi.RoomDetailResponse, id int64) (cockpitapi.RoomTurn, bool) {
	for _, tu := range d.Turns {
		if tu.ID == id {
			return tu, true
		}
	}
	return cockpitapi.RoomTurn{}, false
}

func turnIDOf(t testT, rt cockpitapi.RelayTurn) int64 {
	t.Helper()
	switch v := rt.TurnID.(type) {
	case float64:
		return int64(v)
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("turn_id %q is not a number", v)
		}
		return n
	}
	t.Fatalf("turn_id is %T(%v), want a JSON integer", rt.TurnID, rt.TurnID)
	return 0
}

// ---- cases ----------------------------------------------------------------

func (s *suite) caseSeatTake(t testT) {
	c := s.machineClient()
	repo, session := s.uniq("repo"), s.uniq("sess")
	req := s.takeRequest(repo, session, cockpitapi.WakeKindPoll)
	first, err := c.TakeSeat(s.ctx(t), req)
	if err != nil {
		t.Fatalf("TakeSeat: %v", err)
	}
	if first.Seat.Handle == "" || first.Created == nil || !*first.Created {
		t.Fatalf("a new session: %+v, want a handle and created=true", first)
	}
	s.trackSeat(first.Seat.Handle)
	// The same session takes the same seat back.
	again, err := c.TakeSeat(s.ctx(t), req)
	if err != nil {
		t.Fatalf("TakeSeat again: %v", err)
	}
	if again.Seat.Handle != first.Seat.Handle || again.Created == nil || *again.Created {
		t.Errorf("the same session: %+v, want handle %q and created=false", again, first.Seat.Handle)
	}
	// Another session of the same repo is another seat, never the first one.
	other := req
	other.SessionID = s.uniq("sess")
	second, err := c.TakeSeat(s.ctx(t), other)
	if err != nil {
		t.Fatalf("TakeSeat of a second session: %v", err)
	}
	s.trackSeat(second.Seat.Handle)
	if second.Seat.Handle == "" || second.Seat.Handle == first.Seat.Handle || second.Created == nil || !*second.Created {
		t.Errorf("a second session of one repo: %+v, want a new handle (not %q) and created=true", second, first.Seat.Handle)
	}
	// A handle named by a session that does not hold it is refused while its
	// holder is live.
	steal := other
	steal.SessionID = s.uniq("sess")
	steal.Handle = first.Seat.Handle
	_, err = c.TakeSeat(s.ctx(t), steal)
	refusedWith(t, err, http.StatusConflict)
	classified(t, err, cockpit.DeadLetter, cockpit.RowRefused)
	// A machine token takes seats only for its own machine.
	foreign := req
	foreign.MachineID = s.uniq("other-machine")
	foreign.SessionID = s.uniq("sess")
	_, err = c.TakeSeat(s.ctx(t), foreign)
	refusedWith(t, err, http.StatusForbidden)
	classified(t, err, cockpit.DeadLetter, cockpit.RowStop)
}

func (s *suite) caseSeatTiers(t testT) {
	// The tier of every seat route (no credential, an unknown one, the read tier) is
	// checked by the tier probes (roomTierProbes). Here is what is bound to a
	// machine: a seat of another machine is acted on by the admin tier, never by
	// this machine's token.
	otherMachine := s.uniq("other-machine")
	admin := s.client(clientSpec{tag: "rooms-admin", read: s.admin, ingest: s.admin, machineID: s.machineID})
	req := s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	req.MachineID = otherMachine
	resp, err := admin.TakeSeat(s.ctx(t), req)
	if err != nil {
		t.Fatalf("an admin-tier take for another machine's seat: %v", err)
	}
	handle := resp.Seat.Handle
	s.trackSeat(handle)
	mine := s.machineClient()
	_, err = mine.WaitRoom(s.ctx(t), handle, 1)
	refusedWith(t, err, http.StatusForbidden)
	classified(t, err, cockpit.DeadLetter, cockpit.RowStop)
	_, err = mine.BusyRoom(s.ctx(t), cockpitapi.RoomTarget{Seat: handle}, 5, false)
	refusedWith(t, err, http.StatusForbidden)
	if _, err := admin.BusyRoom(s.ctx(t), cockpitapi.RoomTarget{Seat: handle}, 0, true); err != nil {
		t.Errorf("the admin tier was refused on another machine's seat: %v", err)
	}
	// An unknown seat is not found.
	_, err = mine.BusyRoom(s.ctx(t), cockpitapi.RoomTarget{Seat: s.uniq("no-such-seat")}, 0, true)
	if ae := refusedWith(t, err, 0); ae.StatusCode != http.StatusNotFound && ae.StatusCode != http.StatusForbidden {
		t.Errorf("an unknown seat: status %d, want 404 (or 403)", ae.StatusCode)
	}
}

// caseReservedHandles: no seat takes a reserved handle (cockpitapi.ReservedHandle),
// as its handle or its alias, and the default handle a server makes is never one,
// even for a repository named like one.
func (s *suite) caseReservedHandles(t testT) {
	c := s.machineClient()
	for _, h := range []string{cockpitapi.OwnerMention, "all", "here", "you"} {
		for _, field := range []string{"handle", "alias"} {
			req := s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
			if field == "handle" {
				req.Handle = h
			} else {
				req.Alias = h
			}
			resp, err := c.TakeSeat(s.ctx(t), req)
			if err == nil {
				s.trackSeat(resp.Seat.Handle)
				t.Errorf("a seat took the reserved %s %q: %+v", field, h, resp.Seat)
				continue
			}
			refusedWith(t, err, http.StatusBadRequest)
		}
	}
	resp, err := c.TakeSeat(s.ctx(t), s.takeRequest("you", s.uniq("sess"), cockpitapi.WakeKindPoll))
	if err != nil {
		t.Fatalf("TakeSeat for a repository named \"you\": %v", err)
	}
	s.trackSeat(resp.Seat.Handle)
	if resp.Seat.Handle == "" || cockpitapi.ReservedHandle(resp.Seat.Handle) {
		t.Errorf("the default handle for a repository named \"you\" is %q, want one that is not reserved", resp.Seat.Handle)
	}
}

// caseRequestProposal: a create request shows its purpose and proposed members in
// the requests list, and (with rooms.owner) in the request an owner action
// decides, so the owner sees what they approve. The request is denied at the end
// when the server offers that; otherwise it expires.
func (s *suite) caseRequestProposal(t testT) {
	asker, member := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	purpose := s.uniq("purpose")
	c := s.machineClient()
	resp, err := c.RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{
		RoomTarget: cockpitapi.RoomTarget{Seat: asker},
		Kind:       cockpitapi.RequestKindCreate,
		Name:       s.uniq("proposed"),
		Purpose:    purpose,
		Members:    []string{member},
		Note:       "conformance",
	})
	if err != nil {
		t.Fatalf("RequestRoom: %v", err)
	}
	id := resp.Request.ID
	if id == "" || resp.Request.Status != cockpitapi.RequestStatusPending {
		t.Fatalf("a create request answered %+v, want an id and status %q", resp.Request, cockpitapi.RequestStatusPending)
	}
	proposes := func(where string, r cockpitapi.RoomRequestSummary) {
		t.Helper()
		if r.Purpose != purpose || !sameStrings(r.Members, []string{member}) {
			t.Errorf("%s shows purpose %q and members %v, want %q and [%s]", where, r.Purpose, r.Members, purpose, member)
		}
	}
	reqs, err := s.readClient().ListRoomRequests(s.ctx(t), asker)
	if err != nil {
		t.Fatalf("ListRoomRequests: %v", err)
	}
	found := false
	for _, r := range reqs {
		if r.ID == id {
			found = true
			proposes("the requests list", r)
		}
	}
	if !found {
		t.Fatalf("request %s is not among the seat's requests: %+v", id, reqs)
	}
	if !s.has(cockpitapi.CapabilityRoomsOwner) {
		return
	}
	denied := s.owner(t, cockpitapi.RoomOwnerDenyRequest, cockpitapi.RoomOwnerRequest{Request: id, Reason: "conformance"})
	if denied.Request == nil || denied.Request.ID != id || denied.Request.Status != cockpitapi.RequestStatusDenied {
		t.Fatalf("deny_request answered %+v, want request %s denied", denied.Request, id)
	}
	proposes("the request deny_request decided", *denied.Request)
}

// flakyOnce is a transport that delivers the first POST of route to the server,
// throws the answer away and reports a network error, so the client's one retry
// of a post is exercised against a server that already stored the first.
type flakyOnce struct {
	base  http.RoundTripper
	route string
	mu    sync.Mutex
	hit   bool
}

func (f *flakyOnce) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	first := !f.hit && req.Method == http.MethodPost && req.URL.Path == f.route
	if first {
		f.hit = true
	}
	f.mu.Unlock()
	resp, err := f.base.RoundTrip(req)
	if first && err == nil {
		resp.Body.Close()
		return nil, errors.New("conformance: the answer was lost")
	}
	return resp, err
}

func (s *suite) casePostIdempotent(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	c := s.machineClient()
	post := func(id, text string) (cockpitapi.PostRoomResponse, error) {
		return c.PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: id, Text: text, Doing: "testing"})
	}
	id, text := s.uniq("post"), s.uniq("hello")
	first, err := post(id, text)
	if err != nil || first.Seq < 1 || first.Duplicate {
		t.Fatalf("first post: %+v, %v; want a seq and no duplicate", first, err)
	}
	again, err := post(id, text)
	if err != nil || !again.Duplicate || again.Seq != first.Seq {
		t.Errorf("a repeat of the same id and text: %+v, %v; want duplicate=true and seq %d", again, err, first.Seq)
	}
	_, err = post(id, text+" changed")
	refusedWith(t, err, http.StatusConflict)
	if n := s.countText(t, room, text); n != 1 {
		t.Errorf("the message is stored %d times after a repeat, want once", n)
	}
	// The client's own retry: the server stores the first post, the answer is lost,
	// and the client sends the same id again.
	lost := s.uniq("retry")
	flaky := &flakyOnce{base: s.rec.transport("flaky"), route: cockpitapi.RouteRoomsPost}
	fc := s.client(clientSpec{tag: "flaky", read: s.read, ingest: s.machine, machineID: s.machineID, wrap: func(http.RoundTripper) http.RoundTripper { return flaky }})
	resp, err := fc.PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("id"), Text: lost, Doing: "testing"})
	if err != nil || !resp.Duplicate {
		t.Errorf("a post whose first answer was lost: %+v, %v; want the retry answered duplicate=true", resp, err)
	}
	if n := s.countText(t, room, lost); n != 1 {
		t.Errorf("the message of a retried post is stored %d times, want once", n)
	}
}

func (s *suite) caseReadCursors(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	c := s.machineClient()
	read := func(extra func(*cockpitapi.ReadRoomRequest)) cockpitapi.ReadRoomResponse {
		t.Helper()
		req := cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat)}
		if extra != nil {
			extra(&req)
		}
		resp, err := c.ReadRoom(s.ctx(t), req)
		if err != nil {
			t.Fatalf("ReadRoom: %v", err)
		}
		return resp
	}
	one, two := s.uniq("one"), s.uniq("two")
	s.say(t, room, one)
	s.say(t, room, two)
	if got := texts(read(nil).Messages); !contains(got, one) || !contains(got, two) {
		t.Fatalf("the seat's first read returned %q, want both owner messages", got)
	}
	if got := read(nil).Messages; len(got) != 0 {
		t.Errorf("the seat's second read returned %q, want none: its own read moved its cursor", texts(got))
	}
	three := s.uniq("three")
	s.say(t, room, three)
	zero := 0
	// A peek returns messages and moves nothing.
	if got := read(func(r *cockpitapi.ReadRoomRequest) { r.SinceSeq = &zero }); !contains(texts(got.Messages), three) {
		t.Errorf("a peek from seq 0 returned %q, want the room's history including %q", texts(got.Messages), three)
	}
	read(func(r *cockpitapi.ReadRoomRequest) { r.Headers = true })
	if got := texts(read(nil).Messages); !sameStrings(got, []string{three}) {
		t.Errorf("after two peeks the seat's read returned %q, want only %q: a peek moved the cursor", got, three)
	}
	// A person reading the room moves no seat's cursor: the GETs with every tier
	// that may read, and a read of the room's detail.
	four := s.uniq("four")
	s.say(t, room, four)
	for _, tok := range []string{s.read, s.machine, s.admin} {
		gc := s.client(clientSpec{tag: "rooms-human", read: tok, machineID: s.machineID})
		if _, err := gc.GetRoomMessages(s.ctx(t), room, cockpit.RoomMessagesQuery{}); err != nil {
			t.Fatalf("GetRoomMessages: %v", err)
		}
		if _, err := gc.GetRoom(s.ctx(t), room); err != nil {
			t.Fatalf("GetRoom: %v", err)
		}
	}
	if s.login != "" {
		cookie, _ := s.signedIn(t)
		for _, route := range []string{cockpitapi.RouteRooms + "/" + url.PathEscape(room) + cockpitapi.RoomsMessagesSuffix, cockpitapi.RouteRooms + "/" + url.PathEscape(room)} {
			if r := s.doRaw(t, "", http.MethodGet, route, nil, cookie); r.Status != http.StatusOK {
				t.Errorf("GET %s with a human session: status %d, want 200", route, r.Status)
			}
		}
	}
	if got := texts(read(nil).Messages); !sameStrings(got, []string{four}) {
		t.Errorf("after a person read the room the seat's read returned %q, want %q: a GET moved a cursor", got, four)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (s *suite) caseReadSkipped(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	const extra = 3
	total := cockpitapi.RoomReadMaxUnread + extra
	var all []string
	for i := 0; i < total; i++ {
		text := s.uniq("m" + strconv.Itoa(i))
		all = append(all, text)
		s.say(t, room, text)
	}
	resp, err := s.machineClient().ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat)})
	if err != nil {
		t.Fatalf("ReadRoom: %v", err)
	}
	got := texts(resp.Messages)
	if len(got) > cockpitapi.RoomReadMaxUnread {
		t.Fatalf("a seat read returned %d messages, want at most %d", len(got), cockpitapi.RoomReadMaxUnread)
	}
	newest := all[total-cockpitapi.RoomReadMaxUnread:]
	for _, want := range newest {
		if !contains(got, want) {
			t.Errorf("the newest unread %q is missing from the read: it returns the newest %d", want, cockpitapi.RoomReadMaxUnread)
			break
		}
	}
	if resp.Skipped < extra {
		t.Errorf("skipped = %d, want at least %d (the unread messages left out)", resp.Skipped, extra)
	}
}

func (s *suite) caseMessagesPages(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	var say []string
	for i := 0; i < 5; i++ {
		say = append(say, s.uniq("p"+strconv.Itoa(i)))
		s.say(t, room, say[i])
	}
	rc := s.readClient()
	page := func(q cockpit.RoomMessagesQuery) cockpitapi.RoomMessagesResponse {
		t.Helper()
		out, err := rc.GetRoomMessages(s.ctx(t), room, q)
		if err != nil {
			t.Fatalf("GetRoomMessages(%+v): %v", q, err)
		}
		return out
	}
	ascending := func(name string, ms []cockpitapi.RoomMessageRecord) {
		t.Helper()
		for i := 1; i < len(ms); i++ {
			if ms[i].Seq <= ms[i-1].Seq {
				t.Errorf("%s: seqs %v are not strictly ascending", name, seqs(ms))
				return
			}
		}
	}
	all := page(cockpit.RoomMessagesQuery{})
	ascending("default page", all.Messages)
	var mine []cockpitapi.RoomMessageRecord
	for _, m := range all.Messages {
		if contains(say, msgText(m)) {
			mine = append(mine, m)
		}
	}
	if !sameStrings(texts(mine), say) {
		t.Fatalf("the default page holds %q, want the five messages in order %q", texts(mine), say)
	}
	last := all.Messages[len(all.Messages)-1].Seq
	if all.LastSeq != last {
		t.Errorf("last_seq = %d, want the newest seq %d", all.LastSeq, last)
	}
	if all.HasMoreBefore {
		t.Errorf("has_more_before is set on a page that holds the whole room")
	}

	// limit: the newest messages, still ascending, with older ones reported.
	newest := page(cockpit.RoomMessagesQuery{Limit: 2})
	if len(newest.Messages) != 2 || newest.Messages[1].Seq != last || newest.LastSeq != last {
		t.Fatalf("limit=2 returned seqs %v (last_seq %d), want the newest two ending at %d", seqs(newest.Messages), newest.LastSeq, last)
	}
	ascending("limit=2", newest.Messages)
	if !newest.HasMoreBefore {
		t.Errorf("limit=2 on a longer room: has_more_before is false")
	}
	// before_seq: older than the cursor, the newest of those.
	cur := newest.Messages[0].Seq
	older := page(cockpit.RoomMessagesQuery{BeforeSeq: &cur, Limit: 2})
	if len(older.Messages) == 0 {
		t.Fatalf("before_seq=%d returned nothing", cur)
	}
	for _, m := range older.Messages {
		if m.Seq >= cur {
			t.Errorf("before_seq=%d returned seq %d", cur, m.Seq)
		}
	}
	ascending("before_seq", older.Messages)
	if older.Messages[len(older.Messages)-1].Seq != cur-1 {
		t.Errorf("before_seq=%d returned seqs %v, want the newest of those older (ending at %d)", cur, seqs(older.Messages), cur-1)
	}
	if first := older.Messages[0].Seq; older.HasMoreBefore != (first > all.Messages[0].Seq) {
		t.Errorf("before_seq page %v: has_more_before = %v, want %v (the room holds older messages down to seq %d)", seqs(older.Messages), older.HasMoreBefore, first > all.Messages[0].Seq, all.Messages[0].Seq)
	}
	oldest := all.Messages[0].Seq
	start := page(cockpit.RoomMessagesQuery{BeforeSeq: &cur, Limit: cur - oldest})
	if start.HasMoreBefore || len(start.Messages) == 0 || start.Messages[0].Seq != oldest {
		t.Errorf("a before_seq page that reaches the first message: %v, has_more_before = %v, want it false", seqs(start.Messages), start.HasMoreBefore)
	}
	// since_seq: newer than the cursor, oldest first, none left out below the limit.
	from := mine[1].Seq
	newer := page(cockpit.RoomMessagesQuery{SinceSeq: &from})
	if len(newer.Messages) == 0 || newer.Messages[0].Seq <= from {
		t.Fatalf("since_seq=%d returned seqs %v", from, seqs(newer.Messages))
	}
	ascending("since_seq", newer.Messages)
	if newer.HasMoreBefore {
		t.Errorf("has_more_before is set on a since_seq page")
	}
	if len(newer.Messages) != 0 && newer.Messages[len(newer.Messages)-1].Seq != last {
		t.Errorf("since_seq=%d returned seqs %v, want everything after it through %d", from, seqs(newer.Messages), last)
	}
	atEnd := page(cockpit.RoomMessagesQuery{SinceSeq: &last})
	if len(atEnd.Messages) != 0 || atEnd.LastSeq != last {
		t.Errorf("since_seq at the end returned %v (last_seq %d), want none and last_seq %d", seqs(atEnd.Messages), atEnd.LastSeq, last)
	}
	if got := page(cockpit.RoomMessagesQuery{Limit: cockpitapi.RoomMessagesMaxLimit}); len(got.Messages) == 0 {
		t.Errorf("limit=%d (the maximum) returned nothing", cockpitapi.RoomMessagesMaxLimit)
	}

	// Refusals, each in the ErrorBody shape. The client refuses to send both cursors,
	// so those are raw.
	base := cockpitapi.RouteRooms + "/" + url.PathEscape(room) + cockpitapi.RoomsMessagesSuffix
	for name, q := range map[string]string{
		"limit over the maximum": "?limit=" + strconv.Itoa(cockpitapi.RoomMessagesMaxLimit+1),
		"both cursors":           "?since_seq=1&before_seq=9",
		"negative cursor":        "?since_seq=-1",
		"not a number":           "?before_seq=abc",
	} {
		r := s.doRaw(t, s.read, http.MethodGet, base+q, nil, nil)
		if r.Status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, r.Status)
		}
		s.errorBody(t, r, s.read)
	}
	missing := s.doRaw(t, s.read, http.MethodGet, cockpitapi.RouteRooms+"/"+url.PathEscape(s.uniq("no-such-room"))+cockpitapi.RoomsMessagesSuffix, nil, nil)
	if missing.Status != http.StatusNotFound {
		t.Errorf("a room that does not exist: status %d, want 404", missing.Status)
	}
	s.errorBody(t, missing, s.read)
}

func (s *suite) caseDetail(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	out := s.owner(t, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: s.uniq("room"), Members: []string{seat}, Budget: ptr(4)})
	room := out.Room
	before := s.detail(t, room)
	if before.TurnBudget == nil || *before.TurnBudget != 4 {
		t.Errorf("turn_budget = %v, want 4 as created", before.TurnBudget)
	}
	if before.TurnsUsed == nil || *before.TurnsUsed != 0 {
		t.Errorf("turns_used = %v, want 0", before.TurnsUsed)
	}
	var member *cockpitapi.SeatInfo
	for i := range before.Members {
		if before.Members[i].Handle == seat {
			member = &before.Members[i]
		}
	}
	if member == nil {
		t.Fatalf("the seat %q is not among the members %+v", seat, before.Members)
	}
	if !seatStates[member.State] {
		t.Errorf("the member's state is %q, want one of the seat states", member.State)
	}
	if member.WakeKind != cockpitapi.WakeKindPoll {
		t.Errorf("the member's wake_kind is %q, want %q", member.WakeKind, cockpitapi.WakeKindPoll)
	}
	// A contract 1.5 server always sends both the derived state and the stored status.
	if before.Room.State == "" || before.Room.Status == "" {
		t.Errorf("the room has state %q and status %q, want both", before.Room.State, before.Room.Status)
	}
	s.say(t, room, s.uniq("detail"))
	after := s.detail(t, room)
	if after.LastSeq <= before.LastSeq {
		t.Errorf("last_seq did not rise after a message: %d then %d", before.LastSeq, after.LastSeq)
	}
	if got := s.transcript(t, room).LastSeq; got != after.LastSeq {
		t.Errorf("detail last_seq %d differs from the transcript's %d", after.LastSeq, got)
	}
}

var seatStates = map[string]bool{
	cockpitapi.SeatStateMuted: true, cockpitapi.SeatStateWorking: true, cockpitapi.SeatStateWaking: true,
	cockpitapi.SeatStateUnreachable: true, cockpitapi.SeatStateEmpty: true, cockpitapi.SeatStateIdle: true,
}

func ptr[T any](v T) *T { return &v }

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// claim is one relay claim of this run's machine. started is the epoch.
func (s *suite) claim(t testT, started string) ([]cockpitapi.RelayTurn, error) {
	resp, err := s.machineClient().RelayClaim(s.ctx(t), cockpitapi.RelayClaimRequest{
		Label: "conformance", MachineID: s.machineID, RelayStartedAt: started, Repos: []string{}, Runtimes: []string{},
	})
	return resp.Turns, err
}

// turnFor returns the claimed turn for the seat in the room.
func turnFor(turns []cockpitapi.RelayTurn, room, seat string) (cockpitapi.RelayTurn, bool) {
	for _, tu := range turns {
		if tu.Room == room && tu.Handle == seat {
			return tu, true
		}
	}
	return cockpitapi.RelayTurn{}, false
}

func (s *suite) caseRelay(t testT) {
	t3 := s.newSeat(t, cockpitapi.WakeKindT3)
	poll := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, t3, poll)
	epoch := time.Now().UTC().Format(time.RFC3339)
	c := s.machineClient()

	s.say(t, room, "@"+t3+" please look "+s.uniq("t"))
	s.say(t, room, "@"+poll+" and you "+s.uniq("t"))
	// A queued turn is "waking" (it waits to be picked up), not "working".
	if got := memberState(s.detail(t, room), t3); got != cockpitapi.SeatStateWaking {
		t.Errorf("a seat with a queued turn is %q, want %q", got, cockpitapi.SeatStateWaking)
	}
	turns, err := s.claim(t, epoch)
	if err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
	if _, ok := turnFor(turns, room, poll); ok {
		t.Errorf("a claim handed out the turn of a poll seat (%s): only t3 seats are woken by a relay", poll)
	}
	tu, ok := turnFor(turns, room, t3)
	if !ok {
		t.Fatalf("the claim returned %+v, want a turn for %s in %s", turns, t3, room)
	}
	id := turnIDOf(t, tu)
	if id < 1 || id > cockpitapi.MaxRelayTurnID || tu.WakeKind != cockpitapi.WakeKindT3 {
		t.Errorf("the turn is %+v: want a turn_id in [1, MaxRelayTurnID] and wake_kind %q", tu, cockpitapi.WakeKindT3)
	}
	// At most once: the same epoch asking again is not handed the turn again.
	again, err := s.claim(t, epoch)
	if err != nil {
		t.Fatalf("RelayClaim again: %v", err)
	}
	if _, dup := turnFor(again, room, t3); dup {
		t.Errorf("a second claim handed out turn %d again", id)
	}
	if got, ok := turnOf(s.detail(t, room), id); !ok || got.Status != cockpitapi.TurnRunning {
		t.Errorf("after the claim turn %d is %+v (found %v), want running", id, got, ok)
	}
	if got := memberState(s.detail(t, room), t3); got != cockpitapi.SeatStateWorking {
		t.Errorf("a seat with a running turn is %q, want %q", got, cockpitapi.SeatStateWorking)
	}

	done := func(turn int64, machine string, ok bool, reason string) error {
		return c.RelayDone(s.ctx(t), cockpitapi.RelayDonePayload{TurnID: turn, MachineID: machine, OK: ok, Reason: reason})
	}
	if err := done(id, s.machineID, true, ""); err != nil {
		t.Fatalf("RelayDone: %v", err)
	}
	if got, ok := turnOf(s.detail(t, room), id); !ok || got.Status != cockpitapi.TurnSilent {
		t.Errorf("a done with no post leaves turn %d %+v (found %v), want silent", id, got, ok)
	}
	// A stale done (a repeat, or the turn already ended) is answered 2xx and changes nothing.
	if err := done(id, s.machineID, false, "late failure"); err != nil {
		t.Errorf("a stale RelayDone was refused: %v (a repeat must be 2xx so the daemon stops retrying)", err)
	}
	if got, _ := turnOf(s.detail(t, room), id); got.Status != cockpitapi.TurnSilent {
		t.Errorf("a stale done changed turn %d to %q", id, got.Status)
	}
	err = done(cockpitapi.MaxRelayTurnID, s.machineID, true, "")
	refusedWith(t, err, http.StatusNotFound)
	classified(t, err, cockpit.DeadLetter, cockpit.RowStop)

	// A failed turn carries its reason, and another machine's done is refused.
	s.say(t, room, "@"+t3+" second "+s.uniq("t"))
	turns, err = s.claim(t, epoch)
	if err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
	second, ok := turnFor(turns, room, t3)
	if !ok {
		t.Fatalf("the second claim returned %+v, want a turn for %s", turns, t3)
	}
	sid := turnIDOf(t, second)
	err = done(sid, s.uniq("other-machine"), true, "")
	refusedWith(t, err, http.StatusForbidden)
	if err := done(sid, s.machineID, false, "agent crashed"); err != nil {
		t.Fatalf("RelayDone ok=false: %v", err)
	}
	if got, ok := turnOf(s.detail(t, room), sid); !ok || got.Status != cockpitapi.TurnFailed || got.Reason == "" {
		t.Errorf("a failed done leaves turn %d %+v (found %v), want failed with a reason", sid, got, ok)
	}
	// The failed turn waits on the owner until dismissed by its id; a repeat is 2xx.
	failedPrompt := func() bool {
		for _, p := range s.detail(t, room).Prompts {
			if p.Kind == cockpitapi.PromptFailed && p.TurnID == sid {
				return true
			}
		}
		return false
	}
	if !failedPrompt() {
		t.Errorf("failed turn %d is not a prompt of the room", sid)
	}
	for i := 0; i < 2; i++ {
		if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerDismiss, cockpitapi.RoomOwnerRequest{Room: room, TurnID: sid}, nil); r.Status < 200 || r.Status > 299 {
			t.Errorf("dismiss of failed turn %d (try %d): status %d, want 2xx: %s", sid, i+1, r.Status, clip(r.Body))
		}
	}
	if failedPrompt() {
		t.Errorf("failed turn %d is still a prompt after it was dismissed", sid)
	}
}

func (s *suite) caseRelayEpoch(t testT) {
	t3 := s.newSeat(t, cockpitapi.WakeKindT3)
	room := s.newRoom(t, t3)
	epoch := time.Now().UTC().Format(time.RFC3339)
	s.say(t, room, "@"+t3+" run "+s.uniq("t"))
	turns, err := s.claim(t, epoch)
	if err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
	tu, ok := turnFor(turns, room, t3)
	if !ok {
		t.Fatalf("the claim returned %+v, want a turn for %s", turns, t3)
	}
	id := turnIDOf(t, tu)
	// A daemon that restarted claims with a new epoch, which fails the turns it was
	// running; the server compares the string, not any clock.
	restarted := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
	if _, err := s.claim(t, restarted); err != nil {
		t.Fatalf("a claim with a new epoch, 10 minutes in the past, was refused: %v (the server must not compare the epoch with its clock)", err)
	}
	if got, ok := turnOf(s.detail(t, room), id); !ok || got.Status != cockpitapi.TurnFailed || got.Reason == "" {
		t.Errorf("after the epoch changed turn %d is %+v (found %v), want failed with a reason", id, got, ok)
	}
	// An epoch more than five minutes in the future is the one refusal.
	future := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)
	_, err = s.claim(t, future)
	refusedWith(t, err, http.StatusUnprocessableEntity)
	// Leave the machine on a current epoch for the cases after this one.
	if _, err := s.claim(t, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
}

func (s *suite) waitSlackOf() time.Duration {
	if s.waitSlack > 0 {
		return s.waitSlack
	}
	return 3 * time.Second
}

func (s *suite) waitCapOf() time.Duration {
	if s.waitCap > 0 {
		return s.waitCap
	}
	return time.Duration(cockpitapi.RoomWaitMaxSeconds) * time.Second
}

func (s *suite) caseWait(t testT) {
	poll := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, poll)
	c := s.machineClient()
	capWait := s.waitCapOf()

	// Nothing waits: the call is held for the timeout (at most the cap), then empty.
	started := time.Now()
	w, err := c.WaitRoom(s.ctx(t), poll, 1)
	held := time.Since(started)
	if err != nil {
		t.Fatalf("WaitRoom: %v", err)
	}
	if len(w.Waiting) != 0 {
		t.Errorf("a wait with nothing pending answered %v", w.Waiting)
	}
	want := time.Second
	if capWait < want {
		want = capWait
	}
	if held < want/2 {
		t.Errorf("a wait with nothing pending returned after %v, want it held for about %v", held, want)
	}

	// A turn arrives while the call is held: it is answered at once with the room.
	type result struct {
		w   cockpitapi.WatcherInfo
		err error
		at  time.Duration
	}
	ch := make(chan result, 1)
	started = time.Now()
	go func() {
		w, err := c.WaitRoom(context.Background(), poll, 20)
		ch <- result{w, err, time.Since(started)}
	}()
	time.Sleep(200 * time.Millisecond)
	s.say(t, room, "@"+poll+" wake "+s.uniq("t"))
	select {
	case r := <-ch:
		if r.err != nil || !contains(r.w.Waiting, room) {
			t.Errorf("a held wait woken by a turn: %+v, %v; want waiting to name %s", r.w, r.err, room)
		}
		if r.at > capWait+s.waitSlackOf() {
			t.Errorf("a held wait took %v to see a turn that arrived after 200ms", r.at)
		}
	case <-time.After(capWait + s.waitSlackOf() + 2*time.Second):
		t.Fatalf("a held wait did not return when a turn arrived")
	}
	// Level-triggered: the turn still waits, so the next wait names the room at once.
	w, err = c.WaitRoom(s.ctx(t), poll, 5)
	if err != nil || !contains(w.Waiting, room) {
		t.Errorf("a second wait with the turn still queued: %+v, %v; want it named again", w, err)
	}
	// The seat reads, which takes the turn: nothing waits any more.
	if _, err := c.ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, poll)}); err != nil {
		t.Fatalf("ReadRoom: %v", err)
	}
	w, err = c.WaitRoom(s.ctx(t), poll, 1)
	if err != nil || contains(w.Waiting, room) {
		t.Errorf("a wait after the seat read the room: %+v, %v; want it not named", w, err)
	}

	// The hold is capped whatever the timeout asks.
	started = time.Now()
	if _, err := c.WaitRoom(s.ctx(t), poll, 1000); err != nil {
		t.Fatalf("WaitRoom(1000): %v", err)
	}
	if took := time.Since(started); took > capWait+s.waitSlackOf() {
		t.Errorf("a wait asked to hold 1000s took %v, want at most %v (RoomWaitMaxSeconds)", took, capWait)
	}
}

func (s *suite) caseSizeLimits(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	c := s.machineClient()
	post := func(text, doing string) error {
		_, err := c.PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("lim"), Text: text, Doing: doing})
		return err
	}
	pad := func(tag string, n int) string { return tag + strings.Repeat("a", n-len(tag)) }
	last := func() int { return s.transcript(t, room).LastSeq }

	// The boundary is accepted and stored whole; one byte more is 413 and nothing is stored.
	atLimit := pad("limit-"+s.run+"-", cockpitapi.RoomMaxTextBytes)
	if err := post(atLimit, "d"); err != nil {
		t.Fatalf("a post of exactly %d bytes: %v", cockpitapi.RoomMaxTextBytes, err)
	}
	if n := s.countText(t, room, atLimit); n != 1 {
		t.Errorf("a post of exactly %d bytes is stored %d times, want once and whole (a server never truncates)", cockpitapi.RoomMaxTextBytes, n)
	}
	mark := last()
	over := pad("over-"+s.run+"-", cockpitapi.RoomMaxTextBytes+1)
	err := post(over, "d")
	refusedWith(t, err, http.StatusRequestEntityTooLarge)
	classified(t, err, cockpit.DeadLetter, cockpit.RowRefused)
	if last() != mark || s.countText(t, room, over) != 0 {
		t.Errorf("a post over the limit left something stored")
	}
	// The limit counts decoded bytes, not characters.
	wide := strings.Repeat("é", cockpitapi.RoomMaxTextBytes/2)
	if err := post(wide, "d"); err != nil {
		t.Errorf("a post of %d two-byte characters (%d bytes): %v", len(wide)/2, len(wide), err)
	}
	if err := post(wide+"é", "d"); err == nil {
		t.Errorf("a post of %d bytes in %d characters was accepted: the limit counts bytes", len(wide)+2, len(wide)/2+1)
	} else {
		refusedWith(t, err, http.StatusRequestEntityTooLarge)
	}

	if err := post("doing-ok "+s.uniq("x"), strings.Repeat("d", cockpitapi.RoomMaxDoingBytes)); err != nil {
		t.Errorf("a doing of exactly %d bytes: %v", cockpitapi.RoomMaxDoingBytes, err)
	}
	mark = last()
	err = post("doing-over "+s.uniq("x"), strings.Repeat("d", cockpitapi.RoomMaxDoingBytes+1))
	refusedWith(t, err, http.StatusRequestEntityTooLarge)
	if last() != mark {
		t.Errorf("a post with a doing over the limit stored a message")
	}

	brief := func(n int) error {
		_, err := c.BriefRoom(s.ctx(t), target(room, seat), strings.Repeat("b", n))
		return err
	}
	if err := brief(cockpitapi.RoomMaxBriefBytes); err != nil {
		t.Errorf("a brief of exactly %d bytes: %v", cockpitapi.RoomMaxBriefBytes, err)
	}
	refusedWith(t, brief(cockpitapi.RoomMaxBriefBytes+1), http.StatusRequestEntityTooLarge)

	// The owner's message has the same limit, and an oversize one starts no turn.
	r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: s.uniq("lim"), Text: "@" + seat + " " + strings.Repeat("o", cockpitapi.RoomMaxTextBytes)}, nil)
	if r.Status != http.StatusRequestEntityTooLarge {
		t.Errorf("an owner message over the limit: status %d, want 413", r.Status)
	}
	s.errorBody(t, r)
	if d := s.detail(t, room); len(d.Turns) != 0 {
		t.Errorf("a refused owner message started turns: %+v", d.Turns)
	}
}

// ---- rooms.owner ---------------------------------------------------------

func (s *suite) caseOwnerTiers(t testT) {
	body := func() cockpitapi.RoomOwnerRequest {
		return cockpitapi.RoomOwnerRequest{Name: s.uniq("room")}
	}
	garbage := "conf-" + s.run + "-not-a-token-0123456789abcdef"
	none := s.ownerRaw(t, "", cockpitapi.RoomOwnerCreate, body(), nil)
	if none.Status != http.StatusUnauthorized {
		t.Errorf("no credential: status %d, want 401", none.Status)
	}
	s.errorBody(t, none)
	bad := s.ownerRaw(t, garbage, cockpitapi.RoomOwnerCreate, body(), nil)
	if bad.Status != http.StatusUnauthorized {
		t.Errorf("unknown credential: status %d, want 401", bad.Status)
	}
	s.errorBody(t, bad, garbage)
	rejected := body()
	for name, tok := range map[string]string{"read": s.read, "machine": s.machine} {
		r := s.ownerRaw(t, tok, cockpitapi.RoomOwnerCreate, rejected, nil)
		if r.Status != http.StatusForbidden {
			t.Errorf("the %s tier on an owner action: status %d, want 403", name, r.Status)
		}
		s.errorBody(t, r, tok)
	}
	rooms, err := s.readClient().ListRooms(s.ctx(t), "", false)
	if err != nil {
		t.Fatalf("ListRooms: %v", err)
	}
	for _, rm := range rooms {
		if rm.Name == rejected.Name {
			t.Errorf("a refused owner action made the room %q", rm.Name)
		}
	}
	ok := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerCreate, body(), nil)
	if ok.Status < 200 || ok.Status > 299 {
		t.Errorf("the admin tier on an owner action: status %d, want 2xx: %s", ok.Status, clip(ok.Body))
	}
}

func (s *suite) caseOwnerArrange(t testT) {
	a, b := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	name := s.uniq("room")
	made := s.owner(t, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: name, Purpose: "arranged", Members: []string{a}, Listed: true})
	room := made.Room
	if room == "" {
		t.Fatal("create answered no room id")
	}
	rc := s.readClient()
	list, err := rc.ListRooms(s.ctx(t), "", false)
	if err != nil {
		t.Fatalf("ListRooms: %v", err)
	}
	found := false
	for _, rm := range list {
		if rm.ID == room {
			found = true
			if rm.Name != name {
				t.Errorf("the listed room's name is %q, want %q", rm.Name, name)
			}
		}
	}
	if !found {
		t.Errorf("room %s is not in the room list", room)
	}
	if mine, err := rc.ListRooms(s.ctx(t), a, false); err != nil || !hasRoom(mine, room) {
		t.Errorf("the rooms of seat %s: %v, %v; want %s among them", a, roomIDs(mine), err, room)
	}
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: name}, nil); r.Status != http.StatusConflict {
		t.Errorf("a second room with the name %q: status %d, want 409", name, r.Status)
	}
	s.owner(t, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: b})
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: b}, nil); r.Status != http.StatusConflict {
		t.Errorf("adding a seat that is already a member: status %d, want 409", r.Status)
	}
	d := s.detail(t, room)
	var handles []string
	for _, m := range d.Members {
		handles = append(handles, m.Handle)
	}
	if !contains(handles, a) || !contains(handles, b) {
		t.Errorf("the members are %v, want %s and %s", handles, a, b)
	}
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: s.uniq("no-such-seat")}, nil); r.Status != http.StatusNotFound {
		t.Errorf("adding a seat that does not exist: status %d, want 404", r.Status)
	}

	// send is idempotent on its id.
	id, text := s.uniq("send"), s.uniq("hello")
	first := s.owner(t, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: id, Text: text})
	again := s.owner(t, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: id, Text: text})
	if first.Duplicate || first.Seq < 1 || !again.Duplicate || again.Seq != first.Seq {
		t.Errorf("send then repeat: %+v then %+v; want the repeat duplicate=true with seq %d", first, again, first.Seq)
	}
	if n := s.countText(t, room, text); n != 1 {
		t.Errorf("the message is stored %d times after a repeat, want once", n)
	}
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: id, Text: text + " changed"}, nil); r.Status != http.StatusConflict {
		t.Errorf("the same id with other text: status %d, want 409", r.Status)
	}
	// What the transcript says of the owner's message.
	for _, m := range s.transcript(t, room).Messages {
		if msgText(m) == text && m.Kind != cockpitapi.MessageKindOwner {
			t.Errorf("the owner's message has kind %q, want %q", m.Kind, cockpitapi.MessageKindOwner)
		}
	}
	// Unknown action and unknown room.
	r := s.ownerRaw(t, s.admin, "no-such-action-"+s.run, cockpitapi.RoomOwnerRequest{Room: room}, nil)
	if r.Status != http.StatusNotFound {
		t.Errorf("an unknown action: status %d, want 404", r.Status)
	}
	s.errorBody(t, r)
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: s.uniq("no-such-room"), ID: s.uniq("x"), Text: "x"}, nil); r.Status != http.StatusNotFound {
		t.Errorf("a send to a room that does not exist: status %d, want 404", r.Status)
	}
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: s.uniq("x")}, nil); r.Status != http.StatusBadRequest {
		t.Errorf("a send with no text: status %d, want 400", r.Status)
	}
	noID := s.uniq("no-id")
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, Text: noID}, nil); r.Status != http.StatusBadRequest {
		t.Errorf("a send with no id: status %d, want 400", r.Status)
	}
	if n := s.countText(t, room, noID); n != 0 {
		t.Errorf("a send with no id was stored %d times", n)
	}
}

func hasRoom(list []cockpitapi.RoomSummary, id string) bool {
	for _, r := range list {
		if r.ID == id {
			return true
		}
	}
	return false
}

func roomIDs(list []cockpitapi.RoomSummary) []string {
	var out []string
	for _, r := range list {
		out = append(out, r.ID)
	}
	return out
}

func (s *suite) caseOwnerPauseClose(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	state := func() string {
		d := s.detail(t, room)
		if d.Room.State == "" || d.Room.Status == "" {
			t.Errorf("the room has state %q and status %q, want both", d.Room.State, d.Room.Status)
		}
		return d.Room.Status
	}
	on, off := true, false
	s.owner(t, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: room, On: &on})
	if got := state(); got != cockpitapi.RoomStatusPaused {
		t.Errorf("a paused room is %q, want %q", got, cockpitapi.RoomStatusPaused)
	}
	// An action already in effect is 2xx, not an error.
	s.owner(t, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: room, On: &on})
	s.owner(t, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: room, On: &off})
	if got := state(); got != cockpitapi.RoomStatusOpen {
		t.Errorf("a resumed room is %q, want %q", got, cockpitapi.RoomStatusOpen)
	}
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: room}, nil); r.Status != http.StatusBadRequest {
		t.Errorf("pause without on: status %d, want 400", r.Status)
	}
	text := s.uniq("kept")
	s.say(t, room, text)
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	if got := state(); got != cockpitapi.RoomStatusClosed {
		t.Errorf("a closed room is %q, want %q", got, cockpitapi.RoomStatusClosed)
	}
	if n := s.countText(t, room, text); n != 1 {
		t.Errorf("a closed room's transcript holds the message %d times, want once", n)
	}
	_, err := s.machineClient().PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("late"), Text: "late", Doing: "d"})
	refusedWith(t, err, http.StatusConflict)
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: s.uniq("late"), Text: "late"}, nil); r.Status != http.StatusConflict {
		t.Errorf("an owner message to a closed room: status %d, want 409", r.Status)
	}
	closed, err := s.readClient().ListClosedRooms(s.ctx(t))
	if err != nil || !hasRoom(closed, room) {
		t.Errorf("the closed rooms: %v, %v; want %s among them", roomIDs(closed), err, room)
	}
}

func (s *suite) caseOwnerHuman(t testT) {
	cookie, withOrigin := s.signedIn(t)
	body := func() cockpitapi.RoomOwnerRequest { return cockpitapi.RoomOwnerRequest{Name: s.uniq("room")} }
	// A cookie write carries the server's own origin, as every cookie write does.
	r := s.ownerRaw(t, "", cockpitapi.RoomOwnerCreate, body(), withOrigin)
	if r.Status < 200 || r.Status > 299 {
		t.Errorf("an owner action from a signed-in human with the server's Origin: status %d, want 2xx: %s", r.Status, clip(r.Body))
	}
	noOrigin := body()
	for name, hdr := range map[string]map[string]string{
		"no Origin":        cookie,
		"a foreign Origin": {"Cookie": cookie["Cookie"], "Origin": foreignOrigin},
	} {
		r := s.ownerRaw(t, "", cockpitapi.RoomOwnerCreate, noOrigin, hdr)
		if r.Status != http.StatusForbidden {
			t.Errorf("an owner action from a human session with %s: status %d, want 403", name, r.Status)
		}
		s.errorBody(t, r)
	}
}

func (s *suite) caseAsk(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	c := s.machineClient()
	ask := func(text string) int {
		t.Helper()
		resp, err := c.PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("ask"), Text: text, Doing: "asking"})
		if err != nil {
			t.Fatalf("PostRoom: %v", err)
		}
		return resp.Seq
	}
	record := func(seq int) cockpitapi.RoomMessageRecord {
		t.Helper()
		for _, m := range s.transcript(t, room).Messages {
			if m.Seq == seq {
				return m
			}
		}
		t.Fatalf("message %d is not in the transcript", seq)
		return cockpitapi.RoomMessageRecord{}
	}
	prompts := func() (n int, seqs []int) {
		for _, p := range s.detail(t, room).Prompts {
			if p.Kind == cockpitapi.PromptAsk && p.Seat == seat {
				n++
				seqs = append(seqs, p.Seq)
			}
		}
		return n, seqs
	}

	first := ask("@" + cockpitapi.OwnerMention + " may I proceed? " + s.uniq("q"))
	m := record(first)
	if m.Kind != cockpitapi.MessageKindSeat || m.Ask != cockpitapi.AskOpen || !contains(m.Mentions, cockpitapi.OwnerMention) {
		t.Fatalf("an ask is %+v, want kind %q, ask %q and %q among its mentions", m, cockpitapi.MessageKindSeat, cockpitapi.AskOpen, cockpitapi.OwnerMention)
	}
	if n, got := prompts(); n != 1 || got[0] != first {
		t.Errorf("an open ask must be a prompt of the room: prompts at %v, want one at %d", got, first)
	}
	// An owner message that does not mention the asker answers nothing.
	s.say(t, room, "unrelated "+s.uniq("u"))
	if got := record(first).Ask; got != cockpitapi.AskOpen {
		t.Errorf("after an owner message that mentions nobody the ask is %q, want it still %q", got, cockpitapi.AskOpen)
	}
	// One that mentions the asker answers it.
	s.say(t, room, "@"+seat+" yes, proceed "+s.uniq("a"))
	if got := record(first).Ask; got != cockpitapi.AskAnswered {
		t.Errorf("after an owner message that mentions the asker the ask is %q, want %q", got, cockpitapi.AskAnswered)
	}
	if n, _ := prompts(); n != 0 {
		t.Errorf("an answered ask is still a prompt")
	}
	// Or the owner dismisses it.
	second := ask("@" + cockpitapi.OwnerMention + " and now? " + s.uniq("q"))
	s.owner(t, cockpitapi.RoomOwnerDismiss, cockpitapi.RoomOwnerRequest{Room: room, Seq: second})
	if got := record(second).Ask; got != cockpitapi.AskDismissed {
		t.Errorf("a dismissed ask is %q, want %q", got, cockpitapi.AskDismissed)
	}
	if n, _ := prompts(); n != 0 {
		t.Errorf("a dismissed ask is still a prompt")
	}
	// A repeat is already in effect: 2xx, not an error.
	if r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerDismiss, cockpitapi.RoomOwnerRequest{Room: room, Seq: second}, nil); r.Status < 200 || r.Status > 299 {
		t.Errorf("dismissing a dismissed ask again: status %d, want 2xx", r.Status)
	}
}

// caseForcedTurn is contract 1.6: a turn the owner forced starts even when the
// seat has nothing unread, handed out by a relay claim for a t3 seat and started
// by a poll seat's own read, and the turn's trigger is reported to the seat. A
// mention's turn with nothing unread is still skipped, so a server that never
// skips cannot pass this case.
func (s *suite) caseForcedTurn(t testT) {
	t3 := s.newSeat(t, cockpitapi.WakeKindT3)
	poll := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, t3, poll)
	epoch := time.Now().UTC().Format(time.RFC3339)
	c := s.machineClient()
	readAll := func(seat string) cockpitapi.ReadRoomResponse {
		t.Helper()
		resp, err := c.ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat)})
		if err != nil {
			t.Fatalf("ReadRoom %s: %v", seat, err)
		}
		return resp
	}

	// A mention the t3 seat has read before its machine claims: skipped.
	s.say(t, room, "@"+t3+" look "+s.uniq("t"))
	readAll(t3)
	turns, err := s.claim(t, epoch)
	if err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
	if tu, ok := turnFor(turns, room, t3); ok {
		t.Errorf("a claim handed out mention turn %v with nothing unread; it must be skipped", tu.TurnID)
	}

	// Both seats have read everything; the owner forces a turn for each.
	readAll(t3)
	readAll(poll)
	forced := s.owner(t, cockpitapi.RoomOwnerForceTurn, cockpitapi.RoomOwnerRequest{Room: room, Seat: t3})
	if forced.TurnID < 1 {
		t.Fatalf("force_turn answered turn_id %d", forced.TurnID)
	}
	if turns, err = s.claim(t, epoch); err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
	tu, ok := turnFor(turns, room, t3)
	switch {
	case !ok:
		t.Errorf("the claim returned %+v: a forced turn with nothing unread must be handed out", turns)
	case turnIDOf(t, tu) != forced.TurnID || tu.Trigger != cockpitapi.TurnTriggerOwner:
		t.Errorf("the claimed turn is %+v, want turn %d with trigger %q", tu, forced.TurnID, cockpitapi.TurnTriggerOwner)
	}
	if got, ok := turnOf(s.detail(t, room), forced.TurnID); !ok || got.Status != cockpitapi.TurnRunning {
		t.Errorf("after the claim forced turn %d is %+v (found %v), want running", forced.TurnID, got, ok)
	}
	if err := c.RelayDone(s.ctx(t), cockpitapi.RelayDonePayload{TurnID: forced.TurnID, MachineID: s.machineID, OK: true}); err != nil {
		t.Fatalf("RelayDone: %v", err)
	}

	pf := s.owner(t, cockpitapi.RoomOwnerForceTurn, cockpitapi.RoomOwnerRequest{Room: room, Seat: poll})
	if resp := readAll(poll); resp.TurnTrigger != cockpitapi.TurnTriggerOwner {
		t.Errorf("the poll seat's read that started forced turn %d reported turn_trigger %q, want %q", pf.TurnID, resp.TurnTrigger, cockpitapi.TurnTriggerOwner)
	}
	if got, ok := turnOf(s.detail(t, room), pf.TurnID); !ok || got.Status != cockpitapi.TurnRunning {
		t.Errorf("after the poll seat's read forced turn %d is %+v (found %v), want running", pf.TurnID, got, ok)
	}
}

// caseClosedRoomRefuses is contract 1.6: a closed room refuses every owner
// action on it with 409, except close (already in effect) and dismiss.
func (s *suite) caseClosedRoomRefuses(t testT) {
	seat, other := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, seat)
	ask, err := s.machineClient().PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("ask"),
		Text: "@" + cockpitapi.OwnerMention + " may I? " + s.uniq("q"), Doing: "asking"})
	if err != nil {
		t.Fatalf("PostRoom: %v", err)
	}
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	on, budget := true, 3
	for _, a := range []struct {
		action string
		req    cockpitapi.RoomOwnerRequest
	}{
		{cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: other}},
		{cockpitapi.RoomOwnerRemoveMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat}},
		{cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, ID: s.uniq("late"), Text: "late"}},
		{cockpitapi.RoomOwnerForceTurn, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat}},
		{cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: room, On: &on}},
		{cockpitapi.RoomOwnerMute, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat, On: &on}},
		{cockpitapi.RoomOwnerSetBudget, cockpitapi.RoomOwnerRequest{Room: room, Budget: &budget}},
	} {
		if r := s.ownerRaw(t, s.admin, a.action, a.req, nil); r.Status != http.StatusConflict {
			t.Errorf("%s on a closed room: status %d, want 409: %s", a.action, r.Status, clip(r.Body))
		}
	}
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	s.owner(t, cockpitapi.RoomOwnerDismiss, cockpitapi.RoomOwnerRequest{Room: room, Seq: ask.Seq})
}

// caseEndsRunningTurn is contract 1.6: removing a member, the seat leaving and
// closing the room end the seat's running turn in the room: replied when the
// seat posted in the room since the turn started, else silent.
func (s *suite) caseEndsRunningTurn(t testT) {
	removed, left, closed := s.newSeat(t, cockpitapi.WakeKindT3), s.newSeat(t, cockpitapi.WakeKindT3), s.newSeat(t, cockpitapi.WakeKindT3)
	shared, alone := s.newRoom(t, removed, left), s.newRoom(t, closed)
	epoch := time.Now().UTC().Format(time.RFC3339)
	force := func(room, seat string) int64 {
		return s.owner(t, cockpitapi.RoomOwnerForceTurn, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat}).TurnID
	}
	ids := map[string]int64{removed: force(shared, removed), left: force(shared, left), closed: force(alone, closed)}
	turns, err := s.claim(t, epoch)
	if err != nil {
		t.Fatalf("RelayClaim: %v", err)
	}
	for seat, room := range map[string]string{removed: shared, left: shared, closed: alone} {
		if _, ok := turnFor(turns, room, seat); !ok {
			t.Fatalf("the claim did not hand out the forced turn of %s: %+v", seat, turns)
		}
	}
	c := s.machineClient()
	post := func(room, seat string) {
		t.Helper()
		if _, err := c.PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("reply"), Text: "done " + s.uniq("r"), Doing: "d"}); err != nil {
			t.Fatalf("PostRoom %s: %v", seat, err)
		}
	}
	post(shared, removed)
	s.owner(t, cockpitapi.RoomOwnerRemoveMember, cockpitapi.RoomOwnerRequest{Room: shared, Seat: removed})
	if _, err := c.LeaveRoom(s.ctx(t), target(shared, left)); err != nil {
		t.Fatalf("LeaveRoom: %v", err)
	}
	post(alone, closed)
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: alone})
	for _, w := range []struct{ room, seat, by, want string }{
		{shared, removed, "removing the member, who had posted,", cockpitapi.TurnReplied},
		{shared, left, "the seat leaving without a post", cockpitapi.TurnSilent},
		{alone, closed, "closing the room, the seat having posted,", cockpitapi.TurnReplied},
	} {
		if got, ok := turnOf(s.detail(t, w.room), ids[w.seat]); !ok || got.Status != w.want {
			t.Errorf("after %s turn %d is %+v (found %v), want %q", w.by, ids[w.seat], got, ok, w.want)
		}
	}
}

// caseConfirmSkipsDeletedSeats is contract 1.6: confirming a create request
// makes the room with the requester and the proposed seats that still exist; a
// proposed seat deleted since is skipped, not an error.
func (s *suite) caseConfirmSkipsDeletedSeats(t testT) {
	asker, kept, gone := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	resp, err := s.machineClient().RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{
		RoomTarget: cockpitapi.RoomTarget{Seat: asker}, Kind: cockpitapi.RequestKindCreate,
		Name: s.uniq("proposed"), Purpose: "conformance", Members: []string{kept, gone},
	})
	if err != nil {
		t.Fatalf("RequestRoom: %v", err)
	}
	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: gone})
	out := s.owner(t, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: resp.Request.ID})
	if out.Room == "" {
		t.Fatalf("confirm_request of a create answered no room: %+v", out)
	}
	s.trackRoom(out.Room)
	if out.Request == nil || out.Request.Status != cockpitapi.RequestStatusApproved {
		t.Errorf("confirm_request answered request %+v, want it approved", out.Request)
	}
	var members []string
	for _, m := range s.detail(t, out.Room).Members {
		members = append(members, m.Handle)
	}
	slices.Sort(members)
	want := []string{asker, kept}
	slices.Sort(want)
	if !sameStrings(members, want) {
		t.Errorf("the confirmed room has members %v, want %v: the deleted seat skipped", members, want)
	}
}

// caseDeleteSeatDeniesRequests is contract 1.6: deleting a seat denies its
// pending requests.
func (s *suite) caseDeleteSeatDeniesRequests(t testT) {
	seat := s.newSeat(t, cockpitapi.WakeKindPoll)
	resp, err := s.machineClient().RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{
		RoomTarget: cockpitapi.RoomTarget{Seat: seat}, Kind: cockpitapi.RequestKindCreate, Name: s.uniq("proposed"),
	})
	if err != nil {
		t.Fatalf("RequestRoom: %v", err)
	}
	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: seat})
	reqs, err := s.readClient().ListRoomRequests(s.ctx(t), "")
	if err != nil {
		t.Fatalf("ListRoomRequests: %v", err)
	}
	for _, r := range reqs {
		if r.ID == resp.Request.ID {
			if r.Status != cockpitapi.RequestStatusDenied {
				t.Errorf("the request of a deleted seat is %q, want %q", r.Status, cockpitapi.RequestStatusDenied)
			}
			return
		}
	}
	t.Errorf("request %s is not listed after its seat was deleted", resp.Request.ID)
}

// caseApprovalWakesTheAsker: approving a request queues a turn with the owner's
// trigger for the seat that asked, in the room it joined or made, so a poll seat
// whose wait is held when the owner approves is answered with that room, and its
// read starts the turn although nothing in the room is new. A denied request
// queues nothing.
func (s *suite) caseApprovalWakesTheAsker(t testT) {
	c := s.machineClient()
	listed := s.owner(t, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: s.uniq("listed"), Purpose: "conformance", Listed: true}).Room
	if listed == "" {
		t.Fatal("create answered no room id")
	}
	ask := func(seat string, in cockpitapi.RequestRoomPayload) string {
		t.Helper()
		in.RoomTarget.Seat = seat
		resp, err := c.RequestRoom(s.ctx(t), in)
		if err != nil {
			t.Fatalf("RequestRoom %s: %v", in.Kind, err)
		}
		return resp.Request.ID
	}
	// approved holds a wait of the seat, approves the request while it is held, and
	// requires the wait to name the room the approval answered.
	approved := func(kind, seat, request string) {
		t.Helper()
		type result struct {
			w   cockpitapi.WatcherInfo
			err error
		}
		ch := make(chan result, 1)
		go func() {
			w, err := c.WaitRoom(context.Background(), seat, 20)
			ch <- result{w, err}
		}()
		time.Sleep(200 * time.Millisecond)
		room := s.owner(t, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: request}).Room
		if room == "" {
			t.Fatalf("confirm_request of a %s answered no room", kind)
		}
		s.trackRoom(room)
		select {
		case r := <-ch:
			if r.err != nil || !contains(r.w.Waiting, room) {
				t.Errorf("the wait of the seat whose %s was approved while it was held: %+v, %v; want it to name %s", kind, r.w, r.err, room)
			}
		case <-time.After(s.waitCapOf() + s.waitSlackOf() + 2*time.Second):
			t.Fatalf("the wait of the seat whose %s was approved did not return", kind)
		}
		resp, err := c.ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat)})
		if err != nil {
			t.Fatalf("ReadRoom: %v", err)
		}
		if resp.TurnTrigger != cockpitapi.TurnTriggerOwner {
			t.Errorf("the read of the seat whose %s was approved reported turn_trigger %q, want %q", kind, resp.TurnTrigger, cockpitapi.TurnTriggerOwner)
		}
	}

	joiner := s.newSeat(t, cockpitapi.WakeKindPoll)
	approved("join", joiner, ask(joiner, cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Room: listed}, Kind: cockpitapi.RequestKindJoin}))
	creator := s.newSeat(t, cockpitapi.WakeKindPoll)
	approved("create", creator, ask(creator, cockpitapi.RequestRoomPayload{Kind: cockpitapi.RequestKindCreate, Name: s.uniq("proposed"), Purpose: "conformance"}))

	refused := s.newSeat(t, cockpitapi.WakeKindPoll)
	id := ask(refused, cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Room: listed}, Kind: cockpitapi.RequestKindJoin})
	s.owner(t, cockpitapi.RoomOwnerDenyRequest, cockpitapi.RoomOwnerRequest{Request: id})
	if w, err := c.WaitRoom(s.ctx(t), refused, 1); err != nil || len(w.Waiting) != 0 {
		t.Errorf("the wait of a seat whose request was denied: %+v, %v; want nothing waiting", w, err)
	}
	for _, tu := range s.detail(t, listed).Turns {
		if tu.Seat == refused {
			t.Errorf("a denied request queued turn %+v", tu)
		}
	}
}
