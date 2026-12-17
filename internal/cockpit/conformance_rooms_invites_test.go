package cockpit_test

// The rooms-invites family (capability rooms.invites, contract 1.7): invites and
// their codes, accept, the room lead and forwarded asks, daemon starts, and the
// turn budget up to RoomMaxTurnBudget. The client has no methods for the routes
// of 1.7 yet, so the cases send them raw, built from the cockpitapi constants and
// types; the routes of earlier versions go through the client as elsewhere.
//
// Every case needs rooms, rooms.owner and rooms.invites, and a server without
// rooms.invites (a 1.6 server) skips them all as "needs rooms.invites". A server
// that advertises it needs the login secret: without it the daemon-start case
// fails, because only a signed-in person may approve a start.
//
// What the family does not cover, and why: the 24-hour expiry of an open invite
// and of a pending one with its request, the 20 minutes after which a start
// handed out with no result reads as failed, an ask that becomes the owner's
// when the room's last turn expires, and a lead that is unreachable,
// empty or silent when an ask is posted (a run cannot move a server's clock or
// cheaply break a seat; a muted lead is covered); that a code is not stored in
// clear text and carries 50 bits (not observable); the daemon's cap on starts
// (the daemon's rule); the wording of an error or of PostRoomResponse.Notes
// beyond what it must name.

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

var roomsInvitesCaps = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites}

func (s *suite) roomsInvitesFamily(t *testing.T) { s.runRoomCases(t, s.roomsInvitesCases()) }

func (s *suite) roomsInvitesCases() []roomCase {
	c := roomsInvitesCaps
	return []roomCase{
		{"an-invite-is-accepted-once-by-one-session-on-its-machine", c, (*suite).caseInviteAccept},
		{"one-approval-opens-exactly-the-invites-it-lists", c, (*suite).caseInviteRequest},
		{"a-members-ask-goes-to-the-lead-who-answers-or-forwards", c, (*suite).caseLeadRouting},
		{"the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks", c, (*suite).caseSetLead},
		{"a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported", c, (*suite).caseDaemonStart},
		{"the-turn-budget-goes-up-to-the-new-maximum", c, (*suite).caseBudgetMax},
		{"every-read-of-the-lead-carries-its-open-asks", c, (*suite).caseLeadAsks},
		{"an-ask-to-the-lead-becomes-the-owners-when-no-turn-is-left", c, (*suite).caseNobodyLeft},
		{"a-forwarded-ask-is-one-prompt-and-a-forward-answers-nothing", c, (*suite).caseForwardOnce},
		{"the-lead-answers-only-the-asks-that-went-to-it", c, (*suite).caseLeadAnswers},
		{"every-read-of-every-member-names-the-lead", c, (*suite).caseReadLead},
	}
}

// invitesTierProbes are the machine-tier routes of contract 1.7.
func invitesTierProbes() []tierProbe {
	var out []tierProbe
	for _, route := range []string{cockpitapi.RouteRoomsAccept, cockpitapi.RouteRoomsSeatInvites, cockpitapi.RouteRoomsRelayStarted} {
		out = append(out, tierProbe{http.MethodPost, route, []byte(`{}`), true})
	}
	return out
}

// ---- arrangement ----------------------------------------------------------

func ok2xx(r rawResp) bool { return r.Status >= 200 && r.Status <= 299 }

// wantStatus requires the status of a raw answer; 0 means any 2xx.
func wantStatus(t testT, r rawResp, status int, what string) {
	t.Helper()
	if status == 0 && !ok2xx(r) || status != 0 && r.Status != status {
		want := "2xx"
		if status != 0 {
			want = strconv.Itoa(status)
		}
		t.Errorf("%s: status %d, want %s: %s", what, r.Status, want, clip(r.Body))
	}
}

// machinePost sends one raw POST with the machine token and decodes a 2xx answer.
func (s *suite) machinePost(t testT, route string, in, out any) rawResp {
	t.Helper()
	r := s.doRaw(t, s.machine, http.MethodPost, route, mustJSON(t, in), nil)
	if out != nil && ok2xx(r) {
		mustUnmarshal(t, r.Body, out)
	}
	return r
}

// spec is an invite for a new handle on this run's machine.
func (s *suite) spec() cockpitapi.InviteSpec {
	return cockpitapi.InviteSpec{Seat: s.uniq("inv"), MachineID: s.machineID, Brief: "conformance"}
}

// invite makes invites as the owner (admin tier) and returns them, with codes.
func (s *suite) invite(t testT, room string, specs ...cockpitapi.InviteSpec) []cockpitapi.RoomInvite {
	t.Helper()
	out := s.owner(t, cockpitapi.RoomOwnerInvite, cockpitapi.RoomOwnerRequest{Room: room, Invites: specs})
	if len(out.Invites) != len(specs) {
		t.Fatalf("invite answered %d invites for %d: %+v", len(out.Invites), len(specs), out.Invites)
	}
	return out.Invites
}

// accept redeems a code as the poll session and returns the answer.
func (s *suite) accept(t testT, code, session string) (rawResp, cockpitapi.AcceptInviteResponse) {
	t.Helper()
	var out cockpitapi.AcceptInviteResponse
	r := s.machinePost(t, cockpitapi.RouteRoomsAccept, cockpitapi.AcceptInviteRequest{Code: code, MachineID: s.machineID,
		Repo: "conformance", Runtime: "conformance", SessionID: session, WakeKind: cockpitapi.WakeKindPoll}, &out)
	if ok2xx(r) && out.Seat.Handle != "" {
		s.trackSeat(out.Seat.Handle)
	}
	return r, out
}

// seatInvites is what RouteRoomsSeatInvites shows the seat, by invite handle.
func (s *suite) seatInvites(t testT, seat string) map[string]cockpitapi.RoomInvite {
	t.Helper()
	var out cockpitapi.InviteListResponse
	r := s.machinePost(t, cockpitapi.RouteRoomsSeatInvites, cockpitapi.RoomTarget{Seat: seat}, &out)
	if !ok2xx(r) {
		t.Fatalf("the invites of %s: status %d: %s", seat, r.Status, clip(r.Body))
	}
	m := map[string]cockpitapi.RoomInvite{}
	for _, in := range out.Invites {
		m[in.Seat] = in
	}
	return m
}

// noCode requires that a read-tier GET never shows a code.
func (s *suite) noCode(t testT, route, where string, codes ...string) {
	t.Helper()
	r := s.doRaw(t, s.read, http.MethodGet, route, nil, nil)
	for _, c := range codes {
		if c != "" && strings.Contains(string(r.Body), c) {
			t.Errorf("%s shows an invite's code", where)
		}
	}
}

func (s *suite) record(t testT, room string, seq int) cockpitapi.RoomMessageRecord {
	t.Helper()
	for _, m := range s.transcript(t, room).Messages {
		if m.Seq == seq {
			return m
		}
	}
	t.Fatalf("message %d is not in the transcript of %s", seq, room)
	return cockpitapi.RoomMessageRecord{}
}

func (s *suite) ownerPrompt(t testT, room string, seq int) bool {
	t.Helper()
	for _, p := range s.detail(t, room).Prompts {
		if p.Kind == cockpitapi.PromptAsk && p.Seq == seq {
			return true
		}
	}
	return false
}

func (s *suite) seatPost(t testT, room, seat, text string, forward int) (cockpitapi.PostRoomResponse, error) {
	t.Helper()
	return s.machineClient().PostRoom(s.ctx(t), cockpitapi.PostRoomRequest{RoomTarget: target(room, seat), ID: s.uniq("p"), Text: text, Doing: "conformance", Forward: forward})
}

func (s *suite) mustPost(t testT, room, seat, text string, forward int) cockpitapi.PostRoomResponse {
	t.Helper()
	resp, err := s.seatPost(t, room, seat, text, forward)
	if err != nil {
		t.Fatalf("PostRoom %s: %v", seat, err)
	}
	return resp
}

// ---- cases ----------------------------------------------------------------

// caseInviteAccept: the owner's invite, its code shown again unchanged and never
// to the read tier, and accept: good, repeated, wrong, used, revoked, for another
// machine, by a session that already holds a seat (made by accept or by take),
// repeated after its seat was deleted; the handles an invite may not name or
// holds, or by the same session once another holds its seat; and closing the
// room revokes its invites, which show_invite and revoke_invite still reach.
func (s *suite) caseInviteAccept(t testT) {
	room := s.newRoom(t)
	inv := s.invite(t, room, s.spec())[0]
	if inv.Code == "" || inv.Status != cockpitapi.InviteOpen || inv.MachineID != s.machineID {
		t.Fatalf("the owner's invite is %+v, want it open, with a code and this machine", inv)
	}
	shown := s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Invite: inv.ID})
	if len(shown.Invites) != 1 || shown.Invites[0].Code != inv.Code {
		t.Errorf("show_invite answered %+v, want the invite with the same code", shown.Invites)
	}
	listed := false
	for _, in := range s.detail(t, room).Invites {
		listed = listed || in.ID == inv.ID
	}
	if !listed {
		t.Errorf("the room's detail does not list open invite %s", inv.ID)
	}
	s.noCode(t, cockpitapi.RouteRooms+"/"+url.PathEscape(room), "the room's detail", inv.Code)
	take := s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	take.Handle = inv.Seat
	if resp, err := s.machineClient().TakeSeat(s.ctx(t), take); err == nil {
		s.trackSeat(resp.Seat.Handle)
		t.Errorf("a seat took the handle %s that an open invite holds", inv.Seat)
	} else {
		refusedWith(t, err, http.StatusConflict)
	}

	r, _ := s.accept(t, inv.Code+"x", s.uniq("sess"))
	wantStatus(t, r, http.StatusNotFound, "accept with a wrong code")
	wantStatus(t, s.machinePost(t, cockpitapi.RouteRoomsAccept, cockpitapi.AcceptInviteRequest{Code: inv.Code,
		MachineID: s.uniq("other-machine"), SessionID: s.uniq("sess"), WakeKind: cockpitapi.WakeKindPoll}, nil), http.StatusForbidden, "accept naming another machine")
	sess := s.uniq("sess")
	r, got := s.accept(t, inv.Code, sess)
	wantStatus(t, r, 0, "accept with the code")
	if got.Seat.Handle != inv.Seat || got.Room.ID != room || got.Invite.Status != cockpitapi.InviteAccepted || got.Invite.Code != "" {
		t.Errorf("accept answered %+v, want seat %s in %s and the invite accepted without its code", got, inv.Seat, room)
	}
	if !contains(memberHandles(s.detail(t, room)), inv.Seat) {
		t.Errorf("the accepted seat %s is not a member of %s", inv.Seat, room)
	}
	r, again := s.accept(t, inv.Code, sess)
	if wantStatus(t, r, 0, "the same session accepting again"); again.Seat.Handle != inv.Seat {
		t.Errorf("a repeated accept answered seat %q, want %q", again.Seat.Handle, inv.Seat)
	}
	r, _ = s.accept(t, inv.Code, s.uniq("sess"))
	wantStatus(t, r, http.StatusNotFound, "another session with a used code")

	second := s.invite(t, room, s.spec())[0]
	r, _ = s.accept(t, second.Code, sess)
	if wantStatus(t, r, http.StatusConflict, "a session that holds a seat accepting another invite"); !strings.Contains(string(r.Body), inv.Seat) {
		t.Errorf("the refusal does not name the seat %s the session holds: %s", inv.Seat, clip(r.Body))
	}
	taken := s.uniq("sess")
	ts, err := s.machineClient().TakeSeat(s.ctx(t), s.takeRequest(s.uniq("repo"), taken, cockpitapi.WakeKindPoll))
	if err != nil {
		t.Fatalf("TakeSeat: %v", err)
	}
	s.trackSeat(ts.Seat.Handle)
	r, _ = s.accept(t, second.Code, taken)
	if wantStatus(t, r, http.StatusConflict, "a session with a seat from seats/take accepting an invite"); !strings.Contains(string(r.Body), ts.Seat.Handle) {
		t.Errorf("the refusal does not name the seat %s the session took: %s", ts.Seat.Handle, clip(r.Body))
	}
	s.owner(t, cockpitapi.RoomOwnerRevokeInvite, cockpitapi.RoomOwnerRequest{Invite: second.ID})
	s.owner(t, cockpitapi.RoomOwnerRevokeInvite, cockpitapi.RoomOwnerRequest{Invite: second.ID})
	r, _ = s.accept(t, second.Code, s.uniq("sess"))
	wantStatus(t, r, http.StatusNotFound, "accept with a revoked code")

	elsewhere := s.spec()
	elsewhere.MachineID = s.uniq("other-machine")
	far := s.invite(t, room, elsewhere)[0]
	r, _ = s.accept(t, far.Code, s.uniq("sess"))
	wantStatus(t, r, http.StatusForbidden, "accept of another machine's invite")
	s.owner(t, cockpitapi.RoomOwnerRevokeInvite, cockpitapi.RoomOwnerRequest{Invite: far.ID})

	refused := func(status int, what string, mutate func(*cockpitapi.InviteSpec)) {
		t.Helper()
		sp := s.spec()
		mutate(&sp)
		r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerInvite, cockpitapi.RoomOwnerRequest{Room: room, Invites: []cockpitapi.InviteSpec{sp}}, nil)
		wantStatus(t, r, status, what)
	}
	for _, h := range []string{cockpitapi.OwnerMention, "you"} {
		refused(http.StatusBadRequest, "an invite for the reserved handle "+h, func(sp *cockpitapi.InviteSpec) { sp.Seat = h })
	}
	refused(http.StatusConflict, "an invite for a handle a seat holds", func(sp *cockpitapi.InviteSpec) { sp.Seat = inv.Seat })
	refused(http.StatusBadRequest, "an owner's invite with no machine", func(sp *cockpitapi.InviteSpec) { sp.MachineID = "" })
	refused(http.StatusBadRequest, "a provider without auto_start", func(sp *cockpitapi.InviteSpec) { sp.Provider = "conformance" })
	refused(http.StatusBadRequest, "a repo that is a path", func(sp *cockpitapi.InviteSpec) { sp.Repo = "../elsewhere" })
	twice := s.spec()
	wantStatus(t, s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerInvite, cockpitapi.RoomOwnerRequest{Room: room, Invites: []cockpitapi.InviteSpec{twice, twice}}, nil),
		http.StatusBadRequest, "two invites with one handle")

	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: inv.Seat})
	r, _ = s.accept(t, inv.Code, sess)
	wantStatus(t, r, http.StatusNotFound, "the same session accepting again after its seat was deleted")
	take = s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	take.Handle = inv.Seat
	if ts, err := s.machineClient().TakeSeat(s.ctx(t), take); err != nil {
		t.Errorf("taking the handle %s of a deleted seat: %v", inv.Seat, err)
	} else {
		s.trackSeat(ts.Seat.Handle)
	}
	r, _ = s.accept(t, inv.Code, sess)
	wantStatus(t, r, http.StatusNotFound, "the session that accepted, accepting again while another session holds the seat")

	last := s.invite(t, room, s.spec())[0]
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	shown = s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Room: room, Invite: last.ID})
	if len(shown.Invites) != 1 || shown.Invites[0].Status != cockpitapi.InviteRevoked || shown.Invites[0].Code != "" {
		t.Errorf("show_invite after the room closed answered %+v, want the invite revoked, with no code", shown.Invites)
	}
	s.owner(t, cockpitapi.RoomOwnerRevokeInvite, cockpitapi.RoomOwnerRequest{Room: room, Invite: last.ID})
}

func memberHandles(d cockpitapi.RoomDetailResponse) []string {
	var out []string
	for _, m := range d.Members {
		out = append(out, m.Handle)
	}
	return out
}

// caseInviteRequest: a create request with invites shows them, never changes
// (a repeat is a duplicate only with the same invites), holds their handles and
// opens exactly them on approval; the asker becomes the lead; a later invite
// request is the lead's alone, holds 1 or more invites and needs one more
// approval, whose reply carries no code; a denied one frees its handle; a join
// holds no invites; and deleting the asking seat revokes its invites.
func (s *suite) caseInviteRequest(t testT) {
	lead, member := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	a, b := s.spec(), s.spec()
	a.MachineID, b.MachineID = "", ""
	c := s.machineClient()
	create := cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Seat: lead}, Kind: cockpitapi.RequestKindCreate,
		Name: s.uniq("proposed"), Purpose: "conformance", Members: []string{member}}
	tooMany := create
	tooMany.Invites = []cockpitapi.InviteSpec{s.spec(), s.spec(), s.spec(), s.spec(), s.spec()}
	_, err := c.RequestRoom(s.ctx(t), tooMany)
	refusedWith(t, err, http.StatusBadRequest)
	noRepo := create
	noRepo.Name, noRepo.Invites = s.uniq("proposed"), []cockpitapi.InviteSpec{{Seat: s.uniq("inv"), AutoStart: true}}
	_, err = c.RequestRoom(s.ctx(t), noRepo)
	refusedWith(t, err, http.StatusBadRequest)
	create.Invites = []cockpitapi.InviteSpec{a, b}
	resp, err := c.RequestRoom(s.ctx(t), create)
	if err != nil {
		t.Fatalf("RequestRoom with invites: %v", err)
	}
	if dup, err := c.RequestRoom(s.ctx(t), create); err != nil || !dup.Duplicate || dup.Request.ID != resp.Request.ID {
		t.Errorf("the same request again: %+v, %v; want a duplicate of %s", dup, err, resp.Request.ID)
	}
	changed := create
	changed.Invites = []cockpitapi.InviteSpec{a}
	_, err = c.RequestRoom(s.ctx(t), changed)
	if ae := refusedWith(t, err, http.StatusConflict); !strings.Contains(ae.ErrMsg, resp.Request.ID) {
		t.Errorf("the refusal of a repeat with other invites does not name the pending request %s: %q", resp.Request.ID, ae.ErrMsg)
	}
	take := s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	take.Handle = a.Seat
	if got, err := c.TakeSeat(s.ctx(t), take); err == nil {
		s.trackSeat(got.Seat.Handle)
		t.Errorf("a seat took the handle %s that a pending invite holds", a.Seat)
	} else {
		refusedWith(t, err, http.StatusConflict)
	}
	if got := resp.Request.Invites; len(got) != 2 || got[0].Seat != a.Seat || got[0].MachineID != s.machineID {
		t.Errorf("the request shows invites %+v, want %s and %s on the asking seat's machine", got, a.Seat, b.Seat)
	}
	for _, h := range []string{a.Seat, b.Seat} {
		if in := s.seatInvites(t, lead)[h]; in.Status != cockpitapi.InvitePending || in.Code != "" {
			t.Errorf("before approval invite %s is %+v, want pending with no code", h, in)
		}
	}
	room := s.owner(t, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: resp.Request.ID}).Room
	s.trackRoom(room)
	if got := s.detail(t, room).Room.Lead; got != lead {
		t.Errorf("the approved room's lead is %q, want the asking seat %s", got, lead)
	}
	mine := s.seatInvites(t, lead)
	var codes []string
	for _, h := range []string{a.Seat, b.Seat} {
		if in := mine[h]; in.Status != cockpitapi.InviteOpen || in.Code == "" || in.Room != room {
			t.Errorf("after approval invite %s is %+v, want open in %s with a code", h, in, room)
		}
		codes = append(codes, mine[h].Code)
	}
	if n := len(s.detail(t, room).Invites); n != 2 {
		t.Errorf("the approved room lists %d invites, want exactly the 2 the request listed", n)
	}
	if r, got := s.accept(t, mine[a.Seat].Code, s.uniq("sess")); !ok2xx(r) || got.Seat.Handle != a.Seat {
		t.Errorf("accepting an approved invite: %d %+v", r.Status, got.Seat)
	}

	later := func(seat string, n int) (cockpitapi.RequestRoomResponse, error) {
		var specs []cockpitapi.InviteSpec
		for range n {
			specs = append(specs, cockpitapi.InviteSpec{Seat: s.uniq("inv")})
		}
		return c.RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Room: room, Seat: seat},
			Kind: cockpitapi.RequestKindInvite, Invites: specs})
	}
	_, err = later(member, 1)
	refusedWith(t, err, http.StatusForbidden)
	_, err = later(lead, 0)
	refusedWith(t, err, http.StatusBadRequest)
	_, err = c.RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Room: room, Seat: s.newSeat(t, cockpitapi.WakeKindPoll)},
		Kind: cockpitapi.RequestKindJoin, Invites: []cockpitapi.InviteSpec{{Seat: s.uniq("inv")}}})
	refusedWith(t, err, http.StatusBadRequest)
	more, err := later(lead, 1)
	if err != nil {
		t.Fatalf("the lead's invite request: %v", err)
	}
	h := more.Request.Invites[0].Seat
	if in := s.seatInvites(t, lead)[h]; in.Status != cockpitapi.InvitePending || in.Code != "" {
		t.Errorf("a later invite before its approval is %+v, want pending with no code", in)
	}
	confirmed := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: more.Request.ID}, nil)
	wantStatus(t, confirmed, 0, "approving the lead's invite request")
	opened := s.seatInvites(t, lead)[h]
	if opened.Status != cockpitapi.InviteOpen || opened.Code == "" {
		t.Errorf("a later invite after its approval is %+v, want open with a code", opened)
	} else if strings.Contains(string(confirmed.Body), opened.Code) {
		t.Errorf("the reply to confirm_request carries an invite's code")
	}
	codes = append(codes, opened.Code)

	gone, err := later(lead, 1)
	if err != nil {
		t.Fatalf("the lead's invite request: %v", err)
	}
	s.owner(t, cockpitapi.RoomOwnerDenyRequest, cockpitapi.RoomOwnerRequest{Request: gone.Request.ID})
	freed := gone.Request.Invites[0].Seat
	if in, ok := s.seatInvites(t, lead)[freed]; ok {
		t.Errorf("the invite of a denied request is still the seat's: %+v", in)
	}
	take = s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	take.Handle = freed
	if resp, err := c.TakeSeat(s.ctx(t), take); err != nil {
		t.Errorf("the handle of a denied invite is not free: %v", err)
	} else {
		s.trackSeat(resp.Seat.Handle)
	}
	s.noCode(t, cockpitapi.RouteRoomsRequests+"?"+cockpitapi.QueryStatus+"="+cockpitapi.RequestStatusAll+"&"+cockpitapi.QuerySeat+"="+url.QueryEscape(lead), "the requests list", codes...)
	s.noCode(t, cockpitapi.RouteRooms+"/"+url.PathEscape(room), "the room's detail", codes...)

	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: lead})
	if got := s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Invite: opened.ID}).Invites; len(got) != 1 || got[0].Status != cockpitapi.InviteRevoked {
		t.Errorf("after the seat that asked was deleted, its open invite is %+v, want revoked", got)
	}
}

// caseLeadRouting: in a room with a lead a member's ask goes to the lead, which
// answers it or forwards it, and the lead's own ask goes to the owner; the
// owner's answer to a forward answers both asks and reaches the asker, and
// dismissing a forwarded ask ends its forward; during a turn the owner caused,
// an ask reaches the owner.
func (s *suite) caseLeadRouting(t testT) {
	lead, member := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, member)
	s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	ask := "@" + cockpitapi.OwnerMention + " "

	q1 := s.mustPost(t, room, member, ask+"keep the v1 API? "+s.uniq("q"), 0)
	if m := s.record(t, room, q1.Seq); m.AskTo != lead || m.Ask != cockpitapi.AskOpen {
		t.Errorf("a member's ask in a room led by %s is %+v, want open with ask_to %s", lead, m, lead)
	}
	if s.ownerPrompt(t, room, q1.Seq) {
		t.Errorf("an ask to the lead is a prompt of the owner")
	}
	if len(q1.Notes) == 0 {
		t.Errorf("the post of an ask that went to the lead has no note saying so")
	}
	if w, err := s.machineClient().WaitRoom(s.ctx(t), lead, 1); err != nil || !contains(w.Waiting, room) {
		t.Errorf("the lead's wait after a member's ask: %+v, %v; want a turn in %s", w, err, room)
	}
	s.mustPost(t, room, lead, "@"+member+" keep it "+s.uniq("a"), 0)
	if got := s.record(t, room, q1.Seq).Ask; got != cockpitapi.AskAnswered {
		t.Errorf("an ask the lead answered by mentioning the asker is %q, want %q", got, cockpitapi.AskAnswered)
	}
	own := s.mustPost(t, room, lead, ask+"may I merge? "+s.uniq("q"), 0).Seq
	if m := s.record(t, room, own); m.AskTo != "" || !s.ownerPrompt(t, room, own) {
		t.Errorf("the lead's own ask is %+v, want it to reach the owner", m)
	}

	q2 := s.mustPost(t, room, member, ask+"and the schema? "+s.uniq("q"), 0).Seq
	_, err := s.seatPost(t, room, member, "passing it on", q2)
	refusedWith(t, err, http.StatusForbidden)
	_, err = s.seatPost(t, room, lead, "not an open ask", q1.Seq)
	refusedWith(t, err, http.StatusConflict)
	fwd := s.mustPost(t, room, lead, member+" asks about the schema; I lean yes "+s.uniq("f"), q2).Seq
	if m := s.record(t, room, fwd); m.Ask != cockpitapi.AskOpen || m.AskTo != "" || m.Forward != q2 {
		t.Errorf("the lead's forward is %+v, want an open ask to the owner forwarding %d", m, q2)
	}
	if !s.ownerPrompt(t, room, fwd) || s.record(t, room, q2).Ask != cockpitapi.AskOpen {
		t.Errorf("a forward must be a prompt of the owner, and the forwarded ask stay open")
	}
	before := map[int64]bool{}
	for _, tu := range s.detail(t, room).Turns {
		before[tu.ID] = true
	}
	s.say(t, room, "@"+lead+" yes "+s.uniq("a"))
	if f, q := s.record(t, room, fwd).Ask, s.record(t, room, q2).Ask; f != cockpitapi.AskAnswered || q != cockpitapi.AskAnswered {
		t.Errorf("after the owner answered the forward: forward %q, forwarded ask %q; want both %q", f, q, cockpitapi.AskAnswered)
	}
	reached := false
	for _, tu := range s.detail(t, room).Turns {
		reached = reached || tu.Seat == member && !before[tu.ID]
	}
	if !reached {
		t.Errorf("the owner's answer to a forward started no turn for the seat that asked (%s)", member)
	}

	if _, err := s.machineClient().PassRoom(s.ctx(t), target(room, member)); err != nil {
		t.Fatalf("PassRoom: %v", err)
	}
	q3 := s.mustPost(t, room, member, ask+"and the docs? "+s.uniq("q"), 0).Seq
	fwd3 := s.mustPost(t, room, lead, "passing it on "+s.uniq("f"), q3).Seq
	s.owner(t, cockpitapi.RoomOwnerDismiss, cockpitapi.RoomOwnerRequest{Room: room, Seq: q3})
	if got := s.record(t, room, fwd3).Ask; got != cockpitapi.AskDismissed {
		t.Errorf("after the owner dismissed a forwarded ask its forward is %q, want %q", got, cockpitapi.AskDismissed)
	}
	s.say(t, room, "@"+member+" one question for you "+s.uniq("o"))
	direct := s.mustPost(t, room, member, ask+"is it urgent? "+s.uniq("q"), 0).Seq
	if m := s.record(t, room, direct); m.AskTo != "" || !s.ownerPrompt(t, room, direct) {
		t.Errorf("an ask during a turn the owner caused is %+v, want it to reach the owner", m)
	}
}

// caseSetLead: set_lead takes a member only, the owner takes the lead with no
// seat, and a lead that the owner replaces, mutes, removes or deletes, that
// leaves, or whose turn ends without a post with no other turn left hands its
// open asks to the owner;
// an ask posted while the lead is muted, or can get no turn because the budget
// is spent, goes to the owner at once, with a note.
func (s *suite) caseSetLead(t testT) {
	lead, member, third := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, member)
	set := func(seat string) {
		s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat})
	}
	leadIs := func(want, after string) {
		t.Helper()
		if got := s.detail(t, room).Room.Lead; got != want {
			t.Errorf("after %s the lead is %q, want %q", after, got, want)
		}
	}
	wantStatus(t, s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: third}, nil), http.StatusConflict, "set_lead of a seat that is not a member")
	wantStatus(t, s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: s.uniq("no-such-seat")}, nil), http.StatusNotFound, "set_lead of a seat that does not exist")
	set(lead)
	set(lead)
	leadIs(lead, "set_lead")
	ask := func(to string) int {
		t.Helper()
		seq := s.mustPost(t, room, member, "@"+cockpitapi.OwnerMention+" "+s.uniq("q"), 0).Seq
		if got := s.record(t, room, seq).AskTo; got != to {
			t.Fatalf("a member's ask went to %q, want the lead %s", got, to)
		}
		return seq
	}
	handedBack := func(after string, seq int) {
		t.Helper()
		if m := s.record(t, room, seq); m.AskTo != "" || !s.ownerPrompt(t, room, seq) {
			t.Errorf("after %s the open ask to the old lead is %+v, want an ask to the owner", after, m)
		}
	}
	q := ask(lead)
	set("")
	leadIs("", "the owner took the lead")
	handedBack("the owner took the lead", q)

	set(lead)
	q = ask(lead)
	s.owner(t, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: third})
	set(third)
	handedBack("the owner moved the lead", q)

	q = ask(third)
	mute := func(on bool) {
		s.owner(t, cockpitapi.RoomOwnerMute, cockpitapi.RoomOwnerRequest{Room: room, Seat: third, On: &on})
	}
	mute(true)
	handedBack("the lead was muted", q)
	muted := s.mustPost(t, room, member, "@"+cockpitapi.OwnerMention+" "+s.uniq("q"), 0)
	if m := s.record(t, room, muted.Seq); m.AskTo != "" || !s.ownerPrompt(t, room, muted.Seq) || len(muted.Notes) == 0 {
		t.Errorf("an ask while the lead is muted is %+v with notes %q, want it at the owner, with a note", m, muted.Notes)
	}
	mute(false)
	zero, normal := 0, cockpitapi.RoomDefaultTurnBudget
	s.owner(t, cockpitapi.RoomOwnerSetBudget, cockpitapi.RoomOwnerRequest{Room: room, Budget: &zero})
	spent := s.mustPost(t, room, member, "@"+cockpitapi.OwnerMention+" "+s.uniq("q"), 0)
	if m := s.record(t, room, spent.Seq); m.AskTo != "" || !s.ownerPrompt(t, room, spent.Seq) || len(spent.Notes) == 0 {
		t.Errorf("an ask while the budget is spent and the lead has no turn is %+v with notes %q, want it at the owner, with a note", m, spent.Notes)
	}
	s.owner(t, cockpitapi.RoomOwnerSetBudget, cockpitapi.RoomOwnerRequest{Room: room, Budget: &normal})

	if _, err := s.machineClient().PassRoom(s.ctx(t), target(room, lead)); err != nil { // the turn the old lead still has
		t.Fatalf("PassRoom: %v", err)
	}
	q = ask(third)
	if _, err := s.machineClient().PassRoom(s.ctx(t), target(room, third)); err != nil {
		t.Fatalf("PassRoom: %v", err)
	}
	handedBack("the lead's turn ended without a post and no turn was left", q)

	q = ask(third)
	if _, err := s.machineClient().LeaveRoom(s.ctx(t), target(room, third)); err != nil {
		t.Fatalf("LeaveRoom: %v", err)
	}
	leadIs("", "the lead left")
	handedBack("the lead left", q)

	set(lead)
	q = ask(lead)
	s.owner(t, cockpitapi.RoomOwnerRemoveMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	leadIs("", "the lead was removed")
	handedBack("the lead was removed", q)

	s.owner(t, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	set(lead)
	q = ask(lead)
	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: lead})
	leadIs("", "the lead was deleted")
	handedBack("the lead was deleted", q)
}

// caseDaemonStart: an invite with auto_start is refused for a machine that does
// not allow starts or does not list the repo, saying which, as the latest claim
// says, and a provider without a model is 400; only a signed-in person approves it, never the admin tier or a seat;
// the seat sees no code while the daemon may start it; the start is handed out
// once, only to a claim that allows starts; the result is recorded, a failed
// start leaves the code usable, a restart fails a start in progress, and a
// result that arrives after that is still recorded, also once its session has
// accepted, as is the result of a start whose session accepted first.
func (s *suite) caseDaemonStart(t testT) {
	if s.login == "" {
		t.Fatalf("the server advertises %s, so %s is required: only a signed-in person approves a daemon start", cockpitapi.CapabilityRoomsInvites, confLoginSecret)
	}
	lead := s.newSeat(t, cockpitapi.WakeKindPoll)
	repo, epoch := s.uniq("repo"), time.Now().UTC().Format(time.RFC3339)
	claim := func(starts bool, repos ...string) cockpitapi.RelayClaimResponse {
		t.Helper()
		var out cockpitapi.RelayClaimResponse
		r := s.machinePost(t, cockpitapi.RouteRoomsRelayClaim, cockpitapi.RelayClaimRequest{Label: "conformance", MachineID: s.machineID,
			RelayStartedAt: epoch, Repos: append([]string{}, repos...), Runtimes: []string{}, StartSessions: starts}, &out)
		wantStatus(t, r, 0, "relay claim")
		return out
	}
	sp := cockpitapi.InviteSpec{Seat: s.uniq("inv"), AutoStart: true, Repo: repo, Provider: "conformance", Model: "conformance-model"}
	sp2, sp3 := sp, sp
	sp2.Seat, sp3.Seat = s.uniq("inv"), s.uniq("inv")
	ask := func() (cockpitapi.RequestRoomResponse, error) {
		return s.machineClient().RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Seat: lead},
			Kind: cockpitapi.RequestKindCreate, Name: s.uniq("proposed"), Purpose: "conformance", Invites: []cockpitapi.InviteSpec{sp, sp2, sp3}})
	}
	claim(false, repo)
	_, err := ask()
	if ae := refusedWith(t, err, http.StatusConflict); !strings.Contains(ae.ErrMsg, s.machineID) {
		t.Errorf("the refusal for a machine that does not allow starts does not name it: %q", ae.ErrMsg)
	}
	claim(true)
	_, err = ask()
	if ae := refusedWith(t, err, http.StatusConflict); !strings.Contains(ae.ErrMsg, repo) {
		t.Errorf("the refusal for a repo the machine does not list does not name it: %q", ae.ErrMsg)
	}
	claim(true, repo)
	half := sp
	half.Model = ""
	_, err = s.machineClient().RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Seat: lead},
		Kind: cockpitapi.RequestKindCreate, Name: s.uniq("proposed"), Purpose: "conformance", Invites: []cockpitapi.InviteSpec{half}})
	refusedWith(t, err, http.StatusBadRequest)
	resp, err := ask()
	if err != nil {
		t.Fatalf("a request with a daemon start the machine allows: %v", err)
	}
	r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: resp.Request.ID}, nil)
	wantStatus(t, r, http.StatusForbidden, "the admin tier approving a daemon start")
	s.errorBody(t, r, s.admin)
	wantStatus(t, s.machinePost(t, cockpitapi.RouteRoomsRequestConfirm, cockpitapi.ConfirmRoomRequest{Request: resp.Request.ID, Seat: lead}, nil),
		http.StatusForbidden, "a seat approving a request")
	direct := s.spec()
	direct.AutoStart, direct.Repo = true, repo
	r = s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerInvite, cockpitapi.RoomOwnerRequest{Room: s.newRoom(t), Invites: []cockpitapi.InviteSpec{direct}}, nil)
	wantStatus(t, r, http.StatusForbidden, "the admin tier making an invite with auto_start")

	_, withOrigin := s.signedIn(t)
	r = s.ownerRaw(t, "", cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: resp.Request.ID}, withOrigin)
	var confirmed cockpitapi.RoomOwnerResponse
	if wantStatus(t, r, 0, "a signed-in person approving a daemon start"); ok2xx(r) {
		mustUnmarshal(t, r.Body, &confirmed)
		s.trackRoom(confirmed.Room)
	}
	mine := s.seatInvites(t, lead)
	inv, inv2, inv3 := mine[sp.Seat], mine[sp2.Seat], mine[sp3.Seat]
	if inv.Status != cockpitapi.InviteOpen || inv.Start != cockpitapi.StartWaiting || inv.Code != "" {
		t.Fatalf("the approved invite is %+v, want open, start waiting, and no code for the seat while the daemon may start it", inv)
	}
	shown := s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Invite: inv.ID}).Invites
	if len(shown) != 1 || shown[0].Code == "" {
		t.Fatalf("show_invite of a waiting start answered %+v, want its code", shown)
	}
	code := shown[0].Code
	if out := claim(false, repo); len(out.Starts) != 0 {
		t.Errorf("a claim that does not allow starts was handed %+v", out.Starts)
	}
	starts := map[string]cockpitapi.RelayStart{}
	for _, x := range claim(true, repo).Starts {
		starts[x.Invite] = x
	}
	st, ok := starts[inv.ID]
	_, ok2 := starts[inv2.ID]
	if _, ok3 := starts[inv3.ID]; !ok || !ok2 || !ok3 {
		t.Fatalf("a claim that allows starts in %s was not handed the starts of %s, %s and %s: %+v", repo, inv.ID, inv2.ID, inv3.ID, starts)
	}
	if st.Code != code || st.Repo != repo || st.Seat != sp.Seat || st.Room != confirmed.Room || st.Provider != sp.Provider || st.Model != sp.Model {
		t.Errorf("the start is %+v, want the invite's code, room, seat, repo, provider and model", st)
	}
	for _, x := range claim(true, repo).Starts {
		if x.Invite == inv.ID || x.Invite == inv2.ID || x.Invite == inv3.ID {
			t.Errorf("start %s was handed out twice", x.Invite)
		}
	}
	if got := s.seatInvites(t, lead)[sp.Seat].Start; got != cockpitapi.StartStarting {
		t.Errorf("a start handed out is %q, want %q", got, cockpitapi.StartStarting)
	}
	result := func(id, machine string, ok bool) rawResp {
		return s.machinePost(t, cockpitapi.RouteRoomsRelayStarted, cockpitapi.RelayStartResult{Invite: id, MachineID: machine, OK: ok,
			Reason: "no working folder for the repo", ThreadID: "conformance-thread"}, nil)
	}
	wantStatus(t, result(inv.ID, s.uniq("other-machine"), false), http.StatusForbidden, "a start result naming another machine")
	wantStatus(t, result(s.uniq("no-such-invite"), s.machineID, false), http.StatusNotFound, "a start result for an unknown invite")
	wantStatus(t, result(inv.ID, s.machineID, false), 0, "a failed start result")
	wantStatus(t, result(inv.ID, s.machineID, true), 0, "a repeated start result")
	if got := s.seatInvites(t, lead)[sp.Seat]; got.Start != cockpitapi.StartFailed || got.Reason == "" || got.Status != cockpitapi.InviteOpen || got.Code != code {
		t.Errorf("after a failed start the invite is %+v, want start failed with a reason, still open, its code shown to the seat", got)
	}
	r, acc := s.accept(t, code, s.uniq("sess"))
	if wantStatus(t, r, 0, "accept after a failed start"); acc.Seat.Handle != sp.Seat {
		t.Errorf("accept after a failed start answered seat %q, want %q", acc.Seat.Handle, sp.Seat)
	}

	code2 := s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Invite: inv2.ID}).Invites
	if len(code2) != 1 {
		t.Fatalf("show_invite of %s answered %+v", inv2.ID, code2)
	}
	if r, _ := s.accept(t, code2[0].Code, s.uniq("sess")); !ok2xx(r) {
		t.Errorf("accept while the start is in progress: status %d: %s", r.Status, clip(r.Body))
	}
	wantStatus(t, result(inv2.ID, s.machineID, true), 0, "a start result after the session accepted")
	if got := s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Invite: inv2.ID}).Invites; len(got) != 1 ||
		got[0].Status != cockpitapi.InviteAccepted || got[0].Start != cockpitapi.StartStarted || got[0].ThreadID != "conformance-thread" {
		t.Errorf("a start result after the session accepted left the invite %+v, want accepted, started, with the thread id", got)
	}

	epoch = time.Now().UTC().Add(2 * time.Second).Format(time.RFC3339) // the daemon restarted
	claim(true, repo)
	if got := s.seatInvites(t, lead)[sp3.Seat]; got.Start != cockpitapi.StartFailed || got.Reason == "" {
		t.Errorf("after its daemon restarted, a start in progress is %+v, want failed with a reason", got)
	}
	if r, _ := s.accept(t, s.seatInvites(t, lead)[sp3.Seat].Code, s.uniq("sess")); !ok2xx(r) {
		t.Errorf("accept after the restart failed the start: status %d: %s", r.Status, clip(r.Body))
	}
	wantStatus(t, result(inv3.ID, s.machineID, true), 0, "a start result after a restart and an accept")
	if got := s.owner(t, cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRequest{Invite: inv3.ID}).Invites; len(got) != 1 ||
		got[0].Status != cockpitapi.InviteAccepted || got[0].Start != cockpitapi.StartStarted || got[0].ThreadID != "conformance-thread" {
		t.Errorf("a result that arrived after the server failed the start and the session accepted left the invite %+v, want accepted, started, with the thread id", got)
	}
}

// caseLeadAsks: every read of the lead carries its open asks, oldest first,
// their text cut at 200 bytes on a rune boundary, also when nothing is new; an
// ask the lead forwarded is gone, and so is an answered one; a member that is
// not the lead never gets them. The lead asks a helper first, whose turn keeps
// the asks with the lead.
func (s *suite) caseLeadAsks(t testT) {
	lead, member, helper := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, member, helper)
	s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	long := "@" + cockpitapi.OwnerMention + " " + strings.Repeat("é", 150)
	q1 := s.mustPost(t, room, member, long, 0).Seq
	q2 := s.mustPost(t, room, member, "@"+cockpitapi.OwnerMention+" and the docs? "+s.uniq("q"), 0).Seq
	read := func(seat string) cockpitapi.ReadRoomResponse {
		t.Helper()
		out, err := s.machineClient().ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat)})
		if err != nil {
			t.Fatalf("ReadRoom %s: %v", seat, err)
		}
		return out
	}
	want := func(when string, asks []cockpitapi.RoomPinLine, seqs ...int) {
		t.Helper()
		var got []int
		for _, a := range asks {
			got = append(got, a.Seq)
			if a.ID != int64(a.Seq) || a.Author != member || len(a.Text) > 200 || !utf8.ValidString(a.Text) {
				t.Errorf("%s: ask %+v, want ID and Seq the message's seq, Author %s, Text at most 200 bytes of whole runes", when, a, member)
			}
		}
		if !slices.Equal(got, seqs) {
			t.Errorf("%s: asks %v, want %v", when, got, seqs)
		}
	}
	first := read(lead)
	want("the lead's first read", first.Asks, q1, q2)
	if len(first.Asks) > 0 && (len(first.Asks[0].Text) < 197 || !strings.HasPrefix(long, first.Asks[0].Text)) {
		t.Errorf("the ask's text is %d bytes, want the first 200 bytes of the message cut on a rune boundary", len(first.Asks[0].Text))
	}
	s.mustPost(t, room, lead, "@"+helper+" please check the docs "+s.uniq("w"), 0)
	again := read(lead)
	want("a later read of the lead with nothing new", again.Asks, q1, q2)
	want("a member's read", read(member).Asks)
	s.mustPost(t, room, lead, "@"+cockpitapi.OwnerMention+" your call on the first "+s.uniq("f"), q1)
	want("the lead's read after it forwarded the first ask", read(lead).Asks, q2)
	s.mustPost(t, room, lead, "@"+member+" yes to the docs "+s.uniq("a"), 0)
	want("the lead's read after it answered", read(lead).Asks)
}

// caseNobodyLeft: an ask to the lead waits while any turn is queued in the room,
// also another seat's, and becomes the owner's once none is left; it stays the
// owner's, and the lead may still answer it.
func (s *suite) caseNobodyLeft(t testT) {
	lead, m1, m2 := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, m1, m2)
	s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	ask := "@" + cockpitapi.OwnerMention + " "
	q1 := s.mustPost(t, room, m1, ask+"keep the v1 API? "+s.uniq("q"), 0).Seq
	q2 := s.mustPost(t, room, m2, ask+"and the schema? "+s.uniq("q"), 0).Seq
	s.mustPost(t, room, lead, "@"+m1+" yes, keep it "+s.uniq("a"), 0)
	if got := s.record(t, room, q1).Ask; got != cockpitapi.AskAnswered {
		t.Errorf("the ask the lead answered is %q, want %q", got, cockpitapi.AskAnswered)
	}
	if m := s.record(t, room, q2); m.AskTo != lead || s.ownerPrompt(t, room, q2) {
		t.Errorf("while %s still has a turn the other ask is %+v, want it with the lead %s and no prompt of the owner", m1, m, lead)
	}
	if _, err := s.machineClient().PassRoom(s.ctx(t), target(room, m1)); err != nil {
		t.Fatalf("PassRoom: %v", err)
	}
	if m := s.record(t, room, q2); m.Ask != cockpitapi.AskOpen || m.AskTo != "" || !s.ownerPrompt(t, room, q2) {
		t.Errorf("with no turn left in the room the ask the lead did not answer is %+v, want an open ask to the owner", m)
	}
	s.say(t, room, "@"+lead+" over to you "+s.uniq("o"))
	if m := s.record(t, room, q2); m.AskTo != "" {
		t.Errorf("an ask that became the owner's went back to %q once the lead had a turn again", m.AskTo)
	}
	s.mustPost(t, room, lead, "@"+m2+" yes to the schema "+s.uniq("a"), 0)
	if m := s.record(t, room, q2); m.Ask != cockpitapi.AskOpen || !s.ownerPrompt(t, room, q2) {
		t.Errorf("an ask that became the owner's, after the lead mentioned its asker, is %+v, want it open and a prompt of the owner", m)
	}
}

// caseForwardOnce: a forward answers neither the ask it forwards nor other asks
// of the seats it mentions; a second forward of an ask is 409 naming the first;
// an ask with an open forward is never a prompt, also once the owner takes the
// lead; the owner's answer to the asker ends both; dismissing the forward ends
// both; and deleting the forward's author dismisses its own asks and makes the
// forwarded ask the owner's.
func (s *suite) caseForwardOnce(t testT) {
	lead, m1, m2 := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, m1, m2)
	setLead := func(seat string) {
		s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat})
	}
	setLead(lead)
	ask := "@" + cockpitapi.OwnerMention + " "
	q1 := s.mustPost(t, room, m1, ask+"keep the v1 API? "+s.uniq("q"), 0).Seq
	q2 := s.mustPost(t, room, m2, ask+"and the schema? "+s.uniq("q"), 0).Seq
	f1 := s.mustPost(t, room, lead, "@"+m1+" @"+m2+" I pass the API question on "+s.uniq("f"), q1).Seq
	if a, b := s.record(t, room, q1), s.record(t, room, q2); a.Ask != cockpitapi.AskOpen || b.Ask != cockpitapi.AskOpen {
		t.Errorf("a forward that mentions the askers left the asks %q and %q, want both open", a.Ask, b.Ask)
	}
	_, err := s.seatPost(t, room, lead, "and again "+s.uniq("f"), q1)
	if ae := refusedWith(t, err, http.StatusConflict); !strings.Contains(ae.ErrMsg, strconv.Itoa(f1)) {
		t.Errorf("the refusal of a second forward does not name the open forward %d: %q", f1, ae.ErrMsg)
	}
	if s.ownerPrompt(t, room, q1) || !s.ownerPrompt(t, room, f1) {
		t.Errorf("a forwarded ask must not be a prompt of the owner, its forward must")
	}
	setLead("")
	if s.ownerPrompt(t, room, q1) {
		t.Errorf("a forwarded ask is a prompt of the owner once the owner took the lead")
	}
	s.say(t, room, "@"+m1+" yes, keep it "+s.uniq("o"))
	if a, f := s.record(t, room, q1).Ask, s.record(t, room, f1).Ask; a != cockpitapi.AskAnswered || f != cockpitapi.AskAnswered {
		t.Errorf("after the owner answered the asker: ask %q, forward %q; want both %q", a, f, cockpitapi.AskAnswered)
	}

	setLead(lead)
	q3 := s.mustPost(t, room, m1, ask+"and the docs? "+s.uniq("q"), 0).Seq
	f3 := s.mustPost(t, room, lead, "passing it on "+s.uniq("f"), q3).Seq
	s.owner(t, cockpitapi.RoomOwnerDismiss, cockpitapi.RoomOwnerRequest{Room: room, Seq: f3})
	if got := s.record(t, room, q3).Ask; got != cockpitapi.AskDismissed {
		t.Errorf("after the owner dismissed a forward the ask it forwarded is %q, want %q", got, cockpitapi.AskDismissed)
	}
	q4 := s.mustPost(t, room, m1, ask+"and the tests? "+s.uniq("q"), 0).Seq
	f4 := s.mustPost(t, room, lead, "passing it on "+s.uniq("f"), q4).Seq
	own := s.mustPost(t, room, lead, ask+"may I merge? "+s.uniq("q"), 0).Seq
	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: lead})
	if f, o := s.record(t, room, f4).Ask, s.record(t, room, own).Ask; f != cockpitapi.AskDismissed || o != cockpitapi.AskDismissed {
		t.Errorf("the forward and the own ask of a deleted seat are %q and %q, want both %q", f, o, cockpitapi.AskDismissed)
	}
	if m := s.record(t, room, q4); m.Ask != cockpitapi.AskOpen || m.AskTo != "" || !s.ownerPrompt(t, room, q4) {
		t.Errorf("an ask whose forward's author was deleted is %+v, want an open ask to the owner", m)
	}
}

// caseLeadAnswers: the lead's post that mentions a seat answers neither that
// seat's ask that went straight to the owner (posted during a turn the owner
// caused), nor its forwarded ask, nor an ask that went to the lead and was
// handed back to the owner since; it answers an ask that is with it now.
func (s *suite) caseLeadAnswers(t testT) {
	lead, m1, m2 := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, m1, m2)
	s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	ask := "@" + cockpitapi.OwnerMention + " "
	s.say(t, room, "@"+m1+" one question for you "+s.uniq("o"))
	direct := s.mustPost(t, room, m1, ask+"is it urgent? "+s.uniq("q"), 0).Seq
	if m := s.record(t, room, direct); m.AskTo != "" {
		t.Fatalf("an ask during a turn the owner caused went to %q, want the owner", m.AskTo)
	}
	s.mustPost(t, room, lead, "@"+m1+" noted "+s.uniq("a"), 0)
	if m := s.record(t, room, direct); m.Ask != cockpitapi.AskOpen || !s.ownerPrompt(t, room, direct) {
		t.Errorf("an ask that went straight to the owner, after the lead mentioned its asker, is %+v, want it open and a prompt of the owner", m)
	}

	q2 := s.mustPost(t, room, m2, ask+"and the schema? "+s.uniq("q"), 0).Seq
	f2 := s.mustPost(t, room, lead, "passing it on "+s.uniq("f"), q2).Seq
	s.mustPost(t, room, lead, "@"+m2+" the owner will say "+s.uniq("a"), 0)
	if a, f := s.record(t, room, q2).Ask, s.record(t, room, f2).Ask; a != cockpitapi.AskOpen || f != cockpitapi.AskOpen {
		t.Errorf("after the lead mentioned the asker of a forwarded ask: ask %q, forward %q; want both open", a, f)
	}

	q3 := s.mustPost(t, room, m1, ask+"and the docs? "+s.uniq("q"), 0).Seq
	if got := s.record(t, room, q3).AskTo; got != lead {
		t.Fatalf("a member's ask went to %q, want the lead %s", got, lead)
	}
	mute := func(on bool) {
		s.owner(t, cockpitapi.RoomOwnerMute, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead, On: &on})
	}
	mute(true)
	mute(false)
	if got := s.record(t, room, q3).AskTo; got != "" {
		t.Fatalf("after the lead was muted its ask is with %q, want the owner", got)
	}
	q5 := s.mustPost(t, room, m1, ask+"and the changelog? "+s.uniq("q"), 0).Seq
	if got := s.record(t, room, q5).AskTo; got != lead {
		t.Fatalf("a member's ask went to %q, want the lead %s", got, lead)
	}
	s.mustPost(t, room, lead, "@"+m1+" yes to the docs "+s.uniq("a"), 0)
	if m := s.record(t, room, q3); m.Ask != cockpitapi.AskOpen || !s.ownerPrompt(t, room, q3) {
		t.Errorf("an ask that went to the lead and was handed back, after the lead mentioned its asker, is %+v, want it open and a prompt of the owner", m)
	}
	if got := s.record(t, room, q5).Ask; got != cockpitapi.AskAnswered {
		t.Errorf("an ask that is with the lead, answered by the lead, is %q, want %q", got, cockpitapi.AskAnswered)
	}
	if got := s.record(t, room, direct).Ask; got != cockpitapi.AskOpen {
		t.Errorf("an ask that went straight to the owner is %q after the lead's second mention of its asker, want open", got)
	}
}

// caseReadLead: every read of every member names the room's lead, the lead's
// and a member's, a read with nothing new and a peek, at once after set_lead
// moves it, and none once the owner clears it.
func (s *suite) caseReadLead(t testT) {
	lead, member, other := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, lead, member, other)
	setLead := func(seat string) {
		s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: seat})
	}
	zero := 0
	want := func(seat, lead, when string, since *int) {
		t.Helper()
		out, err := s.machineClient().ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat), SinceSeq: since})
		if err != nil {
			t.Fatalf("ReadRoom %s: %v", seat, err)
		}
		if out.Lead != lead {
			t.Errorf("%s: the read of %s names the lead %q, want %q", when, seat, out.Lead, lead)
		}
	}
	want(member, "", "a room with no lead", nil)
	setLead(lead)
	want(member, lead, "a member's first read after set_lead", nil)
	want(member, lead, "a member's read with nothing new", nil)
	want(member, lead, "a member's peek", &zero)
	want(lead, lead, "the lead's read", nil)
	setLead(other)
	want(lead, other, "the old lead's read after set_lead to another seat", nil)
	want(member, other, "a member's read after set_lead to another seat", nil)
	setLead("")
	want(member, "", "a member's read after the owner cleared the lead", nil)
}

// caseBudgetMax: the owner may set a room's budget up to RoomMaxTurnBudget, at
// create and with set_budget, and not above.
func (s *suite) caseBudgetMax(t testT) {
	max, over := cockpitapi.RoomMaxTurnBudget, cockpitapi.RoomMaxTurnBudget+1
	room := s.owner(t, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: s.uniq("room"), Budget: &max}).Room
	if b := s.detail(t, room).TurnBudget; b == nil || *b != max {
		t.Errorf("a room created with budget %d has %v", max, b)
	}
	room = s.newRoom(t)
	s.owner(t, cockpitapi.RoomOwnerSetBudget, cockpitapi.RoomOwnerRequest{Room: room, Budget: &max})
	if b := s.detail(t, room).TurnBudget; b == nil || *b != max {
		t.Errorf("set_budget %d left the budget %v", max, b)
	}
	wantStatus(t, s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSetBudget, cockpitapi.RoomOwnerRequest{Room: room, Budget: &over}, nil), http.StatusBadRequest, "set_budget above the maximum")
}
