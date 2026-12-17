package cockpit_test

// The rooms-invites family (capability rooms.invites, contract 1.7): invites and
// their codes, accept, the room lead and forwarded asks, daemon starts, and the
// turn budget up to RoomMaxTurnBudget. The client has no methods for the routes
// of 1.7 yet, so the cases send them raw, built from the cockpitapi constants and
// types; the routes of earlier versions go through the client as elsewhere.
//
// Every case needs rooms, rooms.owner and rooms.invites, and a server without
// rooms.invites (a 1.6 server) skips them all as "needs rooms.invites".
//
// What the family does not cover, and why: the 24-hour expiry of an open invite
// and of a pending one with its request, and the 20 minutes after which a start
// handed out with no result reads as failed (a run cannot move a server's
// clock); that a code is not stored in clear text and carries 50 bits (not
// observable); the wording of an error or of PostRoomResponse.Notes beyond what
// it must name.

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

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
// machine, by a session that already holds a seat; and the handles an invite may
// not name or holds.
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
}

func memberHandles(d cockpitapi.RoomDetailResponse) []string {
	var out []string
	for _, m := range d.Members {
		out = append(out, m.Handle)
	}
	return out
}

// caseInviteRequest: a create request with invites shows them and opens exactly
// them on approval, the asker becomes the lead, a later invite request is the
// lead's alone and needs one more approval, and a denied one frees its handle.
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
	create.Invites = []cockpitapi.InviteSpec{a, b}
	resp, err := c.RequestRoom(s.ctx(t), create)
	if err != nil {
		t.Fatalf("RequestRoom with invites: %v", err)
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

	later := func(seat string) (cockpitapi.RequestRoomResponse, error) {
		return c.RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Room: room, Seat: seat},
			Kind: cockpitapi.RequestKindInvite, Invites: []cockpitapi.InviteSpec{{Seat: s.uniq("inv")}}})
	}
	_, err = later(member)
	refusedWith(t, err, http.StatusForbidden)
	more, err := later(lead)
	if err != nil {
		t.Fatalf("the lead's invite request: %v", err)
	}
	h := more.Request.Invites[0].Seat
	if in := s.seatInvites(t, lead)[h]; in.Status != cockpitapi.InvitePending || in.Code != "" {
		t.Errorf("a later invite before its approval is %+v, want pending with no code", in)
	}
	s.owner(t, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: more.Request.ID})
	if in := s.seatInvites(t, lead)[h]; in.Status != cockpitapi.InviteOpen || in.Code == "" {
		t.Errorf("a later invite after its approval is %+v, want open with a code", in)
	}
	codes = append(codes, s.seatInvites(t, lead)[h].Code)

	gone, err := later(lead)
	if err != nil {
		t.Fatalf("the lead's invite request: %v", err)
	}
	s.owner(t, cockpitapi.RoomOwnerDenyRequest, cockpitapi.RoomOwnerRequest{Request: gone.Request.ID})
	freed := gone.Request.Invites[0].Seat
	if in, ok := s.seatInvites(t, lead)[freed]; ok {
		t.Errorf("the invite of a denied request is still the seat's: %+v", in)
	}
	take := s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	take.Handle = freed
	if resp, err := c.TakeSeat(s.ctx(t), take); err != nil {
		t.Errorf("the handle of a denied invite is not free: %v", err)
	} else {
		s.trackSeat(resp.Seat.Handle)
	}
	s.noCode(t, cockpitapi.RouteRoomsRequests+"?"+cockpitapi.QueryStatus+"="+cockpitapi.RequestStatusAll+"&"+cockpitapi.QuerySeat+"="+url.QueryEscape(lead), "the requests list", codes...)
	s.noCode(t, cockpitapi.RouteRooms+"/"+url.PathEscape(room), "the room's detail", codes...)
}

// caseLeadRouting: in a room with a lead a member's ask goes to the lead, which
// answers it or forwards it; the owner's answer to a forward answers both asks
// and reaches the asker; during a turn the owner caused, an ask reaches the owner.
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
	s.say(t, room, "@"+member+" one question for you "+s.uniq("o"))
	direct := s.mustPost(t, room, member, ask+"is it urgent? "+s.uniq("q"), 0).Seq
	if m := s.record(t, room, direct); m.AskTo != "" || !s.ownerPrompt(t, room, direct) {
		t.Errorf("an ask during a turn the owner caused is %+v, want it to reach the owner", m)
	}
}

// caseSetLead: set_lead takes a member only, the owner takes the lead with no
// seat, and a lead that the owner replaces, removes or deletes, or that leaves,
// is no longer the lead; its open asks come to the owner.
func (s *suite) caseSetLead(t testT) {
	lead, member, outsider := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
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
	wantStatus(t, s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: outsider}, nil), http.StatusConflict, "set_lead of a seat that is not a member")
	wantStatus(t, s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: s.uniq("no-such-seat")}, nil), http.StatusNotFound, "set_lead of a seat that does not exist")
	set(lead)
	set(lead)
	leadIs(lead, "set_lead")
	handedBack := func(after string, seq int) {
		t.Helper()
		if m := s.record(t, room, seq); m.AskTo != "" || !s.ownerPrompt(t, room, seq) {
			t.Errorf("after %s the open ask to the old lead is %+v, want an ask to the owner", after, m)
		}
	}
	q := s.mustPost(t, room, member, "@"+cockpitapi.OwnerMention+" first "+s.uniq("q"), 0).Seq
	if got := s.record(t, room, q).AskTo; got != lead {
		t.Fatalf("a member's ask went to %q, want the lead %s", got, lead)
	}
	set("")
	leadIs("", "the owner took the lead")
	handedBack("the owner took the lead", q)

	set(lead)
	q = s.mustPost(t, room, member, "@"+cockpitapi.OwnerMention+" second "+s.uniq("q"), 0).Seq
	s.owner(t, cockpitapi.RoomOwnerRemoveMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	leadIs("", "the lead was removed")
	handedBack("the lead was removed", q)

	set(member)
	if _, err := s.machineClient().LeaveRoom(s.ctx(t), target(room, member)); err != nil {
		t.Fatalf("LeaveRoom: %v", err)
	}
	leadIs("", "the lead left")
	s.owner(t, cockpitapi.RoomOwnerAddMember, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	set(lead)
	s.owner(t, cockpitapi.RoomOwnerDeleteSeat, cockpitapi.RoomOwnerRequest{Seat: lead})
	leadIs("", "the lead was deleted")
}

// caseDaemonStart: an invite with auto_start is refused for a machine that does
// not allow starts or does not list the repo, saying which; its approval counts
// only from a signed-in person; the start is handed out once, only to a claim
// that allows starts; the result is recorded, and a failed start leaves the
// code usable.
func (s *suite) caseDaemonStart(t testT) {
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
	ask := func() (cockpitapi.RequestRoomResponse, error) {
		return s.machineClient().RequestRoom(s.ctx(t), cockpitapi.RequestRoomPayload{RoomTarget: cockpitapi.RoomTarget{Seat: lead},
			Kind: cockpitapi.RequestKindCreate, Name: s.uniq("proposed"), Purpose: "conformance", Invites: []cockpitapi.InviteSpec{sp}})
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
	resp, err := ask()
	if err != nil {
		t.Fatalf("a request with a daemon start the machine allows: %v", err)
	}
	r := s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: resp.Request.ID}, nil)
	wantStatus(t, r, http.StatusForbidden, "the admin tier approving a daemon start")
	s.errorBody(t, r, s.admin)
	direct := s.spec()
	direct.AutoStart, direct.Repo = true, repo
	r = s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerInvite, cockpitapi.RoomOwnerRequest{Room: s.newRoom(t), Invites: []cockpitapi.InviteSpec{direct}}, nil)
	wantStatus(t, r, http.StatusForbidden, "the admin tier making an invite with auto_start")

	_, withOrigin := s.signedIn(t) // without a login secret the rest is skipped
	r = s.ownerRaw(t, "", cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerRequest{Request: resp.Request.ID}, withOrigin)
	var confirmed cockpitapi.RoomOwnerResponse
	if wantStatus(t, r, 0, "a signed-in person approving a daemon start"); ok2xx(r) {
		mustUnmarshal(t, r.Body, &confirmed)
		s.trackRoom(confirmed.Room)
	}
	inv := s.seatInvites(t, lead)[sp.Seat]
	if inv.Status != cockpitapi.InviteOpen || inv.Start != cockpitapi.StartWaiting || inv.Code == "" {
		t.Fatalf("the approved invite is %+v, want open, start waiting, with a code", inv)
	}
	if out := claim(false, repo); len(out.Starts) != 0 {
		t.Errorf("a claim that does not allow starts was handed %+v", out.Starts)
	}
	var st *cockpitapi.RelayStart
	for _, x := range claim(true, repo).Starts {
		if x.Invite == inv.ID {
			st = &x
		}
	}
	if st == nil {
		t.Fatalf("a claim that allows starts in %s was not handed the start of %s", repo, inv.ID)
	}
	if st.Code != inv.Code || st.Repo != repo || st.Seat != sp.Seat || st.Room != confirmed.Room || st.Provider != sp.Provider || st.Model != sp.Model {
		t.Errorf("the start is %+v, want the invite's code, room, seat, repo, provider and model", *st)
	}
	for _, x := range claim(true, repo).Starts {
		if x.Invite == inv.ID {
			t.Errorf("start %s was handed out twice", inv.ID)
		}
	}
	if got := s.seatInvites(t, lead)[sp.Seat].Start; got != cockpitapi.StartStarting {
		t.Errorf("a start handed out is %q, want %q", got, cockpitapi.StartStarting)
	}
	result := func(id, machine string, ok bool) rawResp {
		return s.machinePost(t, cockpitapi.RouteRoomsRelayStarted, cockpitapi.RelayStartResult{Invite: id, MachineID: machine, OK: ok, Reason: "no working folder for the repo"}, nil)
	}
	wantStatus(t, result(inv.ID, s.uniq("other-machine"), false), http.StatusForbidden, "a start result naming another machine")
	wantStatus(t, result(s.uniq("no-such-invite"), s.machineID, false), http.StatusNotFound, "a start result for an unknown invite")
	wantStatus(t, result(inv.ID, s.machineID, false), 0, "a failed start result")
	wantStatus(t, result(inv.ID, s.machineID, true), 0, "a repeated start result")
	if got := s.seatInvites(t, lead)[sp.Seat]; got.Start != cockpitapi.StartFailed || got.Reason == "" || got.Status != cockpitapi.InviteOpen {
		t.Errorf("after a failed start the invite is %+v, want start failed with a reason, still open", got)
	}
	r, acc := s.accept(t, inv.Code, s.uniq("sess"))
	if wantStatus(t, r, 0, "accept after a failed start"); acc.Seat.Handle != sp.Seat {
		t.Errorf("accept after a failed start answered seat %q, want %q", acc.Seat.Handle, sp.Seat)
	}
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
