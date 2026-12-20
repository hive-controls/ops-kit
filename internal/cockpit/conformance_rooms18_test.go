package cockpit_test

// The contract 1.8 families: rooms-discussion (capability rooms.discussion),
// rooms-alias (rooms.alias) and rooms-all (rooms.all). The client has no methods
// for the owner actions of 1.8, so the cases send them raw, built from the
// cockpitapi constants and types, as the rooms-invites family does.
//
// Every case needs rooms and rooms.owner and its own capability, and a server
// without it (a 1.7 server) skips the case as "needs <capability>". A server that
// advertises rooms.discussion needs the login secret: without it the discussion
// cases fail, because only a signed-in person starts a discussion.
//
// What the families do not cover, and why: a discussion that ends by its time,
// by the owner's absence or by its turn ceiling (a run cannot move a server's
// clock, and sixty turns is a slow case); that a claim or a read never starts a
// discussion turn after the end (the end cancels them, which is covered); a
// re-take by the holding session that changes the alias (the rule is in the
// contract text and the opskit tests; the fake's take path was not changed for
// it); the wording of a system line beyond the names it must carry.

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

var (
	roomsDiscussionCaps = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsDiscussion}
	roomsAliasCaps      = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsAlias}
	roomsAllCaps        = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsAll}
)

func (s *suite) roomsDiscussionFamily(t *testing.T) { s.runRoomCases(t, s.roomsDiscussionCases()) }
func (s *suite) roomsAliasFamily(t *testing.T)      { s.runRoomCases(t, s.roomsAliasCases()) }
func (s *suite) roomsAllFamily(t *testing.T)        { s.runRoomCases(t, s.roomsAllCases()) }

func (s *suite) roomsDiscussionCases() []roomCase {
	return []roomCase{
		{"a-discussion-is-started-by-a-person-and-checked", roomsDiscussionCaps, (*suite).caseDiscussChecks},
		{"a-discussion-wakes-every-other-seat-and-spends-no-budget", roomsDiscussionCaps, (*suite).caseDiscussionWakes},
	}
}

func (s *suite) roomsAliasCases() []roomCase {
	return []roomCase{
		{"the-owner-sets-and-clears-a-seats-shown-name", roomsAliasCaps, (*suite).caseSetAlias},
	}
}

func (s *suite) roomsAllCases() []roomCase {
	return []roomCase{
		{"the-owners-at-all-wakes-every-member-and-a-seats-wakes-none", roomsAllCaps, (*suite).caseAtAll},
	}
}

// rooms18Cases is every case of the three families.
func (s *suite) rooms18Cases() []roomCase {
	return append(append(s.roomsDiscussionCases(), s.roomsAliasCases()...), s.roomsAllCases()...)
}

func (s *suite) needLoginForDiscussion(t testT) map[string]string {
	t.Helper()
	if s.login == "" {
		t.Fatalf("the server advertises %s, so %s is required: only a signed-in person starts a discussion", cockpitapi.CapabilityRoomsDiscussion, confLoginSecret)
	}
	_, withOrigin := s.signedIn(t)
	return withOrigin
}

func (s *suite) discuss(t testT, room string, minutes *int, human map[string]string) rawResp {
	t.Helper()
	token := s.admin
	if human != nil {
		token = ""
	}
	return s.ownerRaw(t, token, cockpitapi.RoomOwnerDiscuss, cockpitapi.RoomOwnerRequest{Room: room, Minutes: minutes}, human)
}

func queuedFor(d cockpitapi.RoomDetailResponse, seat string) bool {
	return slices.ContainsFunc(d.Turns, func(tu cockpitapi.RoomTurn) bool { return tu.Seat == seat && tu.Status == cockpitapi.TurnQueued })
}

func systemLines(m cockpitapi.RoomMessagesResponse) []string {
	var out []string
	for _, r := range m.Messages {
		if r.Kind == cockpitapi.MessageKindSystem {
			out = append(out, r.Body)
		}
	}
	return out
}

func (s *suite) caseDiscussChecks(t testT) {
	human := s.needLoginForDiscussion(t)
	a := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a)
	thirty, over, zero := 30, cockpitapi.RoomMaxDiscussionMinutes+1, 0
	wantStatus(t, s.discuss(t, room, &thirty, nil), http.StatusForbidden, "the admin tier starting a discussion")
	wantStatus(t, s.discuss(t, room, nil, human), http.StatusBadRequest, "a discuss with no minutes")
	wantStatus(t, s.discuss(t, room, &over, human), http.StatusBadRequest, "a discussion longer than the maximum")
	began := time.Now()
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	d := s.detail(t, room).Room.Discussion
	if d == nil {
		t.Fatal("the room's summary carries no discussion after it started")
	}
	until, err := time.Parse(time.RFC3339, d.Until)
	if err != nil || until.Before(began.Add(25*time.Minute)) || until.After(began.Add(35*time.Minute)) || d.EndedReason != "" || d.TurnsUsed != 0 {
		t.Errorf("a 30-minute discussion just started reads %+v (%v)", *d, err)
	}
	wantStatus(t, s.discuss(t, room, &zero, nil), 0, "the admin tier ending a discussion")
	if d := s.detail(t, room).Room.Discussion; d == nil || d.EndedReason != cockpitapi.DiscussionEndedOff {
		t.Errorf("an ended discussion reads %+v in the room's summary, want ended_reason %q", d, cockpitapi.DiscussionEndedOff)
	}
	wantStatus(t, s.discuss(t, room, &zero, nil), 0, "ending a discussion that is not on")
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	wantStatus(t, s.discuss(t, room, &zero, nil), http.StatusConflict, "a discuss in a closed room")
}

func (s *suite) caseDiscussionWakes(t testT) {
	human := s.needLoginForDiscussion(t)
	a, b, c := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, b, c)
	thirty, zero := 30, 0
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	before := s.detail(t, room)
	lines := len(systemLines(s.transcript(t, room)))
	s.mustPost(t, room, a, "a thought for the whole room", 0)
	after := s.detail(t, room)
	for _, h := range []string{b, c} {
		if !queuedFor(after, h) {
			t.Errorf("a message in a discussion queued no turn for the member %s", h)
		}
	}
	if queuedFor(after, a) {
		t.Errorf("a message in a discussion queued a turn for its own author")
	}
	if before.TurnsUsed == nil || after.TurnsUsed == nil || *after.TurnsUsed != *before.TurnsUsed {
		t.Errorf("discussion turns moved the room's turn count: %v before, %v after", before.TurnsUsed, after.TurnsUsed)
	}
	if d := after.Room.Discussion; d == nil || d.TurnsUsed != 2 {
		t.Errorf("two discussion turns read as %+v, want turns_used 2", d)
	}
	if n := len(systemLines(s.transcript(t, room))); n != lines {
		t.Errorf("a discussion turn wrote %d system line(s), want none", n-lines)
	}
	peek := func(seat string) *cockpitapi.RoomDiscussion {
		out, err := s.machineClient().ReadRoom(s.ctx(t), cockpitapi.ReadRoomRequest{RoomTarget: target(room, seat), SinceSeq: ptr(0)})
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return out.Discussion
	}
	if peek(b) == nil {
		t.Errorf("a read while the discussion is on carries no discussion")
	}
	wantStatus(t, s.discuss(t, room, &zero, nil), 0, "ending a discussion")
	ended := s.detail(t, room)
	for _, h := range []string{b, c} {
		if queuedFor(ended, h) {
			t.Errorf("the discussion turn of %s is still queued after the discussion ended", h)
		}
	}
	if peek(b) != nil {
		t.Errorf("a read after the discussion ended still carries it")
	}
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "starting a discussion again")
	s.owner(t, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: room, On: ptr(true)})
	if d := s.detail(t, room).Room.Discussion; d == nil || d.EndedReason != cockpitapi.DiscussionEndedPaused {
		t.Errorf("a discussion in a paused room reads %+v, want ended_reason %q", d, cockpitapi.DiscussionEndedPaused)
	}
}

func (s *suite) setAlias(t testT, seat, alias string) rawResp {
	t.Helper()
	return s.ownerRaw(t, s.admin, cockpitapi.RoomOwnerSetAlias, cockpitapi.RoomOwnerRequest{Seat: seat, Alias: alias}, nil)
}

func aliasIn(d cockpitapi.RoomDetailResponse, seat string) string {
	for _, m := range d.Members {
		if m.Handle == seat {
			return m.Alias
		}
	}
	return ""
}

func (s *suite) caseSetAlias(t testT) {
	a, b := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, b)
	// A single token, so no handle of another run passes for a prefix of it.
	shown := s.term("shown")
	wantStatus(t, s.setAlias(t, s.uniq("nobody"), shown), http.StatusNotFound, "an alias for a seat that does not exist")
	lines := len(systemLines(s.transcript(t, room)))
	wantStatus(t, s.setAlias(t, a, shown), 0, "the owner setting an alias")
	if got := aliasIn(s.detail(t, room), a); got != shown {
		t.Errorf("the seat's alias reads %q after set_alias, want %q", got, shown)
	}
	sys := systemLines(s.transcript(t, room))
	if len(sys) != lines+1 || !strings.Contains(sys[len(sys)-1], a) || !strings.Contains(sys[len(sys)-1], shown) {
		t.Errorf("setting an alias wrote system lines %q after %d, want one that names the seat and the alias", sys, lines)
	}
	wantStatus(t, s.setAlias(t, a, shown), 0, "setting the alias the seat has")
	if n := len(systemLines(s.transcript(t, room))); n != lines+1 {
		t.Errorf("setting the alias a seat has wrote %d more system line(s), want none", n-lines-1)
	}
	for alias, status := range map[string]int{
		cockpitapi.OwnerMention:        http.StatusBadRequest,
		cockpitapi.OwnerMention + "-x": http.StatusBadRequest,
		b:                              http.StatusConflict,
		b + "-x":                       http.StatusConflict,
	} {
		wantStatus(t, s.setAlias(t, a, alias), status, "the alias "+alias)
	}
	s.say(t, room, "@"+shown+" a word for the shown name")
	if queuedFor(s.detail(t, room), a) {
		t.Errorf("a mention of the alias woke the seat: only the handle is a mention name")
	}
	wantStatus(t, s.setAlias(t, a, ""), 0, "the owner clearing an alias")
	if got := aliasIn(s.detail(t, room), a); got != "" {
		t.Errorf("the seat's alias reads %q after it was cleared", got)
	}
}

func (s *suite) caseAtAll(t testT) {
	a, b, c := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, b, c)
	resp := s.mustPost(t, room, a, "@"+cockpitapi.AllMention+" have a look", 0)
	if len(resp.Notes) == 0 {
		t.Errorf("a seat's @all got no note")
	}
	if d := s.detail(t, room); queuedFor(d, b) || queuedFor(d, c) {
		t.Errorf("a seat's @all woke a member")
	}
	s.owner(t, cockpitapi.RoomOwnerMute, cockpitapi.RoomOwnerRequest{Room: room, Seat: c, On: ptr(true)})
	lines := len(systemLines(s.transcript(t, room)))
	seq := s.say(t, room, "@"+cockpitapi.AllMention+" have a look")
	d := s.detail(t, room)
	if !queuedFor(d, a) || !queuedFor(d, b) || queuedFor(d, c) {
		t.Errorf("the owner's @all queued a=%v b=%v c(muted)=%v, want a and b only", queuedFor(d, a), queuedFor(d, b), queuedFor(d, c))
	}
	tr := s.transcript(t, room)
	for _, m := range tr.Messages {
		if m.Seq == seq && (!slices.Contains(m.Mentions, a) || !slices.Contains(m.Mentions, b) || slices.Contains(m.Mentions, cockpitapi.AllMention)) {
			t.Errorf("the owner's @all message has mentions %v, want the members it reached and not %q", m.Mentions, cockpitapi.AllMention)
		}
	}
	if n := len(systemLines(tr)); n != lines+1 {
		t.Errorf("the owner's @all wrote %d system line(s), want one", n-lines)
	}
	other := s.newRoom(t, a, b)
	s.say(t, other, "@"+cockpitapi.HereMention+" have a look")
	if d := s.detail(t, other); !queuedFor(d, a) || !queuedFor(d, b) {
		t.Errorf("the owner's @here queued a=%v b=%v, want both, as @all", queuedFor(d, a), queuedFor(d, b))
	}
}
