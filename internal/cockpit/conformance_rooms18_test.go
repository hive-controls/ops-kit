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
// What the families do not cover, and why:
//   - a discussion that ends by its time or by the owner's absence (a run cannot
//     move a server's clock; that a person's message moves away_at is covered);
//   - a discussion that ends at its turn ceiling, and the turns of the same
//     write after it (sixty turns is a slow case);
//   - that a claim or a read never starts a discussion turn after the end (the
//     end cancels them, which is covered);
//   - the wake text of a discussion turn and of a folded one (a poll seat's read
//     carries no wake text; only a relay claim does);
//   - that a seat whose turn is running gets a discussion turn queued (the
//     suite has no relay daemon to hold a turn running);
//   - a re-take by the holding session that updates the alias and ignores
//     Handle: the fake's take path needs an edit that a hook refused, and the
//     owner has not decided on it; the rule is in the contract text and the
//     opskit tests only;
//   - a take whose alias passes for another name (the take path again);
//   - the "no seat has that name" line of an owner's send beyond naming the
//     seat; the wording of any system line beyond the names it must carry.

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
		{"an-extension-keeps-the-count-and-closing-ends-a-discussion", roomsDiscussionCaps, (*suite).caseDiscussionExtendClose},
		{"only-a-word-from-a-person-moves-the-away-limit", roomsDiscussionCaps, (*suite).caseDiscussionAway},
		{"seat-mentions-in-a-discussion-count-and-a-folded-turn-stays", roomsDiscussionCaps, (*suite).caseDiscussionMentions},
		{"a-leads-turn-from-an-ask-counts-in-a-discussion", append(slices.Clone(roomsDiscussionCaps), cockpitapi.CapabilityRoomsInvites), (*suite).caseDiscussionLead},
	}
}

func (s *suite) roomsAliasCases() []roomCase {
	return []roomCase{
		{"the-owner-sets-and-clears-a-seats-shown-name", roomsAliasCaps, (*suite).caseSetAlias},
		{"an-alias-change-writes-a-line-in-each-open-room-of-the-seat", roomsAliasCaps, (*suite).caseAliasRooms},
		{"a-mention-of-a-shown-name-names-the-seat", roomsAliasCaps, (*suite).caseAliasNote},
		{"an-alias-in-effect-is-not-judged-again", roomsAliasCaps, (*suite).caseAliasInEffect},
		{"an-alias-may-not-pass-for-an-open-invites-handle", append(slices.Clone(roomsAliasCaps), cockpitapi.CapabilityRoomsInvites), (*suite).caseAliasInvite},
	}
}

func (s *suite) roomsAllCases() []roomCase {
	return []roomCase{
		{"the-owners-at-all-wakes-every-member-and-a-seats-wakes-none", roomsAllCaps, (*suite).caseAtAll},
	}
}

// ownerActionTierProbes are the error-body probes of owner actions: no
// credential and an unknown one are 401, the read tier is 403 (the machine tier
// is a case of each family).
func ownerActionTierProbes(actions ...string) []tierProbe {
	var out []tierProbe
	for _, a := range actions {
		out = append(out, tierProbe{http.MethodPost, cockpitapi.RouteRoomsOwner + "/" + a, []byte(`{}`), true})
	}
	return out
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
	thirty, over, zero, below := 30, cockpitapi.RoomMaxDiscussionMinutes+1, 0, -1
	r := s.ownerRaw(t, s.machine, cockpitapi.RoomOwnerDiscuss, cockpitapi.RoomOwnerRequest{Room: room, Minutes: &zero}, nil)
	wantStatus(t, r, http.StatusForbidden, "the machine tier on discuss")
	wantStatus(t, s.discuss(t, s.uniq("no-room"), &zero, nil), http.StatusNotFound, "a discuss in a room that does not exist")
	wantStatus(t, s.discuss(t, room, &thirty, nil), http.StatusForbidden, "the admin tier starting a discussion")
	wantStatus(t, s.discuss(t, room, nil, human), http.StatusBadRequest, "a discuss with no minutes")
	wantStatus(t, s.discuss(t, room, &below, human), http.StatusBadRequest, "a discuss with minutes below 0")
	wantStatus(t, s.discuss(t, room, &over, human), http.StatusBadRequest, "a discussion longer than the maximum")
	paused := s.newRoom(t, a)
	s.owner(t, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: paused, On: ptr(true)})
	wantStatus(t, s.discuss(t, paused, &thirty, human), http.StatusConflict, "a discussion in a paused room")
	if d := s.detail(t, paused).Room.Discussion; d != nil {
		t.Errorf("a refused discuss in a paused room left a discussion: %+v", *d)
	}
	lines := len(systemLines(s.transcript(t, room)))
	began := time.Now()
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	if n := len(systemLines(s.transcript(t, room))); n != lines+1 {
		t.Errorf("starting a discussion wrote %d system line(s), want exactly one", n-lines)
	}
	d := s.detail(t, room).Room.Discussion
	if d == nil {
		t.Fatal("the room's summary carries no discussion after it started")
	}
	until, err := time.Parse(time.RFC3339, d.Until)
	if err != nil || until.Before(began.Add(25*time.Minute)) || until.After(began.Add(35*time.Minute)) || d.EndedReason != "" || d.TurnsUsed != 0 {
		t.Errorf("a 30-minute discussion just started reads %+v (%v)", *d, err)
	}
	lines = len(systemLines(s.transcript(t, room)))
	wantStatus(t, s.discuss(t, room, &zero, nil), 0, "the admin tier ending a discussion")
	if n := len(systemLines(s.transcript(t, room))); n != lines+1 {
		t.Errorf("ending a discussion wrote %d system line(s), want exactly one", n-lines)
	}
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

func parseTime(t testT, what, v string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, v)
	if err != nil {
		t.Fatalf("%s %q is not RFC 3339: %v", what, v, err)
	}
	return at
}

func (s *suite) caseDiscussionExtendClose(t testT) {
	human := s.needLoginForDiscussion(t)
	a, b, c := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, b, c)
	thirty, ninety := 30, 90
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	s.mustPost(t, room, a, "a thought for the whole room", 0)
	before := s.detail(t, room).Room.Discussion
	if before == nil || before.TurnsUsed != 2 {
		t.Fatalf("two discussion turns read as %+v, want turns_used 2", before)
	}
	wantStatus(t, s.discuss(t, room, &ninety, human), 0, "a signed-in person extending a discussion")
	after := s.detail(t, room).Room.Discussion
	if after == nil || after.TurnsUsed != before.TurnsUsed || after.EndedReason != "" ||
		!parseTime(t, "until", after.Until).After(parseTime(t, "until", before.Until)) {
		t.Errorf("an extension from 30 to 90 minutes reads %+v after %+v, want a later until and turns_used kept", after, *before)
	}
	// Closing the room ends the discussion, and the end writes no line of its own:
	// a room closed with a discussion gets the same lines as one closed without.
	plain := s.newRoom(t, a)
	n0 := len(systemLines(s.transcript(t, plain)))
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: plain})
	closeLines := len(systemLines(s.transcript(t, plain))) - n0
	n1 := len(systemLines(s.transcript(t, room)))
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: room})
	if d := s.detail(t, room).Room.Discussion; d == nil || d.EndedReason != cockpitapi.DiscussionEndedClosed {
		t.Errorf("a discussion in a closed room reads %+v, want ended_reason %q", d, cockpitapi.DiscussionEndedClosed)
	}
	if n := len(systemLines(s.transcript(t, room))) - n1; n != closeLines {
		t.Errorf("closing a room with a discussion wrote %d system line(s), want %d as without one: the close is the end's only record", n, closeLines)
	}
}

func (s *suite) awayAt(t testT, room string) time.Time {
	t.Helper()
	d := s.detail(t, room).Room.Discussion
	if d == nil || d.AwayAt == "" {
		t.Fatalf("an active discussion reads %+v, want away_at", d)
	}
	return parseTime(t, "away_at", d.AwayAt)
}

func (s *suite) caseDiscussionAway(t testT) {
	human := s.needLoginForDiscussion(t)
	a := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a)
	thirty := 30
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	first := s.awayAt(t, room)
	// away_at is to the second: wait past one, so a move shows.
	time.Sleep(1100 * time.Millisecond)
	s.say(t, room, "a word with the admin token")
	if got := s.awayAt(t, room); !got.Equal(first) {
		t.Errorf("an owner message sent with the admin token moved away_at from %s to %s: only a person's word counts", first, got)
	}
	sent := time.Now()
	r := s.ownerRaw(t, "", cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: room, Text: "a word from the browser", ID: s.uniq("say")}, human)
	wantStatus(t, r, 0, "an owner message from a signed-in person")
	want := sent.Add(cockpitapi.RoomDiscussionAwayMinutes * time.Minute)
	if got := s.awayAt(t, room); !got.After(first) || got.Before(want.Add(-5*time.Second)) || got.After(want.Add(5*time.Minute)) {
		t.Errorf("an owner message from a signed-in person left away_at at %s (was %s), want about %s", got, first, want)
	}
}

func discussionOf(t testT, d cockpitapi.RoomDetailResponse) cockpitapi.RoomDiscussion {
	t.Helper()
	if d.Room.Discussion == nil {
		t.Fatal("the room's summary carries no discussion")
	}
	return *d.Room.Discussion
}

func (s *suite) caseDiscussionMentions(t testT) {
	human := s.needLoginForDiscussion(t)
	a, b, c, e := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, b, c, e)
	thirty, zero := 30, 0
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	budget := s.detail(t, room).TurnsUsed
	// A seat's @b: b's mention turn counts in turns_used, as do the discussion
	// turns of c and e.
	s.mustPost(t, room, a, "@"+b+" what do you think", 0)
	d := s.detail(t, room)
	if !queuedFor(d, b) || !queuedFor(d, c) || !queuedFor(d, e) {
		t.Fatalf("a seat's @%s in a discussion queued b=%v c=%v e=%v, want all three", b, queuedFor(d, b), queuedFor(d, c), queuedFor(d, e))
	}
	if got := discussionOf(t, d).TurnsUsed; got != 3 {
		t.Errorf("a seat's mention and two discussion turns read turns_used %d, want 3: a seat's mention turn in a discussion counts", got)
	}
	if budget == nil || d.TurnsUsed == nil || *d.TurnsUsed != *budget {
		t.Errorf("a seat's mention in a discussion moved the room's turn count: %v before, %v after", budget, d.TurnsUsed)
	}
	// A mention that folds into c's queued discussion turn counts nothing more,
	// and makes it a mention turn, which the end does not cancel.
	s.mustPost(t, room, a, "@"+c+" and you", 0)
	if got := discussionOf(t, s.detail(t, room)).TurnsUsed; got != 3 {
		t.Errorf("a mention that folds into a queued turn moved turns_used to %d, want 3", got)
	}
	wantStatus(t, s.discuss(t, room, &zero, nil), 0, "ending a discussion")
	ended := s.detail(t, room)
	if !queuedFor(ended, b) {
		t.Errorf("the end of the discussion cancelled the mention turn of %s", b)
	}
	if !queuedFor(ended, c) {
		t.Errorf("the end of the discussion cancelled the turn of %s that a mention folded into", c)
	}
	if queuedFor(ended, e) {
		t.Errorf("the plain discussion turn of %s is still queued after the discussion ended", e)
	}
}

func (s *suite) caseDiscussionLead(t testT) {
	human := s.needLoginForDiscussion(t)
	a, lead, b := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, lead, b)
	s.owner(t, cockpitapi.RoomOwnerSetLead, cockpitapi.RoomOwnerRequest{Room: room, Seat: lead})
	thirty := 30
	wantStatus(t, s.discuss(t, room, &thirty, human), 0, "a signed-in person starting a discussion")
	// No turn is live in the room before the ask, so nothing but the lead's own
	// turn of the same write can keep the ask with the lead (lead rule 3).
	for _, tu := range s.detail(t, room).Turns {
		if tu.Status == cockpitapi.TurnQueued || tu.Status == cockpitapi.TurnRunning {
			t.Fatalf("a new room with a discussion has a live turn before any message: %+v", tu)
		}
	}
	seq := s.mustPost(t, room, a, "@"+cockpitapi.OwnerMention+" may I go ahead", 0).Seq
	d := s.detail(t, room)
	if !queuedFor(d, lead) || !queuedFor(d, b) {
		t.Fatalf("a seat's @owner in a lead room in a discussion queued lead=%v b=%v, want both", queuedFor(d, lead), queuedFor(d, b))
	}
	if got := discussionOf(t, d).TurnsUsed; got != 2 {
		t.Errorf("the lead's turn for an ask and one discussion turn read turns_used %d, want 2: the lead's turn counts", got)
	}
	// The ask is with the lead, who has its turn for it: not a prompt of the owner.
	for _, p := range d.Prompts {
		if p.Kind == cockpitapi.PromptAsk && p.Seq == seq {
			t.Errorf("a seat's ask in a discussion is a prompt of the owner at once, while the lead has a turn for it: %+v", p)
		}
	}
	for _, m := range s.transcript(t, room).Messages {
		if m.Seq == seq && m.AskTo != lead {
			t.Errorf("a seat's ask in a discussion reads ask_to %q, want the lead %q", m.AskTo, lead)
		}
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
	r := s.ownerRaw(t, s.machine, cockpitapi.RoomOwnerSetAlias, cockpitapi.RoomOwnerRequest{Seat: a, Alias: shown}, nil)
	wantStatus(t, r, http.StatusForbidden, "the machine tier on set_alias")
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
	other := s.term("other")
	wantStatus(t, s.setAlias(t, b, other), 0, "the owner setting another seat's alias")
	wantStatus(t, s.setAlias(t, a, other), http.StatusConflict, "the alias another seat has")
	s.say(t, room, "@"+shown+" a word for the shown name")
	if queuedFor(s.detail(t, room), a) {
		t.Errorf("a mention of the alias woke the seat: only the handle is a mention name")
	}
	lines = len(systemLines(s.transcript(t, room)))
	wantStatus(t, s.setAlias(t, a, ""), 0, "the owner clearing an alias")
	if got := aliasIn(s.detail(t, room), a); got != "" {
		t.Errorf("the seat's alias reads %q after it was cleared", got)
	}
	if sys := systemLines(s.transcript(t, room)); len(sys) != lines+1 || !strings.Contains(sys[len(sys)-1], a) {
		t.Errorf("clearing an alias wrote system lines %q after %d, want one that names the seat", sys, lines)
	}
}

func (s *suite) caseAliasRooms(t testT) {
	a := s.newSeat(t, cockpitapi.WakeKindPoll)
	r1, r2, gone := s.newRoom(t, a), s.newRoom(t, a), s.newRoom(t, a)
	s.owner(t, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: gone})
	count := func() map[string]int {
		return map[string]int{r1: len(systemLines(s.transcript(t, r1))), r2: len(systemLines(s.transcript(t, r2))), gone: len(systemLines(s.transcript(t, gone)))}
	}
	before := count()
	shown := s.term("shown")
	wantStatus(t, s.setAlias(t, a, shown), 0, "the owner setting an alias")
	after := count()
	for room, want := range map[string]int{r1: 1, r2: 1, gone: 0} {
		if got := after[room] - before[room]; got != want {
			t.Errorf("an alias change wrote %d line(s) in room %s, want %d (one in each room of the seat that is not closed)", got, room, want)
		}
	}
}

func (s *suite) caseAliasNote(t testT) {
	a, b := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a, b)
	shown := s.term("shown")
	wantStatus(t, s.setAlias(t, b, shown), 0, "the owner setting an alias")
	resp := s.mustPost(t, room, a, "@"+shown+" a word for the shown name", 0)
	if !slices.ContainsFunc(resp.Notes, func(n string) bool { return strings.Contains(n, shown) && strings.Contains(n, b) }) {
		t.Errorf("a seat's mention of %s's shown name got notes %q, want one that names @%s", b, resp.Notes, b)
	}
	lines := len(systemLines(s.transcript(t, room)))
	s.say(t, room, "@"+shown+" a word from the owner")
	sys := systemLines(s.transcript(t, room))
	if !slices.ContainsFunc(sys[lines:], func(l string) bool { return strings.Contains(l, shown) && strings.Contains(l, b) }) {
		t.Errorf("the owner's mention of %s's shown name wrote lines %q, want one that names @%s", b, sys[lines:], b)
	}
}

// newSeatNamed takes a fresh seat with the handle it names.
func (s *suite) newSeatNamed(t testT, handle string) string {
	t.Helper()
	req := s.takeRequest(s.uniq("repo"), s.uniq("sess"), cockpitapi.WakeKindPoll)
	req.Handle = handle
	resp, err := s.machineClient().TakeSeat(s.ctx(t), req)
	if err != nil {
		t.Fatalf("TakeSeat %s: %v", handle, err)
	}
	s.trackSeat(resp.Seat.Handle)
	if resp.Seat.Handle != handle {
		t.Fatalf("TakeSeat %s answered the handle %q", handle, resp.Seat.Handle)
	}
	return handle
}

func (s *suite) caseAliasInEffect(t testT) {
	a := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a)
	later := s.term("later")
	alias := later + "-x"
	wantStatus(t, s.setAlias(t, a, alias), 0, "the owner setting an alias")
	// A seat whose handle the alias now passes for is made afterwards.
	s.newSeatNamed(t, later)
	lines := len(systemLines(s.transcript(t, room)))
	wantStatus(t, s.setAlias(t, a, alias), 0, "setting the alias the seat has, which a later handle would refuse")
	if n := len(systemLines(s.transcript(t, room))); n != lines {
		t.Errorf("setting the alias a seat has wrote %d system line(s), want none", n-lines)
	}
	if got := aliasIn(s.detail(t, room), a); got != alias {
		t.Errorf("the seat's alias reads %q, want %q kept", got, alias)
	}
}

func (s *suite) caseAliasInvite(t testT) {
	a := s.newSeat(t, cockpitapi.WakeKindPoll)
	room := s.newRoom(t, a)
	inv := s.invite(t, room, s.spec())[0]
	for alias, what := range map[string]string{inv.Seat: "an open invite's handle", inv.Seat + "-x": "an open invite's handle with a suffix"} {
		wantStatus(t, s.setAlias(t, a, alias), http.StatusConflict, "the alias "+alias+", "+what)
	}
}

func (s *suite) caseAtAll(t testT) {
	a, b, c := s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll), s.newSeat(t, cockpitapi.WakeKindPoll)
	room, seats := s.newRoom(t, a, b, c), s.newRoom(t, a, b, c)
	resp := s.mustPost(t, seats, a, "@"+cockpitapi.AllMention+" @"+b+" have a look", 0)
	if len(resp.Notes) == 0 {
		t.Errorf("a seat's @all got no note")
	}
	if d := s.detail(t, seats); !queuedFor(d, b) || queuedFor(d, c) {
		t.Errorf("a seat's \"@all @%s\" queued b=%v c=%v, want b only: its @all wakes no one, its other mentions work", b, queuedFor(d, b), queuedFor(d, c))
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
	paused := s.newRoom(t, a, b)
	s.owner(t, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: paused, On: ptr(true)})
	s.say(t, paused, "@"+cockpitapi.AllMention+" have a look")
	if d := s.detail(t, paused); queuedFor(d, a) || queuedFor(d, b) {
		t.Errorf("the owner's @all in a paused room queued a=%v b=%v, want none", queuedFor(d, a), queuedFor(d, b))
	}
}
