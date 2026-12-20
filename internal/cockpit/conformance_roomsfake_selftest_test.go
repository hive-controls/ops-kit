package cockpit_test

// A small in-memory rooms server for the negative controls of the rooms
// families. It implements only the rules those cases assert, in the way the
// contract (package cockpitapi) states them, and each rule can be broken by a
// named switch, so a case is shown to fail when its rule does not hold. It is a
// test double of the suite, not a model of a Cockpit.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

const (
	fkRead      = "fake-read-token"
	fkMachine   = "fake-machine-token"
	fkAdmin     = "fake-admin-token"
	fkMachineID = "fake-machine-1"
	fkLogin     = "fake-login-secret"
	fkCookie    = "fakesid=ok"
)

type fkSeat struct {
	handle, repo, runtime, machine, key, wake string
}

type fkMsg struct {
	seq                       int
	kind, author, text, doing string
	id                        string
	mentions                  []string
	ask                       string
	askTo                     string
	forward                   int
	wentTo                    string // the lead an ask went to, kept after it became the owner's
	human                     bool   // an owner's message sent from a human session (contract 1.8)
}

type fkRoom struct {
	id, name, status string
	budget, used     int
	members          []string
	read             map[string]int
	msgs             []fkMsg
	brief            string
	lead             string
	muted            map[string]bool
}

type fkTurn struct {
	id                 int64
	room, seat, status string
	reason, trigger    string
	dismissed          bool
	byOwner            bool // queued by an owner's message (contract 1.7)
	startedAt          int  // the room's last seq when it started
}

type roomsFake struct {
	mu       sync.Mutex
	requests []cockpitapi.RoomRequestSummary
	brk      map[string]bool
	origin   string
	waitCap  time.Duration
	hold     time.Duration // how long a wait-no-cap server holds
	seats    map[string]*fkSeat
	rooms    map[string]*fkRoom
	turns    []*fkTurn
	epochs   map[string]string
	invites  []*fkInvite
	claims   map[string]fkClaim
	// contract 1.8 (conformance_roomsfake_rooms18_selftest_test.go)
	discussions map[string]*fkDiscussion
	aliases     map[string]string
	actions     []string // every owner action asked for
}

func newRoomsFake(broken ...string) *roomsFake {
	f := &roomsFake{brk: map[string]bool{}, seats: map[string]*fkSeat{}, rooms: map[string]*fkRoom{}, epochs: map[string]string{},
		claims: map[string]fkClaim{}, waitCap: 400 * time.Millisecond, hold: 2 * time.Second}
	for _, b := range broken {
		f.brk[b] = true
	}
	return f
}

type fkWho int

const (
	whoNone fkWho = iota
	whoRead
	whoMachine
	whoAdmin
	whoHuman
)

func (f *roomsFake) who(r *http.Request) fkWho {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		switch strings.TrimPrefix(h, "Bearer ") {
		case fkRead:
			return whoRead
		case fkMachine:
			return whoMachine
		case fkAdmin:
			return whoAdmin
		}
		return whoNone
	}
	if strings.Contains(r.Header.Get("Cookie"), fkCookie) {
		return whoHuman
	}
	return whoNone
}

func (f *roomsFake) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *roomsFake) fail(w http.ResponseWriter, status int, msg string) {
	f.reply(w, status, cockpitapi.ErrorBody{Error: msg, Hint: "fake"})
}

var mentionRE = regexp.MustCompile(`@([a-z0-9-]{2,40})`)

func (f *roomsFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settleLeadAsks()
	f.settleDiscussions()
	who, p := f.who(r), r.URL.Path
	switch {
	case p == cockpitapi.RouteSession && r.Method == http.MethodPost:
		var in cockpitapi.SessionRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.LoginSecret != fkLogin {
			f.fail(w, http.StatusUnauthorized, "wrong secret")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "fakesid", Value: "ok", Path: "/"})
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(p, cockpitapi.RouteRoomsOwner+"/") && r.Method == http.MethodPost:
		f.owner(w, r, who, strings.TrimPrefix(p, cockpitapi.RouteRoomsOwner+"/"))
	case r.Method == http.MethodGet && (p == cockpitapi.RouteRooms || strings.HasPrefix(p, cockpitapi.RouteRooms+"/")):
		f.get(w, r, who)
	case r.Method == http.MethodPost && strings.HasPrefix(p, cockpitapi.RouteRooms+"/"):
		f.seatRoute(w, r, who, p)
	default:
		f.fail(w, http.StatusNotFound, "no such route")
	}
}

// seatAuth is the tier of every seat route: the machine tier, or the admin tier.
// It returns the machine id the caller acts as ("" for admin: any machine).
func (f *roomsFake) seatAuth(w http.ResponseWriter, who fkWho) (machine string, ok bool) {
	switch {
	case who == whoNone && f.brk["seat-routes-accept-anonymous"]:
		return fkMachineID, true
	case who == whoNone:
		f.fail(w, http.StatusUnauthorized, "credential required")
	case who == whoMachine || (who == whoRead && f.brk["seat-routes-accept-read"]):
		return fkMachineID, true
	case who == whoAdmin:
		return "", true
	default:
		f.fail(w, http.StatusForbidden, "this route needs the machine tier")
	}
	return "", false
}

// boundSeat finds the seat the caller may act as.
func (f *roomsFake) boundSeat(w http.ResponseWriter, machine, handle string) *fkSeat {
	s := f.seats[handle]
	if s == nil {
		f.fail(w, http.StatusNotFound, "no such seat")
		return nil
	}
	if machine != "" && s.machine != machine && !f.brk["seat-unbound"] {
		f.fail(w, http.StatusForbidden, "that seat belongs to another machine")
		return nil
	}
	return s
}

func (f *roomsFake) textLimit(s string, limit int) bool {
	if f.brk["no-size-limits"] {
		return true
	}
	n := len(s)
	if f.brk["bytes-as-chars"] {
		n = utf8.RuneCountInString(s)
	}
	return n <= limit
}

func (f *roomsFake) seatRoute(w http.ResponseWriter, r *http.Request, who fkWho, p string) {
	machine, ok := f.seatAuth(w, who)
	if !ok {
		return
	}
	if f.invitesRoute(w, r, machine, p) {
		return
	}
	switch p {
	case cockpitapi.RouteRoomsSeatsTake:
		f.take(w, r, machine)
	case cockpitapi.RouteRoomsPost:
		var in cockpitapi.PostRoomRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			f.fail(w, http.StatusBadRequest, "bad body")
			return
		}
		seat := f.boundSeat(w, machine, in.Seat)
		if seat == nil {
			return
		}
		f.post(w, seat, in)
	case cockpitapi.RouteRoomsRead:
		var in cockpitapi.ReadRoomRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			f.fail(w, http.StatusBadRequest, "bad body")
			return
		}
		if seat := f.boundSeat(w, machine, in.Seat); seat != nil {
			f.seatRead(w, seat, in)
		}
	case cockpitapi.RouteRoomsBrief:
		var in cockpitapi.BriefRoomRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		seat, room := f.boundSeat(w, machine, in.Seat), f.rooms[in.Room]
		if seat == nil {
			return
		}
		if room == nil {
			f.fail(w, http.StatusNotFound, "no such room")
			return
		}
		if !f.textLimit(in.Text, cockpitapi.RoomMaxBriefBytes) {
			f.fail(w, http.StatusRequestEntityTooLarge, "brief too large")
			return
		}
		room.brief = in.Text
		f.reply(w, http.StatusOK, cockpitapi.RoomActionResponse{})
	case cockpitapi.RouteRoomsBusy:
		var in cockpitapi.BusyRoomRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.boundSeat(w, machine, in.Seat) != nil {
			f.reply(w, http.StatusOK, cockpitapi.RoomActionResponse{})
		}
	case cockpitapi.RouteRoomsWait:
		var in cockpitapi.WaitRoomRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		seat := f.boundSeat(w, machine, in.Seat)
		if seat == nil {
			return
		}
		f.wait(w, seat, in.TimeoutSeconds)
	case cockpitapi.RouteRoomsRelayClaim:
		var in cockpitapi.RelayClaimRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.claim(w, machine, in)
	case cockpitapi.RouteRoomsRelayDone:
		var in cockpitapi.RelayDonePayload
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			f.fail(w, http.StatusBadRequest, "bad body")
			return
		}
		f.done(w, machine, in)
	case cockpitapi.RouteRoomsLeave:
		var in cockpitapi.RoomTarget
		_ = json.NewDecoder(r.Body).Decode(&in)
		seat, room := f.boundSeat(w, machine, in.Seat), f.rooms[in.Room]
		if seat == nil {
			return
		}
		if room == nil || !room.member(seat.handle) {
			f.fail(w, http.StatusNotFound, "not a member of that room")
			return
		}
		room.members = without(room.members, seat.handle)
		f.endRunning(room.id, seat.handle)
		f.dropLead(room, seat.handle, true)
		f.reply(w, http.StatusOK, cockpitapi.RoomActionResponse{})
	case cockpitapi.RouteRoomsPass:
		var in cockpitapi.RoomTarget
		_ = json.NewDecoder(r.Body).Decode(&in)
		if seat := f.boundSeat(w, machine, in.Seat); seat != nil {
			for _, t := range f.turns {
				if t.room == in.Room && t.seat == seat.handle && (t.status == cockpitapi.TurnQueued || t.status == cockpitapi.TurnRunning) {
					t.status = cockpitapi.TurnSilent
				}
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomActionResponse{})
		}
	case cockpitapi.RouteRoomsRequestConfirm:
		var in cockpitapi.ConfirmRoomRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.boundSeat(w, machine, in.Seat) == nil {
			return
		}
		if q := f.request(in.Request); f.brk["seat-confirms"] && q != nil && q.Status == cockpitapi.RequestStatusPending {
			if f.approve(w, q) != "" {
				f.reply(w, http.StatusOK, cockpitapi.RoomActionResponse{})
			}
			return
		}
		f.fail(w, http.StatusForbidden, "only the owner approves a request")
	case cockpitapi.RouteRoomsRequest:
		var in cockpitapi.RequestRoomPayload
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			f.fail(w, http.StatusBadRequest, "bad body")
			return
		}
		seat := f.boundSeat(w, machine, in.Seat)
		if seat == nil {
			return
		}
		room := f.rooms[in.Room]
		switch {
		case len(in.Invites) > 0 && in.Kind == cockpitapi.RequestKindJoin && !f.brk["join-with-invites-ok"],
			len(in.Members)+len(in.Invites) > cockpitapi.RoomMaxProposedMembers,
			in.Kind == cockpitapi.RequestKindInvite && (room == nil || len(in.Invites) == 0 && !f.brk["invite-request-empty-ok"]):
			f.fail(w, http.StatusBadRequest, "a bad request")
			return
		case in.Kind == cockpitapi.RequestKindInvite && room.lead != seat.handle && !f.brk["invite-request-any-member"]:
			f.fail(w, http.StatusForbidden, "only the room's lead asks for invites")
			return
		}
		if f.repeated(w, seat, in) {
			return
		}
		specs := f.checkSpecs(w, in.Invites, seat.machine, false)
		if len(in.Invites) > 0 && specs == nil {
			return
		}
		sum := cockpitapi.RoomRequestSummary{ID: "q" + strconv.Itoa(len(f.requests)+1), Status: cockpitapi.RequestStatusPending,
			Kind: in.Kind, Room: in.Room, Name: in.Name, Seat: seat.handle, Note: in.Note, Purpose: in.Purpose, Members: in.Members, Invites: specs}
		f.addInvites(specs, in.Room, seat.handle, sum.ID)
		f.requests = append(f.requests, sum)
		f.reply(w, http.StatusOK, cockpitapi.RequestRoomResponse{Request: sum})
	default:
		f.fail(w, http.StatusNotFound, "no such route")
	}
}

func slug(s string) string {
	s = strings.ToLower(s)
	return strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(s, "-"), "-")
}

func (f *roomsFake) take(w http.ResponseWriter, r *http.Request, machine string) {
	var in cockpitapi.TakeSeatRequest
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		f.fail(w, http.StatusBadRequest, "bad body")
		return
	}
	if machine != "" && in.MachineID != machine && !f.brk["take-unbound-machine"] {
		f.fail(w, http.StatusForbidden, "machine id is not the token's")
		return
	}
	key := in.SessionID
	if in.WakeKind == cockpitapi.WakeKindT3 {
		key = in.WakeAddress
	}
	if !f.brk["take-no-resume"] {
		for _, s := range f.seats {
			if s.machine == in.MachineID && s.key == key {
				f.reply(w, http.StatusOK, cockpitapi.TakeSeatResponse{Seat: cockpitapi.SeatInfo{Handle: s.handle}, Created: ptr(false)})
				return
			}
		}
	}
	reserved := func(h string) bool {
		if h == "you" && f.brk["take-reserved-you"] {
			return false
		}
		return cockpitapi.ReservedHandle(h)
	}
	if reserved(in.Handle) || (reserved(in.Alias) && !f.brk["take-reserved-alias"]) {
		f.fail(w, http.StatusBadRequest, "that handle is reserved")
		return
	}
	handle, renamed := in.Handle, ""
	if handle != "" {
		if _, held := f.seats[handle]; held && !f.brk["take-steals-live-handle"] {
			f.fail(w, http.StatusConflict, "that handle is held by a live session")
			return
		}
		if f.inviteHolds(handle) && !f.brk["take-invite-handle"] {
			f.fail(w, http.StatusConflict, "an invite holds that handle")
			return
		}
	} else {
		base := slug(in.Repo)
		handle = base
		for n := 2; f.seats[handle] != nil || f.inviteHolds(handle) || (reserved(handle) && !f.brk["take-default-reserved"]); n++ {
			renamed = base
			handle = base + "-" + strconv.Itoa(n)
		}
	}
	if st := f.aliasRefusal(in.Alias, handle); st != 0 && !f.brk["take-reserved-alias"] {
		f.fail(w, st, "the alias "+in.Alias+" passes for another name")
		return
	}
	f.seats[handle] = &fkSeat{handle: handle, repo: in.Repo, runtime: in.Runtime, machine: in.MachineID, key: key, wake: in.WakeKind}
	f.setAlias(handle, in.Alias)
	f.reply(w, http.StatusOK, cockpitapi.TakeSeatResponse{Seat: cockpitapi.SeatInfo{Handle: handle, Alias: in.Alias}, Created: ptr(true), Renamed: renamed})
}

func (room *fkRoom) last() int {
	if len(room.msgs) == 0 {
		return 0
	}
	return room.msgs[len(room.msgs)-1].seq
}

func (room *fkRoom) member(h string) bool {
	for _, m := range room.members {
		if m == h {
			return true
		}
	}
	return false
}

func (f *roomsFake) append(room *fkRoom, m fkMsg) int {
	m.seq = room.last() + 1
	matches := mentionRE.FindAllStringSubmatch(m.text, -1)
	for _, mm := range matches {
		m.mentions = append(m.mentions, mm[1])
	}
	if m.kind == cockpitapi.MessageKindSeat && (contains(m.mentions, cockpitapi.OwnerMention) || m.forward != 0) {
		m.ask = cockpitapi.AskOpen
	}
	var reached []string // askers of forwarded asks the owner answered
	for i := range room.msgs {
		q := &room.msgs[i]
		if q.ask != cockpitapi.AskOpen || m.forward != 0 && !f.brk["forward-answers"] {
			continue
		}
		switch {
		case m.kind == cockpitapi.MessageKindOwner && (contains(m.mentions, q.author) || f.brk["ask-answered-by-any-owner-message"]):
			f.endAsk(room, q, cockpitapi.AskAnswered)
			if q.forward != 0 && !f.brk["forward-no-asker-turn"] {
				reached = append(reached, room.msgs[q.forward-1].author)
			}
		case m.kind == cockpitapi.MessageKindSeat && contains(m.mentions, q.author) && q.forward == 0 &&
			(!room.forwarded(q.seq) || f.brk["lead-answers-forwarded"]) &&
			(q.askTo == m.author || q.wentTo == m.author && room.lead == m.author && f.brk["lead-answers-handed-back"] ||
				room.lead == m.author && f.brk["lead-answers-owner-asks"]):
			f.endAsk(room, q, cockpitapi.AskAnswered)
		}
	}
	if m.askTo != "" && !f.brk["lead-gets-no-turn"] {
		matches = append(matches, []string{"@" + m.askTo, m.askTo})
	}
	for _, h := range reached {
		matches = append(matches, []string{"@" + h, h})
	}
	room.msgs = append(room.msgs, m)
	if m.kind == cockpitapi.MessageKindSeat && f.everyone(m.mentions) && f.brk["seat-all-drops-mentions"] {
		matches = nil
	}
	before := len(f.turns)
	for _, mm := range matches {
		h := mm[1]
		if h == m.author || !room.member(h) || room.status != cockpitapi.RoomStatusOpen {
			continue
		}
		if q := f.queued(room.id, h); q != nil {
			f.foldMention(room.id, q)
			continue
		}
		f.turns = append(f.turns, &fkTurn{id: int64(len(f.turns) + 1), room: room.id, seat: h, status: cockpitapi.TurnQueued, trigger: cockpitapi.TurnTriggerMention,
			byOwner: m.kind == cockpitapi.MessageKindOwner})
	}
	f.afterAppend(room, m, f.turns[before:])
	return m.seq
}

// unread says whether the seat has a message from others after its cursor.
func (room *fkRoom) unread(h string) bool {
	for _, m := range room.msgs {
		if m.seq > room.read[h] && m.kind != cockpitapi.MessageKindSystem && m.author != h {
			return true
		}
	}
	return false
}

// start moves a queued turn to running, or to skipped when the seat has nothing
// unread and the owner did not force it (contract 1.6), and says whether it runs.
func (f *roomsFake) start(t *fkTurn, unread bool, skipsForced string) bool {
	forced := t.trigger == cockpitapi.TurnTriggerOwner && !f.brk[skipsForced]
	if !unread && !forced && !f.brk["never-skips"] {
		t.status, t.reason = cockpitapi.TurnSkipped, "nothing new to read"
		return false
	}
	t.status, t.startedAt = cockpitapi.TurnRunning, f.rooms[t.room].last()
	return true
}

func (f *roomsFake) queued(room, seat string) *fkTurn {
	for _, t := range f.turns {
		if t.room == room && t.seat == seat && t.status == cockpitapi.TurnQueued {
			return t
		}
	}
	return nil
}

func (f *roomsFake) post(w http.ResponseWriter, seat *fkSeat, in cockpitapi.PostRoomRequest) {
	room := f.rooms[in.Room]
	switch {
	case room == nil:
		f.fail(w, http.StatusNotFound, "no such room")
		return
	case !room.member(seat.handle):
		f.fail(w, http.StatusForbidden, "not a member")
		return
	case room.status == cockpitapi.RoomStatusClosed && !f.brk["post-closed-ok"]:
		f.fail(w, http.StatusConflict, "room is closed")
		return
	}
	text, doing := in.Text, in.Doing
	if f.brk["truncates"] && len(text) > cockpitapi.RoomMaxTextBytes {
		text = text[:cockpitapi.RoomMaxTextBytes]
	}
	if !f.brk["truncates"] && !f.textLimit(text, cockpitapi.RoomMaxTextBytes) || !f.textLimit(doing, cockpitapi.RoomMaxDoingBytes) {
		f.fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	for _, m := range room.msgs {
		if m.id == in.ID && m.author == seat.handle {
			if m.text != text && !f.brk["post-dup-other-content-ok"] {
				f.fail(w, http.StatusConflict, "that id holds other content")
				return
			}
			if !f.brk["post-dup-stores"] {
				f.reply(w, http.StatusOK, cockpitapi.PostRoomResponse{Seq: m.seq, Duplicate: true})
				return
			}
		}
	}
	msg := fkMsg{kind: cockpitapi.MessageKindSeat, author: seat.handle, text: text, doing: doing, id: in.ID, forward: in.Forward}
	leadOut := false
	if in.Forward != 0 {
		if room.lead != seat.handle && !f.brk["forward-any-seat"] {
			f.fail(w, http.StatusForbidden, "only the room's lead forwards an ask")
			return
		}
		if in.Forward < 1 || in.Forward > room.last() || room.msgs[in.Forward-1].ask != cockpitapi.AskOpen || room.msgs[in.Forward-1].askTo != seat.handle {
			f.fail(w, http.StatusConflict, "that is no open ask to you")
			return
		}
		for _, p := range room.msgs {
			if p.forward == in.Forward && p.ask == cockpitapi.AskOpen && !f.brk["forward-twice-ok"] {
				f.fail(w, http.StatusConflict, "ask "+strconv.Itoa(in.Forward)+" has an open forward already: "+strconv.Itoa(p.seq))
				return
			}
		}
	} else if room.lead != "" && (room.lead != seat.handle || f.brk["lead-own-ask-to-lead"]) && mentionRE.MatchString(text) &&
		contains(handlesIn(text), cockpitapi.OwnerMention) && !f.ownerCaused(room.id, seat.handle) && !f.brk["ask-to-owner-in-lead-room"] {
		msg.askTo, msg.wentTo = room.lead, room.lead
		if !f.canAnswer(room, room.lead) && !f.brk["ask-waits-on-muted-lead"] {
			msg.askTo, leadOut = "", true
		}
	}
	for _, t := range f.turns { // a poll seat's post ends its own turn in the room, as a server's does
		if t.room == room.id && t.seat == seat.handle && seat.wake == cockpitapi.WakeKindPoll && (t.status == cockpitapi.TurnQueued || t.status == cockpitapi.TurnRunning) {
			t.status = cockpitapi.TurnReplied
		}
	}
	resp := cockpitapi.PostRoomResponse{Seq: f.append(room, msg)}
	if msg.askTo != "" && f.on(room.id) && f.brk["discussion-ask-to-owner"] {
		room.msgs[resp.Seq-1].askTo = "" // the ask goes to the owner at once, while the lead still gets its turn
	}
	if msg.askTo != "" {
		resp.Notes = []string{"your @owner question went to the room lead @" + msg.askTo}
	}
	if leadOut {
		resp.Notes = []string{"your @owner question went to the owner: the room lead @" + room.lead + " cannot answer now"}
	}
	resp.Notes = append(resp.Notes, f.postNotes(text)...)
	resp.Notes = append(resp.Notes, f.aliasNotes(room, handlesIn(text))...)
	f.reply(w, http.StatusOK, resp)
}

func records(ms []fkMsg) []cockpitapi.RoomMessageRecord {
	out := make([]cockpitapi.RoomMessageRecord, 0, len(ms))
	for _, m := range ms {
		out = append(out, cockpitapi.RoomMessageRecord{Seq: m.seq, Author: m.author, Doing: m.doing, Body: m.text, Kind: m.kind, Mentions: m.mentions, Ask: m.ask,
			AskTo: m.askTo, Forward: m.forward})
	}
	return out
}

func handlesIn(text string) []string {
	var out []string
	for _, mm := range mentionRE.FindAllStringSubmatch(text, -1) {
		out = append(out, mm[1])
	}
	return out
}

func (f *roomsFake) seatRead(w http.ResponseWriter, seat *fkSeat, in cockpitapi.ReadRoomRequest) {
	room := f.rooms[in.Room]
	if room == nil {
		f.fail(w, http.StatusNotFound, "no such room")
		return
	}
	if !room.member(seat.handle) {
		f.fail(w, http.StatusForbidden, "not a member")
		return
	}
	peek := in.SinceSeq != nil || in.Headers
	from := room.read[seat.handle]
	if in.SinceSeq != nil {
		from = *in.SinceSeq
	} else if in.Headers {
		from = 0
	}
	var out []fkMsg
	for _, m := range room.msgs {
		if m.seq > from {
			out = append(out, m)
		}
	}
	unread := room.unread(seat.handle)
	skipped := 0
	if !peek && len(out) > cockpitapi.RoomReadMaxUnread && !f.brk["read-no-cap"] {
		skipped = len(out) - cockpitapi.RoomReadMaxUnread
		out = out[skipped:]
	}
	if !peek && !f.brk["read-never-moves-cursor"] || peek && f.brk["peek-moves-cursor"] {
		room.read[seat.handle] = room.last()
	}
	resp := cockpitapi.ReadRoomResponse{Messages: records(out), Skipped: skipped, Asks: f.leadAsks(room, seat.handle, out), Lead: room.lead,
		Discussion: f.readDiscussion(room.id)}
	if f.brk["read-lead-only-to-lead"] && seat.handle != room.lead || f.brk["read-lead-only-with-news"] && len(out) == 0 {
		resp.Lead = ""
	}
	if !peek && !f.brk["wait-stale-after-read"] && seat.wake == cockpitapi.WakeKindPoll {
		for _, t := range f.turns {
			if t.room == room.id && t.seat == seat.handle && t.status == cockpitapi.TurnQueued && f.start(t, unread, "read-skips-forced") && !f.brk["read-no-trigger"] {
				resp.TurnTrigger = t.trigger
			}
		}
	}
	f.reply(w, http.StatusOK, resp)
}

func (f *roomsFake) waiting(seat string) []string {
	var out []string
	for _, t := range f.turns {
		if t.seat == seat && t.status == cockpitapi.TurnQueued {
			out = append(out, t.room)
		}
	}
	return out
}

// wait holds the request with the lock released, as a real server must.
func (f *roomsFake) wait(w http.ResponseWriter, seat *fkSeat, timeoutSeconds int) {
	hold := time.Duration(timeoutSeconds) * time.Second
	if hold > f.waitCap && !f.brk["wait-no-cap"] {
		hold = f.waitCap
	}
	if f.brk["wait-no-cap"] && hold > f.hold {
		hold = f.hold
	}
	if f.brk["wait-no-hold"] {
		hold = 0
	}
	deadline := time.Now().Add(hold)
	for {
		if rooms := f.waiting(seat.handle); len(rooms) > 0 {
			f.reply(w, http.StatusOK, cockpitapi.WaitRoomResponse{Waiting: rooms})
			return
		}
		if !time.Now().Before(deadline) {
			f.reply(w, http.StatusOK, cockpitapi.WaitRoomResponse{})
			return
		}
		f.mu.Unlock()
		time.Sleep(15 * time.Millisecond)
		f.mu.Lock()
	}
}

func (f *roomsFake) claim(w http.ResponseWriter, machine string, in cockpitapi.RelayClaimRequest) {
	if machine != "" && in.MachineID != machine {
		f.fail(w, http.StatusForbidden, "machine id is not the token's")
		return
	}
	if at, err := time.Parse(time.RFC3339, in.RelayStartedAt); err == nil && at.After(time.Now().Add(5*time.Minute)) && !f.brk["skew-422-missing"] {
		f.fail(w, http.StatusUnprocessableEntity, "relay_started_at is in the future")
		return
	} else if err == nil && at.Before(time.Now().Add(-5*time.Minute)) && f.brk["epoch-vs-clock"] {
		f.fail(w, http.StatusUnprocessableEntity, "relay_started_at is too old")
		return
	}
	if prev, seen := f.epochs[in.MachineID]; seen && prev != in.RelayStartedAt && !f.brk["epoch-ignored"] {
		for _, t := range f.turns {
			if t.status == cockpitapi.TurnRunning && f.seats[t.seat] != nil && f.seats[t.seat].machine == in.MachineID {
				t.status, t.reason = cockpitapi.TurnFailed, "daemon restarted"
			}
		}
		for _, inv := range f.invites {
			if inv.MachineID == in.MachineID && inv.Start == cockpitapi.StartStarting && !f.brk["restart-keeps-starts"] {
				inv.Start, inv.Reason = cockpitapi.StartFailed, "daemon restarted"
			}
		}
	}
	f.epochs[in.MachineID] = in.RelayStartedAt
	if _, stored := f.claims[in.MachineID]; !stored || !f.brk["claim-change-not-stored"] {
		f.claims[in.MachineID] = fkClaim{starts: in.StartSessions, repos: in.Repos}
	}
	out := cockpitapi.RelayClaimResponse{Turns: []cockpitapi.RelayTurn{}, Starts: f.starts(in)}
	for _, t := range f.turns {
		seat := f.seats[t.seat]
		if seat == nil {
			continue
		}
		if t.status != cockpitapi.TurnQueued || seat.machine != in.MachineID || (seat.wake != cockpitapi.WakeKindT3 && !f.brk["claim-poll-seats"]) {
			continue
		}
		if f.brk["claim-twice"] {
			// hands the turn out and leaves it queued
		} else if !f.start(t, f.rooms[t.room].unread(t.seat), "claim-skips-forced") {
			continue
		}
		rt := cockpitapi.RelayTurn{TurnID: t.id, Room: t.room, Handle: t.seat, WakeKind: seat.wake, Runtime: seat.runtime, Prompt: "your turn", Trigger: t.trigger}
		if f.brk["claim-no-trigger"] {
			rt.Trigger = ""
		}
		out.Turns = append(out.Turns, rt)
	}
	f.reply(w, http.StatusOK, out)
}

func (f *roomsFake) done(w http.ResponseWriter, machine string, in cockpitapi.RelayDonePayload) {
	if machine != "" && in.MachineID != machine && !f.brk["done-no-machine-check"] {
		f.fail(w, http.StatusForbidden, "machine id is not the token's")
		return
	}
	if in.TurnID < 1 || in.TurnID > int64(len(f.turns)) {
		if f.brk["done-unknown-ok"] {
			f.reply(w, http.StatusOK, nil)
			return
		}
		f.fail(w, http.StatusNotFound, "no such turn")
		return
	}
	t := f.turns[in.TurnID-1]
	if f.seats[t.seat] != nil && f.seats[t.seat].machine != in.MachineID && !f.brk["done-no-machine-check"] {
		f.fail(w, http.StatusForbidden, "the turn belongs to another machine")
		return
	}
	if t.status != cockpitapi.TurnRunning {
		if f.brk["done-stale-409"] {
			f.fail(w, http.StatusConflict, "turn already ended")
			return
		}
		f.reply(w, http.StatusOK, nil)
		return
	}
	switch {
	case !in.OK:
		t.status, t.reason = cockpitapi.TurnFailed, nonEmpty(in.Reason, "failed")
	default:
		t.status = f.outcome(t)
	}
	f.reply(w, http.StatusOK, nil)
}

// outcome is how a running turn ends without a failure: replied when its seat
// posted in the room since the turn started, else silent.
func (f *roomsFake) outcome(t *fkTurn) string {
	for _, m := range f.rooms[t.room].msgs {
		if m.seq > t.startedAt && m.author == t.seat {
			return cockpitapi.TurnReplied
		}
	}
	return cockpitapi.TurnSilent
}

// endRunning ends the running turn of the seat in the room (of every seat when
// seat is ""), as closing the room, removing the member and leaving do.
func (f *roomsFake) endRunning(room, seat string) {
	for _, t := range f.turns {
		if t.room != room || seat != "" && t.seat != seat || t.status != cockpitapi.TurnRunning || f.brk["end-keeps-running"] {
			continue
		}
		t.status = f.outcome(t)
		if f.brk["end-always-silent"] {
			t.status = cockpitapi.TurnSilent
		}
	}
}

// cancelQueued cancels the queued turn of the seat in the room.
func (f *roomsFake) cancelQueued(room, seat string) {
	if t := f.queued(room, seat); t != nil {
		t.status = cockpitapi.TurnCancelled
	}
}

func without(list []string, x string) []string {
	var keep []string
	for _, v := range list {
		if v != x {
			keep = append(keep, v)
		}
	}
	return keep
}

// request is the request with the id, nil when there is none.
func (f *roomsFake) request(id string) *cockpitapi.RoomRequestSummary {
	for i := range f.requests {
		if f.requests[i].ID == id {
			return &f.requests[i]
		}
	}
	return nil
}

// closedRefuses is every owner action on a room that a closed room refuses with
// 409; close, dismiss, show_invite and revoke_invite are the ones it still takes.
var closedRefuses = map[string]bool{
	cockpitapi.RoomOwnerAddMember: true, cockpitapi.RoomOwnerRemoveMember: true, cockpitapi.RoomOwnerSend: true,
	cockpitapi.RoomOwnerForceTurn: true, cockpitapi.RoomOwnerPause: true, cockpitapi.RoomOwnerMute: true,
	cockpitapi.RoomOwnerSetBudget: true, cockpitapi.RoomOwnerInvite: true, cockpitapi.RoomOwnerSetLead: true,
}

// ---- GET ---------------------------------------------------------------

func (f *roomsFake) get(w http.ResponseWriter, r *http.Request, who fkWho) {
	if who == whoNone {
		f.fail(w, http.StatusUnauthorized, "credential required")
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, cockpitapi.RouteRooms), "/")
	if rest == "" {
		f.list(w, r)
		return
	}
	if "/"+rest == strings.TrimPrefix(cockpitapi.RouteRoomsRequests, cockpitapi.RouteRooms) {
		seat := r.URL.Query().Get(cockpitapi.QuerySeat)
		out := cockpitapi.RoomRequestListResponse{Requests: []cockpitapi.RoomRequestSummary{}}
		for _, q := range f.requests {
			if seat == "" || q.Seat == seat {
				sum := q
				if f.brk["requests-hide-proposal"] {
					sum.Purpose, sum.Members = "", nil
				}
				out.Requests = append(out.Requests, sum)
			}
		}
		f.reply(w, http.StatusOK, out)
		return
	}
	id, tail, _ := strings.Cut(rest, "/")
	room := f.rooms[id]
	if room == nil {
		f.fail(w, http.StatusNotFound, "no such room")
		return
	}
	if f.brk["get-moves-cursor"] {
		for _, m := range room.members {
			room.read[m] = room.last()
		}
	}
	switch tail {
	case "":
		f.detail(w, room)
	case strings.TrimPrefix(cockpitapi.RoomsMessagesSuffix, "/"):
		f.messages(w, r, room)
	default:
		f.fail(w, http.StatusNotFound, "no such route")
	}
}

func (f *roomsFake) summary(room *fkRoom) cockpitapi.RoomSummary {
	state := cockpitapi.RoomStateQuiet
	for _, t := range f.turns {
		if t.room == room.id && (t.status == cockpitapi.TurnQueued || t.status == cockpitapi.TurnRunning) {
			state = cockpitapi.RoomStateWorking
		}
	}
	if room.status != cockpitapi.RoomStatusOpen {
		state = room.status
	}
	sum := cockpitapi.RoomSummary{ID: room.id, Name: room.name, State: state, Status: room.status, MemberCount: len(room.members), Lead: room.lead,
		Discussion: f.summaryDiscussion(room.id)}
	for _, m := range room.members {
		sum.Members = append(sum.Members, cockpitapi.SeatInfo{Handle: m})
	}
	return sum
}

func (f *roomsFake) list(w http.ResponseWriter, r *http.Request) {
	seat, status := r.URL.Query().Get(cockpitapi.QuerySeat), r.URL.Query().Get(cockpitapi.QueryStatus)
	names := make([]string, 0, len(f.rooms))
	for id := range f.rooms {
		names = append(names, id)
	}
	sort.Strings(names)
	out := cockpitapi.RoomListResponse{Rooms: []cockpitapi.RoomSummary{}}
	for _, id := range names {
		room := f.rooms[id]
		if seat != "" && !room.member(seat) || (status == cockpitapi.RoomStatusClosed) != (room.status == cockpitapi.RoomStatusClosed) {
			continue
		}
		out.Rooms = append(out.Rooms, f.summary(room))
	}
	f.reply(w, http.StatusOK, out)
}

func (f *roomsFake) detail(w http.ResponseWriter, room *fkRoom) {
	out := cockpitapi.RoomDetailResponse{Room: f.summary(room), TurnBudget: &room.budget, TurnsUsed: &room.used, LastSeq: room.last()}
	if f.brk["detail-no-budget"] {
		out.TurnBudget = nil
	}
	if room.brief != "" {
		out.Brief = &cockpitapi.RoomBrief{Summary: room.brief}
	}
	for _, m := range room.members {
		state := cockpitapi.SeatStateIdle
		if f.queued(room.id, m) != nil {
			state = cockpitapi.SeatStateWaking
			if f.brk["seat-working-for-queued"] {
				state = cockpitapi.SeatStateWorking
			}
		}
		for _, t := range f.turns {
			if t.room == room.id && t.seat == m && t.status == cockpitapi.TurnRunning {
				state = cockpitapi.SeatStateWorking
			}
		}
		alias := f.aliasOf(m)
		if f.brk["alias-not-stored"] {
			alias = ""
		}
		out.Members = append(out.Members, cockpitapi.SeatInfo{Handle: m, State: state, WakeKind: f.seats[m].wake, Alias: alias})
	}
	for _, m := range room.msgs {
		if m.ask == cockpitapi.AskOpen && m.askTo == "" && (!room.forwarded(m.seq) || f.brk["forwarded-ask-is-prompt"]) {
			out.Prompts = append(out.Prompts, cockpitapi.RoomPrompt{Kind: cockpitapi.PromptAsk, Seq: m.seq, Seat: m.author})
		}
	}
	for _, inv := range f.invites {
		if inv.Room == room.id && live(inv) {
			out.Invites = append(out.Invites, f.view(inv, f.brk["invite-code-in-detail"]))
		}
	}
	for _, t := range f.turns {
		if t.room == room.id && t.status == cockpitapi.TurnFailed && !t.dismissed {
			out.Prompts = append(out.Prompts, cockpitapi.RoomPrompt{Kind: cockpitapi.PromptFailed, Seat: t.seat, TurnID: t.id})
		}
	}
	for _, t := range f.turns {
		if t.room == room.id {
			out.Turns = append(out.Turns, cockpitapi.RoomTurn{ID: t.id, Room: t.room, Seat: t.seat, Status: t.status, Reason: t.reason})
		}
	}
	f.reply(w, http.StatusOK, out)
}

func (f *roomsFake) messages(w http.ResponseWriter, r *http.Request, room *fkRoom) {
	q := r.URL.Query()
	num := func(key string) (int, bool, bool) {
		v := q.Get(key)
		if v == "" {
			return 0, false, true
		}
		n, err := strconv.Atoi(v)
		return n, true, err == nil && n >= 0
	}
	since, hasSince, ok1 := num(cockpitapi.QuerySinceSeq)
	before, hasBefore, ok2 := num(cockpitapi.QueryBeforeSeq)
	limit, hasLimit, ok3 := num(cockpitapi.QueryLimit)
	if !ok1 || !ok2 || !ok3 || hasSince && hasBefore && !f.brk["both-cursors-ok"] ||
		hasLimit && (limit < 1 || limit > cockpitapi.RoomMessagesMaxLimit && !f.brk["limit-uncapped"]) {
		f.fail(w, http.StatusBadRequest, "bad paging parameters")
		return
	}
	if !hasLimit {
		limit = cockpitapi.RoomMessagesDefaultLimit
	}
	var pool []fkMsg
	for _, m := range room.msgs {
		if hasSince && m.seq > since || hasBefore && !hasSince && m.seq < before || !hasSince && !hasBefore {
			pool = append(pool, m)
		}
	}
	more := false
	if hasSince && !hasBefore {
		if len(pool) > limit {
			pool = pool[:limit]
		}
	} else if len(pool) > limit {
		pool, more = pool[len(pool)-limit:], true
	}
	if f.brk["has-more-before-missing"] {
		more = false
	}
	if hasSince && !hasBefore && f.brk["since-has-more-before"] {
		more = since > 0
	}
	page := records(pool)
	if f.brk["paging-descending"] {
		for i, j := 0, len(page)-1; i < j; i, j = i+1, j-1 {
			page[i], page[j] = page[j], page[i]
		}
	}
	f.reply(w, http.StatusOK, cockpitapi.RoomMessagesResponse{Messages: page, HasMoreBefore: more, LastSeq: room.last()})
}

// ---- owner -------------------------------------------------------------

func (f *roomsFake) owner(w http.ResponseWriter, r *http.Request, who fkWho, action string) {
	switch {
	case who == whoNone:
		f.fail(w, http.StatusUnauthorized, "credential required")
		return
	case who == whoAdmin || who == whoMachine && (f.brk["owner-accepts-machine"] ||
		f.brk["discuss-accepts-machine"] && action == cockpitapi.RoomOwnerDiscuss ||
		f.brk["set-alias-accepts-machine"] && action == cockpitapi.RoomOwnerSetAlias):
	case who == whoHuman && (r.Header.Get("Origin") == f.origin || f.brk["human-no-origin-check"]):
	default:
		f.fail(w, http.StatusForbidden, "owner actions need the admin tier or a human session")
		return
	}
	var in cockpitapi.RoomOwnerRequest
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		f.fail(w, http.StatusBadRequest, "bad body")
		return
	}
	room := f.rooms[in.Room]
	if room != nil && room.status == cockpitapi.RoomStatusClosed && !f.brk["closed-room-owner-ok"] &&
		(closedRefuses[action] || action == cockpitapi.RoomOwnerDismiss && f.brk["closed-room-dismiss-409"] ||
			(action == cockpitapi.RoomOwnerShowInvite || action == cockpitapi.RoomOwnerRevokeInvite) && f.brk["closed-room-invite-409"]) {
		f.fail(w, http.StatusConflict, "the room is closed")
		return
	}
	need := func() bool {
		if room == nil {
			f.fail(w, http.StatusNotFound, "no such room")
		}
		return room != nil
	}
	f.actions = append(f.actions, action)
	if f.ownerInvites(w, who, action, in, room) || f.ownerRooms18(w, who, action, in, room) {
		return
	}
	switch action {
	case cockpitapi.RoomOwnerCreate:
		id := slug(in.Name)
		if id == "" {
			f.fail(w, http.StatusBadRequest, "name is required")
			return
		}
		if f.rooms[id] != nil && !f.brk["create-dup-ok"] {
			f.fail(w, http.StatusConflict, "name in use")
			return
		}
		budget := cockpitapi.RoomDefaultTurnBudget
		if in.Budget != nil {
			budget = *in.Budget
		}
		if budget > 10 && f.brk["budget-cap-10"] {
			f.fail(w, http.StatusBadRequest, "budget out of range")
			return
		}
		nr := &fkRoom{id: id, name: in.Name, status: cockpitapi.RoomStatusOpen, budget: budget, read: map[string]int{}}
		for _, m := range in.Members {
			if f.seats[m] == nil {
				f.fail(w, http.StatusNotFound, "no such seat "+m)
				return
			}
			nr.members = append(nr.members, m)
		}
		f.rooms[id] = nr
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: id})
	case cockpitapi.RoomOwnerAddMember:
		if !need() {
			return
		}
		if f.seats[in.Seat] == nil {
			f.fail(w, http.StatusNotFound, "no such seat")
			return
		}
		if room.member(in.Seat) && !f.brk["add-member-repeat-ok"] {
			f.fail(w, http.StatusConflict, "the seat is already a member")
			return
		}
		if !room.member(in.Seat) {
			room.members = append(room.members, in.Seat)
		}
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
	case cockpitapi.RoomOwnerSend:
		if !need() {
			return
		}
		switch {
		case in.ID == "" && !f.brk["send-no-id-ok"]:
			f.fail(w, http.StatusBadRequest, "id is required")
			return
		case in.Text == "":
			f.fail(w, http.StatusBadRequest, "text is required")
			return
		case !f.textLimit(in.Text, cockpitapi.RoomMaxTextBytes):
			f.fail(w, http.StatusRequestEntityTooLarge, "too large")
			return
		}
		for _, m := range room.msgs {
			if m.id != "" && m.id == in.ID && m.kind == cockpitapi.MessageKindOwner {
				if m.text != in.Text {
					f.fail(w, http.StatusConflict, "that id holds other text")
					return
				}
				if !f.brk["owner-send-dup-stores"] {
					f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id, Seq: m.seq, Duplicate: true})
					return
				}
			}
		}
		seq := f.append(room, fkMsg{kind: cockpitapi.MessageKindOwner, author: cockpitapi.OwnerMention, text: in.Text, id: in.ID, human: who == whoHuman})
		for _, note := range f.aliasNotes(room, handlesIn(in.Text)) {
			f.systemLine(room, note)
		}
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id, Seq: seq})
	case cockpitapi.RoomOwnerPause:
		if !need() {
			return
		}
		if in.On == nil {
			f.fail(w, http.StatusBadRequest, "on is required")
			return
		}
		switch {
		case room.status == cockpitapi.RoomStatusPaused && *in.On && f.brk["pause-noop-409"]:
			f.fail(w, http.StatusConflict, "already paused")
			return
		case room.status != cockpitapi.RoomStatusClosed && *in.On:
			room.status = cockpitapi.RoomStatusPaused
		case room.status == cockpitapi.RoomStatusPaused:
			room.status = cockpitapi.RoomStatusOpen
		}
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
	case cockpitapi.RoomOwnerForceTurn:
		if !need() {
			return
		}
		if f.seats[in.Seat] == nil || !room.member(in.Seat) {
			f.fail(w, http.StatusNotFound, "no such member")
			return
		}
		for _, t := range f.turns {
			if t.room == room.id && t.seat == in.Seat && (t.status == cockpitapi.TurnQueued || t.status == cockpitapi.TurnRunning) {
				f.fail(w, http.StatusConflict, "the seat already has a turn in the room")
				return
			}
		}
		t := &fkTurn{id: int64(len(f.turns) + 1), room: room.id, seat: in.Seat, status: cockpitapi.TurnQueued, trigger: cockpitapi.TurnTriggerOwner}
		f.turns = append(f.turns, t)
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id, TurnID: t.id})
	case cockpitapi.RoomOwnerDismiss:
		if !need() {
			return
		}
		if (in.Seq == 0) == (in.TurnID == 0) {
			f.fail(w, http.StatusBadRequest, "give exactly one of seq and turn_id")
			return
		}
		if in.TurnID != 0 {
			for _, t := range f.turns {
				if t.id == in.TurnID && t.room == room.id && t.status == cockpitapi.TurnFailed {
					t.dismissed = t.dismissed || !f.brk["dismiss-turn-noop"]
					f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
					return
				}
			}
			f.fail(w, http.StatusNotFound, "no failed turn with that id")
			return
		}
		for i := range room.msgs {
			if room.msgs[i].seq != in.Seq {
				continue
			}
			switch {
			case room.msgs[i].ask == cockpitapi.AskOpen:
				if !f.brk["dismiss-noop"] {
					f.endAsk(room, &room.msgs[i], cockpitapi.AskDismissed)
				}
			case room.msgs[i].ask == cockpitapi.AskDismissed && !f.brk["dismiss-repeat-409"]:
			default:
				f.fail(w, http.StatusConflict, "no open ask at that seq")
				return
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
			return
		}
		f.fail(w, http.StatusNotFound, "no message at that seq")
	case cockpitapi.RoomOwnerDeleteSeat:
		if f.seats[in.Seat] == nil {
			f.fail(w, http.StatusNotFound, "no such seat")
			return
		}
		for _, t := range f.turns {
			if t.seat == in.Seat && t.status == cockpitapi.TurnRunning {
				f.fail(w, http.StatusConflict, "the seat has a running turn")
				return
			}
		}
		delete(f.seats, in.Seat)
		for _, r := range f.rooms {
			r.members = without(r.members, in.Seat)
			f.dropLead(r, in.Seat, true)
		}
		for i := range f.requests {
			if q := &f.requests[i]; q.Seat == in.Seat && q.Status == cockpitapi.RequestStatusPending && !f.brk["delete-seat-keeps-requests"] {
				q.Status = cockpitapi.RequestStatusDenied
			}
		}
		for _, r := range f.rooms {
			for i := range r.msgs {
				m := &r.msgs[i]
				switch {
				case m.author != in.Seat || m.ask != cockpitapi.AskOpen || f.brk["deleted-seat-keeps-asks"]:
				case m.forward != 0 && !f.brk["deleted-forward-ends-ask"]:
					m.ask = cockpitapi.AskDismissed
					r.msgs[m.forward-1].askTo = ""
				default:
					f.endAsk(r, m, cockpitapi.AskDismissed)
				}
			}
		}
		for _, inv := range f.invites {
			if inv.AskedBy == in.Seat && live(inv) && !f.brk["delete-seat-keeps-invites"] {
				inv.Status = cockpitapi.InviteRevoked
			}
		}
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
	case cockpitapi.RoomOwnerDenyRequest, cockpitapi.RoomOwnerConfirmRequest:
		q := f.request(in.Request)
		switch {
		case q == nil:
			f.fail(w, http.StatusNotFound, "no such request")
			return
		case q.Status != cockpitapi.RequestStatusPending:
			f.fail(w, http.StatusConflict, "the request is not pending")
			return
		case action == cockpitapi.RoomOwnerConfirmRequest && who != whoHuman && f.needsPerson(q.ID) && !f.brk["admin-approves-start"]:
			f.fail(w, http.StatusForbidden, "a daemon start needs a person signed in to the Cockpit")
			return
		}
		out := cockpitapi.RoomOwnerResponse{}
		if action == cockpitapi.RoomOwnerDenyRequest {
			q.Status, q.Reason = cockpitapi.RequestStatusDenied, in.Reason
			f.requestInvites(q.ID, "", false)
			if f.brk["deny-queues-turn"] && f.rooms[q.Room] != nil {
				f.turns = append(f.turns, &fkTurn{id: int64(len(f.turns) + 1), room: q.Room, seat: q.Seat, status: cockpitapi.TurnQueued, trigger: cockpitapi.TurnTriggerOwner})
			}
		} else if out.Room = f.approve(w, q); out.Room == "" {
			return
		}
		if f.brk["confirm-reply-has-code"] {
			for _, inv := range f.invites {
				if inv.request == q.ID {
					out.Invites = append(out.Invites, inv.RoomInvite)
				}
			}
		}
		sum := *q
		if f.brk["owner-request-hides-proposal"] {
			sum.Purpose, sum.Members = "", nil
		}
		out.Request = &sum
		f.reply(w, http.StatusOK, out)
	case cockpitapi.RoomOwnerClose:
		if !need() {
			return
		}
		room.status = cockpitapi.RoomStatusClosed
		for _, inv := range f.invites {
			if inv.Room == room.id && live(inv) && !f.brk["close-keeps-invites"] {
				inv.Status = cockpitapi.InviteRevoked
			}
		}
		for _, t := range f.turns {
			if t.room == room.id && t.status == cockpitapi.TurnQueued {
				t.status = cockpitapi.TurnCancelled
			}
		}
		f.endRunning(room.id, "")
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
	case cockpitapi.RoomOwnerRemoveMember:
		if !need() {
			return
		}
		if !room.member(in.Seat) {
			f.fail(w, http.StatusNotFound, "no such member")
			return
		}
		room.members = without(room.members, in.Seat)
		f.cancelQueued(room.id, in.Seat)
		f.endRunning(room.id, in.Seat)
		f.dropLead(room, in.Seat, true)
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
	case cockpitapi.RoomOwnerMute:
		if !need() {
			return
		}
		if in.On == nil {
			f.fail(w, http.StatusBadRequest, "on is required")
			return
		}
		if !room.member(in.Seat) {
			f.fail(w, http.StatusNotFound, "no such member")
			return
		}
		if room.muted == nil {
			room.muted = map[string]bool{}
		}
		room.muted[in.Seat] = *in.On
		if *in.On && !f.brk["mute-keeps-asks"] {
			f.cancelQueued(room.id, in.Seat)
			if room.lead == in.Seat {
				f.handBack(room, in.Seat)
			}
		}
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
	case cockpitapi.RoomOwnerSetBudget:
		if !need() {
			return
		}
		if in.Budget == nil || *in.Budget < 0 || *in.Budget > cockpitapi.RoomMaxTurnBudget || *in.Budget > 10 && f.brk["budget-cap-10"] {
			f.fail(w, http.StatusBadRequest, "budget out of range")
			return
		}
		room.budget, room.used = *in.Budget, 0
		f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
	default:
		if f.brk["unknown-action-ok"] {
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
			return
		}
		f.fail(w, http.StatusNotFound, fmt.Sprintf("no owner action %q", action))
	}
}

// approve carries out a pending request and returns the room it joined or
// made, or "" after it has answered with the failure. A create makes the room
// with the requester and the proposed seats that still exist.
func (f *roomsFake) approve(w http.ResponseWriter, q *cockpitapi.RoomRequestSummary) string {
	switch q.Kind {
	case cockpitapi.RequestKindInvite:
		room := f.rooms[q.Room]
		if room == nil {
			f.fail(w, http.StatusNotFound, "no such room")
			return ""
		}
		q.Status = cockpitapi.RequestStatusApproved
		f.requestInvites(q.ID, room.id, true)
		return room.id
	case cockpitapi.RequestKindJoin:
		room := f.rooms[q.Room]
		if room == nil {
			f.fail(w, http.StatusNotFound, "no such room")
			return ""
		}
		if !room.member(q.Seat) {
			room.members = append(room.members, q.Seat)
		}
		q.Status = cockpitapi.RequestStatusApproved
		if !f.brk["approve-join-queues-nothing"] {
			f.ownerTurn(room, q.Seat)
		}
		return room.id
	default:
		id := slug(q.Name)
		if id == "" || f.rooms[id] != nil {
			f.fail(w, http.StatusConflict, "name in use")
			return ""
		}
		nr := &fkRoom{id: id, name: q.Name, status: cockpitapi.RoomStatusOpen, budget: cockpitapi.RoomDefaultTurnBudget, read: map[string]int{}}
		for _, m := range append([]string{q.Seat}, q.Members...) {
			switch {
			case f.seats[m] == nil && f.brk["confirm-create-needs-every-seat"]:
				f.fail(w, http.StatusNotFound, "no such seat "+m)
				return ""
			case f.seats[m] != nil && !nr.member(m):
				nr.members = append(nr.members, m)
			}
		}
		f.rooms[id] = nr
		q.Status = cockpitapi.RequestStatusApproved
		if !f.brk["approve-no-lead"] {
			nr.lead = q.Seat
		}
		f.requestInvites(q.ID, id, true)
		if !f.brk["approve-create-queues-nothing"] {
			f.ownerTurn(nr, q.Seat)
		}
		return id
	}
}

// ownerTurn queues the turn an approval gives the seat that asked, as an owner's
// mention would: none in a room that is not open, and none when the seat has one
// queued there already.
func (f *roomsFake) ownerTurn(room *fkRoom, seat string) {
	if room.status != cockpitapi.RoomStatusOpen || !room.member(seat) || f.queued(room.id, seat) != nil {
		return
	}
	trigger := cockpitapi.TurnTriggerOwner
	if f.brk["approve-queues-mention"] {
		trigger = cockpitapi.TurnTriggerMention
	}
	f.turns = append(f.turns, &fkTurn{id: int64(len(f.turns) + 1), room: room.id, seat: seat, status: cockpitapi.TurnQueued, trigger: trigger})
}
