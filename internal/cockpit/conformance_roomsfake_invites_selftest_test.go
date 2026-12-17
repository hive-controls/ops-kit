package cockpit_test

// The contract 1.7 part of the in-memory rooms server (invites, accept, the lead,
// daemon starts), with the same kind of named switches as the rest of the fake.

import (
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

type fkInvite struct {
	cockpitapi.RoomInvite
	request  string // the request it belongs to, "" for an owner's invite
	key      string // the session key that accepted it
	reported bool   // the daemon reported its start
}

type fkClaim struct {
	starts bool
	repos  []string
}

var (
	fkHandleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)
	fkSafeRE   = regexp.MustCompile(`^[A-Za-z0-9._:@+~-]{1,128}$`)
)

func live(inv *fkInvite) bool {
	return inv.Status == cockpitapi.InvitePending || inv.Status == cockpitapi.InviteOpen
}

func (f *roomsFake) inviteHolds(h string) bool {
	for _, inv := range f.invites {
		if inv.Seat == h && live(inv) {
			return true
		}
	}
	return false
}

func (f *roomsFake) inviteByID(id string) *fkInvite {
	for _, inv := range f.invites {
		if inv.ID == id {
			return inv
		}
	}
	return nil
}

// checkSpecs validates invites as rooms_invites.go says and returns them with
// MachineID filled, or nil after it has answered the failure.
func (f *roomsFake) checkSpecs(w http.ResponseWriter, specs []cockpitapi.InviteSpec, machine string, owner bool) []cockpitapi.InviteSpec {
	seen := map[string]bool{}
	var out []cockpitapi.InviteSpec
	for _, sp := range specs {
		if sp.MachineID == "" && !owner {
			sp.MachineID = machine
		}
		names := true
		for _, v := range []string{sp.MachineID, sp.Repo, sp.Provider, sp.Model} {
			names = names && (v == "" || fkSafeRE.MatchString(v))
		}
		claim := f.claims[sp.MachineID]
		switch {
		case !fkHandleRE.MatchString(sp.Seat) || seen[sp.Seat] && !f.brk["dup-invite-handle-ok"] || sp.MachineID == "" || !names:
			f.fail(w, http.StatusBadRequest, "a bad invite")
		case cockpitapi.ReservedHandle(sp.Seat) && !f.brk["invite-reserved-ok"]:
			f.fail(w, http.StatusBadRequest, "that handle is reserved")
		case f.seats[sp.Seat] != nil || f.inviteHolds(sp.Seat):
			f.fail(w, http.StatusConflict, "that handle is taken")
		case !sp.AutoStart && (sp.Provider != "" || sp.Model != ""), sp.AutoStart && sp.Repo == "" && !f.brk["auto-start-no-repo-ok"],
			(sp.Provider == "") != (sp.Model == "") && !f.brk["provider-without-model-ok"]:
			f.fail(w, http.StatusBadRequest, "provider and model go with auto_start, which needs a repo")
		case sp.AutoStart && !claim.starts && !f.brk["auto-start-unchecked"]:
			f.fail(w, http.StatusConflict, "machine "+sp.MachineID+" does not allow daemon starts")
		case sp.AutoStart && !contains(claim.repos, sp.Repo) && !f.brk["auto-start-unchecked"]:
			f.fail(w, http.StatusConflict, "machine "+sp.MachineID+" does not list repo "+sp.Repo)
		default:
			seen[sp.Seat] = true
			out = append(out, sp)
			continue
		}
		return nil
	}
	return out
}

func (f *roomsFake) addInvites(specs []cockpitapi.InviteSpec, room, askedBy, request string) []*fkInvite {
	var made []*fkInvite
	for _, sp := range specs {
		id := "inv-" + strconv.Itoa(len(f.invites)+1)
		inv := &fkInvite{RoomInvite: cockpitapi.RoomInvite{ID: id, Room: room, Status: cockpitapi.InvitePending, AskedBy: askedBy,
			Code: "K7" + id + "Q9", InviteSpec: sp}, request: request}
		f.invites = append(f.invites, inv)
		made = append(made, inv)
	}
	return made
}

func (f *roomsFake) open(inv *fkInvite, room string) {
	inv.Status, inv.Room, inv.ExpiresAt = cockpitapi.InviteOpen, room, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)
	if inv.AutoStart {
		inv.Start = cockpitapi.StartWaiting
	}
}

// view is an invite as shown, with its code only when code is true and it is open.
func (f *roomsFake) view(inv *fkInvite, code bool) cockpitapi.RoomInvite {
	v := inv.RoomInvite
	if !code || inv.Status != cockpitapi.InviteOpen && !f.brk["pending-invite-has-code"] {
		v.Code = ""
	}
	return v
}

// requestInvites settles the invites of a request: opened in room, or revoked.
func (f *roomsFake) requestInvites(request, room string, approve bool) {
	for _, inv := range f.invites {
		switch {
		case inv.request != request || inv.Status != cockpitapi.InvitePending:
		case approve && !f.brk["approve-opens-no-invites"]:
			f.open(inv, room)
		case !approve && !f.brk["deny-keeps-invites"]:
			inv.Status = cockpitapi.InviteRevoked
		}
	}
}

func (f *roomsFake) needsPerson(request string) bool {
	for _, inv := range f.invites {
		if inv.request == request && inv.AutoStart {
			return true
		}
	}
	return false
}

// dropLead ends seat's role as the lead of room: its open asks go to the owner.
// gone says the seat left the room or the server (removed, left, deleted).
func (f *roomsFake) dropLead(room *fkRoom, seat string, gone bool) {
	if room.lead != seat || seat == "" || gone && f.brk["lead-outlives-its-seat"] {
		return
	}
	room.lead = ""
	if !f.brk["lead-asks-stay"] {
		f.handBack(room, seat)
	}
}

// handBack makes every open ask to seat an ask to the owner.
func (f *roomsFake) handBack(room *fkRoom, seat string) {
	for i := range room.msgs {
		if m := &room.msgs[i]; m.askTo == seat && m.ask == cockpitapi.AskOpen {
			m.askTo = ""
		}
	}
}

// settleLeadAsks makes the open asks to the lead the owner's once nobody is
// left to act: no turn queued or running in the room. A turn queued for 20
// minutes holds no ask; the fake leaves that out, as no case runs that long.
func (f *roomsFake) settleLeadAsks() {
	for _, room := range f.rooms {
		if room.lead == "" || f.brk["silent-lead-keeps-asks"] {
			continue
		}
		live := false
		for _, t := range f.turns {
			if t.room == room.id && (t.status == cockpitapi.TurnQueued || t.status == cockpitapi.TurnRunning) &&
				(t.seat == room.lead || !f.brk["quiet-ignores-other-seats"]) {
				live = true
			}
		}
		if !live {
			f.handBack(room, room.lead)
		}
	}
}

// forwarded says whether an open forward passes the ask at seq on.
func (room *fkRoom) forwarded(seq int) bool {
	for _, m := range room.msgs {
		if m.forward == seq && m.ask == cockpitapi.AskOpen {
			return true
		}
	}
	return false
}

// leadAsks are the open asks to the seat as the room's lead, as a read shows them.
func (f *roomsFake) leadAsks(room *fkRoom, seat string, delivered []fkMsg) []cockpitapi.RoomPinLine {
	var out []cockpitapi.RoomPinLine
	for _, m := range room.msgs {
		open := m.ask == cockpitapi.AskOpen || f.brk["asks-stay-after-answer"] && m.ask != ""
		if !open || m.askTo == "" || m.askTo != seat && !f.brk["asks-to-any-member"] || room.lead != seat && !f.brk["asks-to-any-member"] {
			continue
		}
		if f.brk["asks-only-in-first-read"] && !containsSeq(delivered, m.seq) {
			continue
		}
		if room.forwarded(m.seq) && !f.brk["asks-keep-forwarded"] {
			continue
		}
		text := m.text
		if len(text) > 200 && !f.brk["asks-uncut"] {
			text = text[:200]
			for !utf8.ValidString(text) {
				text = text[:len(text)-1]
			}
		}
		out = append(out, cockpitapi.RoomPinLine{ID: int64(m.seq), Seq: m.seq, Author: m.author, Text: text})
	}
	if f.brk["asks-newest-first"] {
		slices.Reverse(out)
	}
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

func containsSeq(ms []fkMsg, seq int) bool {
	for _, m := range ms {
		if m.seq == seq {
			return true
		}
	}
	return false
}

// canAnswer: the lead is not muted, unreachable or empty, and can be given a
// turn (the fake keeps no contact times, so it never reads a seat as silent).
func (f *roomsFake) canAnswer(room *fkRoom, lead string) bool {
	s := f.seats[lead]
	if room.muted[lead] || s == nil || s.key == "" {
		return false
	}
	var last *fkTurn
	for _, t := range f.turns {
		if t.room == room.id && t.seat == lead {
			last = t
		}
	}
	if room.status == cockpitapi.RoomStatusPaused || f.queued(room.id, lead) == nil && room.used >= room.budget && !f.brk["ask-waits-on-spent-budget"] {
		return false
	}
	return last == nil || last.status != cockpitapi.TurnFailed || last.dismissed
}

// endAsk ends an ask together with the forward of it, or the ask it forwards.
func (f *roomsFake) endAsk(room *fkRoom, q *fkMsg, state string) {
	q.ask = state
	for i := range room.msgs {
		if p := &room.msgs[i]; p.ask == cockpitapi.AskOpen && (q.forward == p.seq || p.forward == q.seq) && !f.brk["forward-outlives-ask"] {
			p.ask = state
		}
	}
}

// repeated answers a request that repeats a pending one of the seat: a
// duplicate when its invites are equal, else 409. It says whether it answered.
func (f *roomsFake) repeated(w http.ResponseWriter, seat *fkSeat, in cockpitapi.RequestRoomPayload) bool {
	if f.brk["request-dup-new"] {
		return false
	}
	specs := append([]cockpitapi.InviteSpec(nil), in.Invites...)
	for i := range specs {
		if specs[i].MachineID == "" {
			specs[i].MachineID = seat.machine
		}
	}
	for i := range f.requests {
		p := &f.requests[i]
		if p.Seat != seat.handle || p.Status != cockpitapi.RequestStatusPending || p.Kind != in.Kind ||
			in.Kind == cockpitapi.RequestKindCreate && !strings.EqualFold(p.Name, in.Name) || in.Kind != cockpitapi.RequestKindCreate && p.Room != in.Room {
			continue
		}
		switch {
		case len(specs) == len(p.Invites) && (len(specs) == 0 || reflect.DeepEqual(specs, p.Invites)):
			f.reply(w, http.StatusOK, cockpitapi.RequestRoomResponse{Request: *p, Duplicate: true})
		case f.brk["request-dup-changes"]:
			p.Invites = specs
			f.reply(w, http.StatusOK, cockpitapi.RequestRoomResponse{Request: *p})
		default:
			f.fail(w, http.StatusConflict, "pending request "+p.ID+" asks for other invites")
		}
		return true
	}
	return false
}

// ownerCaused says whether the seat has a live turn in the room that the owner caused.
func (f *roomsFake) ownerCaused(room, seat string) bool {
	for _, t := range f.turns {
		if t.room == room && t.seat == seat && (t.status == cockpitapi.TurnQueued || t.status == cockpitapi.TurnRunning) &&
			(t.trigger == cockpitapi.TurnTriggerOwner || t.byOwner) && !f.brk["owner-turn-ask-to-lead"] {
			return true
		}
	}
	return false
}

// invitesRoute serves the seat routes of 1.7; it says whether p was one of them.
func (f *roomsFake) invitesRoute(w http.ResponseWriter, r *http.Request, machine, p string) bool {
	switch p {
	case cockpitapi.RouteRoomsAccept:
		var in cockpitapi.AcceptInviteRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.accept(w, machine, in)
	case cockpitapi.RouteRoomsSeatInvites:
		var in cockpitapi.RoomTarget
		_ = json.NewDecoder(r.Body).Decode(&in)
		seat := f.boundSeat(w, machine, in.Seat)
		if seat == nil {
			return true
		}
		out := cockpitapi.InviteListResponse{Invites: []cockpitapi.RoomInvite{}}
		for _, inv := range f.invites {
			if inv.AskedBy == seat.handle && live(inv) && (in.Room == "" || in.Room == inv.Room) {
				code := !inv.AutoStart || inv.Start == cockpitapi.StartFailed || f.brk["waiting-start-code-to-seat"]
				out.Invites = append(out.Invites, f.view(inv, code))
			}
		}
		f.reply(w, http.StatusOK, out)
	case cockpitapi.RouteRoomsRelayStarted:
		var in cockpitapi.RelayStartResult
		_ = json.NewDecoder(r.Body).Decode(&in)
		inv := f.inviteByID(in.Invite)
		switch {
		case machine != "" && in.MachineID != machine:
			f.fail(w, http.StatusForbidden, "machine id is not the token's")
		case inv == nil || inv.Start == "" || inv.Start == cockpitapi.StartWaiting:
			f.fail(w, http.StatusNotFound, "no start handed out for that invite")
		case inv.MachineID != in.MachineID:
			f.fail(w, http.StatusForbidden, "the invite belongs to another machine")
		default:
			late := inv.Start == cockpitapi.StartFailed && !inv.reported && !f.brk["late-start-result-dropped"] &&
				(inv.Status == cockpitapi.InviteOpen || inv.Status == cockpitapi.InviteAccepted && !f.brk["late-result-needs-open"])
			starting := inv.Start == cockpitapi.StartStarting && (inv.Status != cockpitapi.InviteAccepted || !f.brk["accepted-start-result-dropped"])
			if (starting || late) && !f.brk["start-result-ignored"] {
				inv.Start, inv.Reason, inv.ThreadID, inv.reported = cockpitapi.StartStarted, "", in.ThreadID, true
				if !in.OK {
					inv.Start, inv.Reason = cockpitapi.StartFailed, nonEmpty(in.Reason, "failed")
				}
			}
			f.reply(w, http.StatusOK, nil)
		}
	default:
		return false
	}
	return true
}

func (f *roomsFake) accept(w http.ResponseWriter, machine string, in cockpitapi.AcceptInviteRequest) {
	if machine != "" && in.MachineID != machine {
		f.fail(w, http.StatusForbidden, "machine id is not the token's")
		return
	}
	key := in.SessionID
	if in.WakeKind == cockpitapi.WakeKindT3 {
		key = in.WakeAddress
	}
	var inv *fkInvite
	for _, x := range f.invites {
		if x.Code == in.Code {
			inv = x
		}
	}
	answer := func() {
		f.reply(w, http.StatusOK, cockpitapi.AcceptInviteResponse{Seat: cockpitapi.SeatInfo{Handle: inv.Seat},
			Room: f.summary(f.rooms[inv.Room]), Invite: f.view(inv, false)})
	}
	usable := inv != nil && (inv.Status == cockpitapi.InviteOpen || inv.Status == cockpitapi.InviteAccepted && f.brk["accept-reuses-code"] ||
		inv.Status == cockpitapi.InviteRevoked && f.brk["accept-revoked"])
	switch {
	case inv != nil && inv.Status == cockpitapi.InviteAccepted && inv.key == key && !f.brk["accept-repeat-404"] &&
		(f.seats[inv.Seat] != nil && (f.seats[inv.Seat].key == key || f.brk["accept-repeat-any-holder"]) || f.brk["accept-repeat-after-delete"]):
		answer()
		return
	case !usable:
		f.fail(w, http.StatusNotFound, "no open invite has that code")
		return
	case inv.MachineID != in.MachineID && !f.brk["accept-any-machine"]:
		f.fail(w, http.StatusForbidden, "the invite is for machine "+inv.MachineID)
		return
	}
	for _, s := range f.seats {
		if s.machine == in.MachineID && s.key == key && !f.brk["accept-second-seat"] {
			f.fail(w, http.StatusConflict, "this session already holds @"+s.handle+": ask the owner or the room's lead to add @"+s.handle+" to the room instead")
			return
		}
	}
	if inv.Status == cockpitapi.InviteOpen {
		f.seats[inv.Seat] = &fkSeat{handle: inv.Seat, repo: in.Repo, runtime: in.Runtime, machine: in.MachineID, key: key, wake: in.WakeKind}
		f.rooms[inv.Room].members = append(f.rooms[inv.Room].members, inv.Seat)
		inv.Status, inv.key = cockpitapi.InviteAccepted, key
	}
	answer()
}

// starts hands out the waiting starts of the claiming machine, once.
func (f *roomsFake) starts(in cockpitapi.RelayClaimRequest) []cockpitapi.RelayStart {
	var out []cockpitapi.RelayStart
	for _, inv := range f.invites {
		if inv.Start != cockpitapi.StartWaiting || inv.Status != cockpitapi.InviteOpen || inv.MachineID != in.MachineID ||
			!(in.StartSessions && contains(in.Repos, inv.Repo) || f.brk["start-to-any-claim"]) {
			continue
		}
		if !f.brk["start-handed-twice"] {
			inv.Start = cockpitapi.StartStarting
		}
		out = append(out, cockpitapi.RelayStart{Invite: inv.ID, Room: inv.Room, Seat: inv.Seat, Code: inv.Code, Repo: inv.Repo, Provider: inv.Provider, Model: inv.Model})
	}
	return out
}

// ownerInvites serves the owner actions of 1.7; it says whether action was one.
func (f *roomsFake) ownerInvites(w http.ResponseWriter, who fkWho, action string, in cockpitapi.RoomOwnerRequest, room *fkRoom) bool {
	switch action {
	case cockpitapi.RoomOwnerInvite:
		if room == nil {
			f.fail(w, http.StatusNotFound, "no such room")
			return true
		}
		for _, sp := range in.Invites {
			if sp.AutoStart && who != whoHuman && !f.brk["admin-approves-start"] {
				f.fail(w, http.StatusForbidden, "a daemon start needs a person signed in to the Cockpit")
				return true
			}
		}
		specs := f.checkSpecs(w, in.Invites, "", true)
		if specs == nil {
			return true
		}
		out := cockpitapi.RoomOwnerResponse{Room: room.id}
		for _, inv := range f.addInvites(specs, room.id, "", "") {
			f.open(inv, room.id)
			out.Invites = append(out.Invites, f.view(inv, true))
		}
		f.reply(w, http.StatusOK, out)
	case cockpitapi.RoomOwnerShowInvite, cockpitapi.RoomOwnerRevokeInvite:
		inv := f.inviteByID(in.Invite)
		switch {
		case inv == nil:
			f.fail(w, http.StatusNotFound, "no such invite")
		case action == cockpitapi.RoomOwnerShowInvite:
			v := f.view(inv, true)
			if f.brk["show-invite-new-code"] {
				v.Code += "2"
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: inv.Room, Invites: []cockpitapi.RoomInvite{v}})
		case live(inv) || inv.Status == cockpitapi.InviteRevoked:
			if !f.brk["revoke-noop"] {
				inv.Status = cockpitapi.InviteRevoked
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: inv.Room})
		default:
			f.fail(w, http.StatusConflict, "the invite has ended")
		}
	case cockpitapi.RoomOwnerSetLead:
		switch {
		case room == nil:
			f.fail(w, http.StatusNotFound, "no such room")
		case in.Seat != "" && f.seats[in.Seat] == nil:
			f.fail(w, http.StatusNotFound, "no such seat")
		case in.Seat != "" && !room.member(in.Seat) && !f.brk["set-lead-nonmember-ok"]:
			f.fail(w, http.StatusConflict, "the seat is not a member")
		default:
			if room.lead != in.Seat {
				f.dropLead(room, room.lead, false)
				room.lead = in.Seat
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
		}
	default:
		return false
	}
	return true
}
