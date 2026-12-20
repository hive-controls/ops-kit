package cockpit_test

// The contract 1.8 part of the in-memory rooms server (timed discussions, the
// owner's alias of a seat, @all), with the same kind of named switches as the
// rest of the fake. Like the rest, it keeps only the rules the cases assert.

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

type fkDiscussion struct {
	until, awayAt time.Time
	turns         int
	ended         string
	turnIDs       []int64 // the discussion turns, cancelled when it ends
}

func (f *roomsFake) discussion(room string) *fkDiscussion {
	if f.discussions == nil {
		f.discussions = map[string]*fkDiscussion{}
	}
	return f.discussions[room]
}

func (f *roomsFake) aliasOf(handle string) string { return f.aliases[handle] }

func (f *roomsFake) setAlias(handle, alias string) {
	if f.aliases == nil {
		f.aliases = map[string]string{}
	}
	f.aliases[handle] = alias
}

// on says whether the room has a discussion that has not ended.
func (f *roomsFake) on(room string) bool {
	d := f.discussion(room)
	return d != nil && d.ended == ""
}

// settleDiscussions stores the end of every discussion whose time, owner or
// room has gone, before any request is answered (rooms_discussion.go: a lazy end
// is stored by the next write and seen by every read).
func (f *roomsFake) settleDiscussions() {
	now := time.Now()
	for id, d := range f.discussions {
		room := f.rooms[id]
		if d.ended != "" || room == nil {
			continue
		}
		switch {
		case room.status == cockpitapi.RoomStatusClosed && !f.brk["close-keeps-discussion"]:
			f.endDiscussion(room, cockpitapi.DiscussionEndedClosed)
		case room.status == cockpitapi.RoomStatusPaused && !f.brk["pause-keeps-discussion"]:
			f.endDiscussion(room, cockpitapi.DiscussionEndedPaused)
		case !now.Before(d.until):
			f.endDiscussion(room, cockpitapi.DiscussionEndedTime)
		case !now.Before(d.awayAt):
			f.endDiscussion(room, cockpitapi.DiscussionEndedAway)
		}
	}
}

func (f *roomsFake) endDiscussion(room *fkRoom, reason string) {
	d := f.discussion(room.id)
	d.ended = reason
	if !f.brk["end-keeps-discussion-turns"] {
		for _, t := range f.turns {
			if t.status == cockpitapi.TurnQueued && (slices.Contains(d.turnIDs, t.id) || f.brk["end-cancels-mention-turns"] && t.room == room.id) {
				t.status, t.reason = cockpitapi.TurnCancelled, "the discussion ended"
			}
		}
	}
	// An end by closing the room writes no line of its own (rooms_discussion.go).
	if (room.status != cockpitapi.RoomStatusClosed || f.brk["discussion-close-second-line"]) && !f.brk["discussion-end-no-line"] {
		f.systemLine(room, "Discussion ended ("+reason+").")
	}
}

// foldMention is a mention that folds into the queued turn t: a discussion turn
// becomes a mention turn, which the end of the discussion does not cancel.
func (f *roomsFake) foldMention(room string, t *fkTurn) {
	d := f.discussion(room)
	if d == nil || f.brk["folded-mention-cancelled"] {
		return
	}
	if f.brk["discussion-fold-counted"] && slices.Contains(d.turnIDs, t.id) && d.ended == "" {
		d.turns++
	}
	d.turnIDs = slices.DeleteFunc(d.turnIDs, func(id int64) bool { return id == t.id })
}

// aliasNotes are the notes for mentions of a seat's alias in the room: no seat
// has that name, and the note names the seat whose alias it is.
func (f *roomsFake) aliasNotes(room *fkRoom, mentions []string) []string {
	var out []string
	for _, name := range mentions {
		if room.member(name) || cockpitapi.ReservedHandle(name) {
			continue
		}
		for _, h := range room.members {
			if a := f.aliasOf(h); a != "" && a == name {
				note := "no seat @" + name + " in this room"
				if !f.brk["alias-note-no-handle"] {
					note += " (the shown name of @" + h + ")"
				}
				out = append(out, note)
			}
		}
	}
	return out
}

func (f *roomsFake) discussionView(room string, ended bool) *cockpitapi.RoomDiscussion {
	d := f.discussion(room)
	if d == nil || d.ended != "" && !ended {
		return nil
	}
	return &cockpitapi.RoomDiscussion{Until: d.until.UTC().Format(time.RFC3339), AwayAt: d.awayAt.UTC().Format(time.RFC3339),
		TurnsUsed: d.turns, EndedReason: d.ended}
}

// readDiscussion is ReadRoomResponse.Discussion: only while the discussion is on.
func (f *roomsFake) readDiscussion(room string) *cockpitapi.RoomDiscussion {
	if f.brk["read-no-discussion"] {
		return nil
	}
	return f.discussionView(room, f.brk["read-keeps-ended-discussion"])
}

// summaryDiscussion is RoomSummary.Discussion: the latest one, ended or not.
func (f *roomsFake) summaryDiscussion(room string) *cockpitapi.RoomDiscussion {
	if f.brk["discussion-not-in-summary"] {
		return nil
	}
	return f.discussionView(room, true)
}

// everyone says whether mentions name @all or @here.
func (f *roomsFake) everyone(mentions []string) bool {
	return slices.Contains(mentions, cockpitapi.AllMention) || slices.Contains(mentions, cockpitapi.HereMention) && !f.brk["here-ignored"]
}

// systemLine writes a system line: it is no message of a seat, so it mentions
// and wakes no one.
func (f *roomsFake) systemLine(room *fkRoom, text string) {
	room.msgs = append(room.msgs, fkMsg{seq: room.last() + 1, kind: cockpitapi.MessageKindSystem, author: "system", text: text})
}

// afterAppend is what a message does in contract 1.8 once its own mention turns
// (mentioned) are queued: an owner's @all wakes every member that can answer, and
// a discussion counts a seat's mention turns and wakes every other member.
func (f *roomsFake) afterAppend(room *fkRoom, m fkMsg, mentioned []*fkTurn) {
	pausedAll := room.status == cockpitapi.RoomStatusPaused && m.kind == cockpitapi.MessageKindOwner && f.brk["all-wakes-in-paused-room"]
	if m.kind == cockpitapi.MessageKindSystem || room.status != cockpitapi.RoomStatusOpen && !pausedAll {
		return
	}
	stored := &room.msgs[len(room.msgs)-1]
	if f.everyone(m.mentions) && !f.brk["all-in-mentions"] {
		stored.mentions = slices.DeleteFunc(slices.Clone(stored.mentions), func(h string) bool {
			return h == cockpitapi.AllMention || h == cockpitapi.HereMention
		})
	}
	canAnswer := func(h string) bool {
		return h != m.author && f.seats[h] != nil && f.queued(room.id, h) == nil && (!room.muted[h] || f.brk["all-wakes-muted"])
	}
	queue := func(h string) *fkTurn {
		t := &fkTurn{id: int64(len(f.turns) + 1), room: room.id, seat: h, status: cockpitapi.TurnQueued, trigger: cockpitapi.TurnTriggerMention,
			byOwner: m.kind == cockpitapi.MessageKindOwner}
		f.turns = append(f.turns, t)
		return t
	}
	if f.everyone(m.mentions) && (m.kind == cockpitapi.MessageKindOwner || f.brk["seat-all-wakes"]) && !f.brk["all-wakes-nobody"] {
		woken := 0
		for _, h := range room.members {
			if q := f.queued(room.id, h); q != nil && h != m.author {
				f.foldMention(room.id, q)
			}
			if canAnswer(h) {
				queue(h)
				if !slices.Contains(stored.mentions, h) {
					stored.mentions = append(stored.mentions, h)
				}
				woken++
			}
		}
		if !f.brk["all-no-line"] {
			f.systemLine(room, "Waking "+strconv.Itoa(woken)+" seats (@all).")
		}
	}
	if f.brk["alias-is-mention"] {
		for _, h := range room.members {
			if a := f.aliasOf(h); a != "" && slices.Contains(m.mentions, a) && canAnswer(h) {
				queue(h)
			}
		}
	}
	if !f.on(room.id) {
		return
	}
	d := f.discussion(room.id)
	// Only a word from the owner in a human session moves the away limit.
	if m.kind == cockpitapi.MessageKindOwner && (m.human && !f.brk["away-not-moved-by-person"] || !m.human && f.brk["away-moved-by-admin-token"]) {
		d.awayAt = time.Now().Add(cockpitapi.RoomDiscussionAwayMinutes * time.Minute)
	}
	// A seat's mention turns and its lead turn are made free and counted.
	if m.kind == cockpitapi.MessageKindSeat {
		for _, t := range mentioned {
			lead := t.seat == m.askTo
			if lead && f.brk["discussion-lead-turn-not-counted"] || !lead && f.brk["discussion-mention-not-counted"] {
				continue
			}
			d.turns++
			if d.turns >= cockpitapi.RoomMaxDiscussionTurns {
				f.endDiscussion(room, cockpitapi.DiscussionEndedTurns)
				return
			}
		}
	}
	if f.brk["discussion-no-fanout"] {
		return
	}
	for _, h := range room.members {
		if h == m.author && !f.brk["discussion-wakes-author"] || room.muted[h] || f.seats[h] == nil || f.queued(room.id, h) != nil {
			continue
		}
		t := queue(h)
		d.turnIDs = append(d.turnIDs, t.id)
		if !f.brk["discussion-turns-not-counted"] {
			d.turns++
		}
		if f.brk["discussion-spends-budget"] {
			room.used++
		}
		if f.brk["discussion-per-turn-line"] {
			f.systemLine(room, "@"+h+" takes a discussion turn.")
		}
		if d.turns >= cockpitapi.RoomMaxDiscussionTurns {
			f.endDiscussion(room, cockpitapi.DiscussionEndedTurns)
			return
		}
	}
}

// postNotes is the note a seat's @all gets: it is not refused and starts nothing.
func (f *roomsFake) postNotes(text string) []string {
	if !f.everyone(handlesIn(text)) || f.brk["seat-all-no-note"] {
		return nil
	}
	return []string{"only the owner can use @all: it woke no one"}
}

// aliasRefusal is the status that refuses alias for the seat self, or 0.
func (f *roomsFake) aliasRefusal(alias, self string) int {
	if alias == "" {
		return 0
	}
	if !fkHandleRE.MatchString(alias) {
		return http.StatusBadRequest
	}
	var others []string
	for h := range f.seats {
		if h != self {
			others = append(others, h)
		}
	}
	if !f.brk["alias-invite-handle-ok"] {
		for _, inv := range f.invites {
			if live(inv) {
				others = append(others, inv.Seat)
			}
		}
	}
	switch p := cockpitapi.AliasPassesFor(alias, others); {
	case p == "":
	case cockpitapi.ReservedHandle(p):
		if !f.brk["alias-reserved-ok"] && (alias == p || !f.brk["alias-reserved-prefix-ok"]) {
			return http.StatusBadRequest
		}
	default:
		if !f.brk["alias-other-handle-ok"] && (alias == p || !f.brk["alias-handle-prefix-ok"]) {
			return http.StatusConflict
		}
	}
	for h, a := range f.aliases {
		if h != self && a == alias && !f.brk["alias-other-alias-ok"] {
			return http.StatusConflict
		}
	}
	return 0
}

// changeAlias stores a new alias and writes its line in each room the seat is in.
func (f *roomsFake) changeAlias(handle, alias string) {
	f.setAlias(handle, alias)
	if f.brk["alias-no-line"] || alias == "" && f.brk["alias-clear-no-line"] {
		return
	}
	line := "@" + handle + " is now shown as \"" + alias + "\"."
	if alias == "" {
		line = "@" + handle + " has no shown name any more."
	}
	ids := slices.Sorted(maps.Keys(f.rooms))
	for _, id := range ids {
		room := f.rooms[id]
		if room.member(handle) && (room.status != cockpitapi.RoomStatusClosed || f.brk["alias-line-in-closed-room"]) {
			f.systemLine(room, line)
			if f.brk["alias-line-in-one-room"] {
				return
			}
		}
	}
}

// ownerRooms18 answers discuss and set_alias, and says whether it did.
func (f *roomsFake) ownerRooms18(w http.ResponseWriter, who fkWho, action string, in cockpitapi.RoomOwnerRequest, room *fkRoom) bool {
	switch action {
	case cockpitapi.RoomOwnerDiscuss:
		minutes := 30
		if in.Minutes != nil {
			minutes = *in.Minutes
		}
		switch {
		case room == nil && f.brk["discuss-unknown-room-ok"]:
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
		case room == nil:
			f.fail(w, http.StatusNotFound, "no such room")
		case in.Minutes == nil && !f.brk["discuss-minutes-optional"],
			minutes < 0 && !f.brk["discuss-negative-ok"], minutes > cockpitapi.RoomMaxDiscussionMinutes && !f.brk["discuss-no-max"]:
			f.fail(w, http.StatusBadRequest, "minutes must be 0 to "+strconv.Itoa(cockpitapi.RoomMaxDiscussionMinutes))
		case room.status == cockpitapi.RoomStatusClosed && !f.brk["closed-room-discuss-ok"]:
			f.fail(w, http.StatusConflict, "the room is closed")
		case minutes > 0 && who != whoHuman && !f.brk["discuss-admin-starts"]:
			f.fail(w, http.StatusForbidden, "a discussion starts only from a person signed in to the Cockpit")
		case minutes > 0 && room.status == cockpitapi.RoomStatusPaused && !f.brk["paused-room-discuss-ok"]:
			f.fail(w, http.StatusConflict, "the room is paused")
		case minutes == 0:
			if f.on(room.id) && !f.brk["discuss-off-ignored"] {
				f.endDiscussion(room, cockpitapi.DiscussionEndedOff)
			} else if !f.on(room.id) && f.brk["discuss-off-repeat-409"] {
				f.fail(w, http.StatusConflict, "no discussion is on")
				return true
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
		default:
			now := time.Now()
			d := f.discussion(room.id)
			if d == nil || d.ended != "" || f.brk["extend-resets-turns"] {
				d = &fkDiscussion{}
				f.discussions[room.id] = d
			}
			d.until, d.awayAt = now.Add(time.Duration(minutes)*time.Minute), now.Add(cockpitapi.RoomDiscussionAwayMinutes*time.Minute)
			if !f.brk["discussion-start-no-line"] {
				f.systemLine(room, "Discussion on for "+strconv.Itoa(minutes)+" minutes.")
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{Room: room.id})
		}
		return true
	case cockpitapi.RoomOwnerSetAlias:
		seat := f.seats[in.Seat]
		switch {
		case in.Seat == "":
			f.fail(w, http.StatusBadRequest, "seat is required")
		case seat == nil && f.brk["alias-unknown-seat-ok"]:
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
		case seat == nil:
			f.fail(w, http.StatusNotFound, "no such seat")
		case in.Alias == f.aliasOf(seat.handle) && !f.brk["alias-repeat-line"] && !f.brk["alias-repeat-judged"]:
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
		case in.Alias == "" && f.brk["alias-clear-ignored"]:
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
		default:
			if st := f.aliasRefusal(in.Alias, seat.handle); st != 0 {
				f.fail(w, st, "the alias "+in.Alias+" passes for another name")
				return true
			}
			if in.Alias != f.aliasOf(seat.handle) || !f.brk["alias-repeat-judged"] {
				f.changeAlias(seat.handle, in.Alias)
			}
			f.reply(w, http.StatusOK, cockpitapi.RoomOwnerResponse{})
		}
		return true
	}
	return false
}
