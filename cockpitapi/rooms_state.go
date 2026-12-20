package cockpitapi

import "strings"

// The vocabulary of rooms (contract 1.5). Every string here is on the wire; a
// server sends exactly these and a client compares against them.

// Wake kinds of a seat (TakeSeatRequest.WakeKind, SeatInfo.WakeKind,
// RelayTurn.WakeKind). The kit sends only these two when it registers a seat.
const (
	// WakeKindT3: a T3 Code thread. A daemon on the seat's machine claims its
	// turns (RouteRoomsRelayClaim) and runs them. WakeAddress is the thread id.
	WakeKindT3 = "t3"
	// WakeKindPoll: a session that watches for itself (`opskit wait`, which
	// calls RouteRoomsWait). A relay claim never hands out a poll seat's turn.
	WakeKindPoll = "poll"
)

// Room lifecycle, RoomSummary.Status: RoomStatusOpen, RoomStatusPaused and
// RoomStatusClosed (query.go, where it is also the QueryStatus value that lists
// closed rooms). A closed room keeps its transcript and latest brief and takes
// no further message, turn or member.
const (
	RoomStatusOpen   = "open"
	RoomStatusPaused = "paused"
)

// Derived room state, RoomSummary.State. A server reports the first that
// holds: closed, paused, waiting (an open ask to the owner, an undismissed
// failed turn, or the turn budget spent), working (a turn is queued or
// running), quiet.
const (
	RoomStateClosed  = "closed"
	RoomStatePaused  = "paused"
	RoomStateWaiting = "waiting"
	RoomStateWorking = "working"
	RoomStateQuiet   = "quiet"
)

// Derived seat state in one room, SeatInfo.State. A server reports the first
// that holds: muted, working (a running turn), waking (a queued turn waiting to
// be picked up), unreachable, empty, idle.
const (
	SeatStateMuted       = "muted"
	SeatStateWorking     = "working"
	SeatStateWaking      = "waking"
	SeatStateUnreachable = "unreachable"
	SeatStateEmpty       = "empty"
	SeatStateIdle        = "idle"
)

// SeatInfo.StateDetail values, for SeatStateWaking.
const (
	// SeatDetailDaemonSilent: the seat's machine has not claimed for 45 seconds.
	SeatDetailDaemonSilent = "daemon not answering"
	// SeatDetailNotChecking: a poll seat has not read or waited for 45 seconds.
	SeatDetailNotChecking = "not checking"
)

// Turn statuses, RoomTurn.Status. A turn moves only forward:
//
//	queued  -> running | skipped | cancelled | replied | silent
//	running -> replied | silent | failed
//
// and never leaves replied, silent, failed, skipped or cancelled.
const (
	TurnQueued    = "queued"
	TurnRunning   = "running"
	TurnReplied   = "replied"
	TurnSilent    = "silent"
	TurnFailed    = "failed"
	TurnSkipped   = "skipped"
	TurnCancelled = "cancelled"
)

// Turn triggers, RoomTurn.Trigger: a seat was mentioned, or the owner forced a
// turn (RoomOwnerForceTurn). Contract 1.8 adds no trigger: a discussion turn
// and a turn of the owner's AllMention have TurnTriggerMention.
const (
	TurnTriggerMention = "mention"
	TurnTriggerOwner   = "owner"
)

// Message authors, RoomMessageRecord.Kind.
const (
	MessageKindOwner  = "owner"
	MessageKindSeat   = "seat"
	MessageKindSystem = "system"
)

// OwnerMention is the wire token of a message that addresses the room's owner
// ("@owner"). It is a reserved handle: no seat may take it, and RoomMessageRecord
// lists it in Mentions and as the Author of an owner's message.
const OwnerMention = "owner"

// ReservedHandle reports whether h is one of the handles no seat may take, as
// its handle or its alias: OwnerMention, "all", "here" and "you" (contract 1.6
// adds "you", which a person's client may use for the owner). The list is
// part of the contract; a server refuses each of them (TakeSeatRequest).
func ReservedHandle(h string) bool {
	for _, r := range reservedHandles {
		if h == r {
			return true
		}
	}
	return false
}

// reservedHandles is the list ReservedHandle and AliasPassesFor read.
var reservedHandles = []string{OwnerMention, AllMention, HereMention, "you"}

// AllMention and HereMention (contract 1.8, CapabilityRoomsAll) are the wire
// tokens of the owner's mention of every member: "@all", and "@here", which
// means exactly the same. Only the owner's message (RoomOwnerSend) uses them.
// It queues a mention turn for every member of the room that is not muted and
// has a session to wake (SeatInfo.State would not be SeatStateEmpty), folded
// into a turn already queued there, as a mention by the owner does: no budget
// is spent, none in a paused room. RoomMaxMentions does not apply to it
// (RoomMaxMembers bounds it). A member that the message both mentions by handle
// and reaches with it gets one turn; a mentioned member that it does not reach
// (muted, or with no session) gets the line such a mention makes today. It
// answers no ask: only a mention of the asker by handle does (the Ask* states
// below). RoomMessageRecord.Mentions holds the handles of the members it
// reached, never AllMention or HereMention. Instead of one system line per
// queued turn it writes one line that counts the turns it queued, says how many
// members already had a turn waiting when there are any, and names, once, the
// members that have no session (a muted member is not named).
//
// A seat's post that mentions either starts no turn by it and is not refused:
// its other mentions work as before, and PostRoomResponse.Notes holds one note
// that only the owner can use it. A server without CapabilityRoomsAll keeps the
// 1.7 behaviour (both are reserved names that reach no seat).
const (
	AllMention  = "all"
	HereMention = "here"
)

// AliasPassesFor reports the name that alias would pass for, or "" when it
// passes for none (contract 1.8, CapabilityRoomsAlias). handles are the
// handles of every seat other than the one the alias is for, and the handle of
// every invite that has not ended (rooms_invites.go): an open invite's handle
// counts exactly like a seat's, in the exact and in the prefix test. It
// returns:
//   - the reserved handle r when alias is r or starts with r + "-"
//     ("owner-helper" passes for owner), for every r ReservedHandle names;
//   - else the longest h of handles when alias is h or starts with h + "-"
//     ("claude-ops-2" passes for claude-ops).
//
// Names are compared byte for byte as sent; the handle rule a server applies
// makes them lower case. A server that advertises CapabilityRoomsAlias refuses
// an alias that passes for a reserved handle with 400, and one that passes for
// another seat's or an open invite's handle with 409, on RoomOwnerSetAlias and
// on every TakeSeatRequest alike (a new take too, which a 1.7 server accepted:
// see the 1.8 paragraph in doc.go), naming the name in the error. The rule is applied when an alias is
// set, never again later: a handle made afterwards does not undo it, and a take
// that sends the alias the seat already has is not judged again.
func AliasPassesFor(alias string, handles []string) string {
	for _, r := range reservedHandles {
		if alias == r || strings.HasPrefix(alias, r+"-") {
			return r
		}
	}
	best := ""
	for _, h := range handles {
		if h != "" && len(h) > len(best) && (alias == h || strings.HasPrefix(alias, h+"-")) {
			best = h
		}
	}
	return best
}

// Ask states, RoomMessageRecord.Ask: a seat's message that mentions OwnerMention
// is open until it is answered, by a later message from the owner that mentions
// the asking seat ("@handle"), or dismissed (RoomOwnerDismiss). An owner message
// that does not mention the asker answers nothing.
//
// A room with a lead (contract 1.7, RoomSummary.Lead; the lead changes only by
// the owner: approving a create request makes the seat that asked the lead,
// RoomOwnerSetLead sets or clears it, and a lead that leaves the room, is
// removed or is deleted is no longer the lead). Its asks follow these rules:
//  1. Where it goes. A seat's message that mentions OwnerMention is an ask to
//     the lead (AskTo the lead's handle), except: the lead's own; one the seat
//     posts while it has a turn in the room that is not ended and that the
//     owner caused (TurnTriggerOwner, or a TriggerSeq that is a message of
//     MessageKindOwner; judged before the post ends that turn); and one posted
//     while the lead cannot answer, because its SeatInfo.State is muted,
//     unreachable or empty, it is silent as TakeSeatRequest says, the room is
//     paused, or the budget is spent and the lead has no turn queued there.
//     Those go to the owner; sending one past the lead records no PromptBudget
//     against it. While a discussion is active (rooms_discussion.go) a spent
//     budget still sends an ask to the owner. PostRoomResponse.Notes says when an ask went to the lead, and
//     when it went to the owner because the lead cannot answer.
//  2. An ask to the lead is no prompt. It starts a turn for the lead as a
//     mention would (the same rules, the same budget).
//  3. Nobody left to act. An open ask to the lead becomes the owner's (AskTo
//     empty) as soon as no turn is running in the room and no queued turn
//     there that has not lapsed was requested in the last 20 minutes
//     (RequestedAt; the limit a running turn has). A plain discussion turn
//     whose discussion ended has lapsed; until a write stores that end, a read
//     may still count it. The ask moves at once when the lead is muted or
//     stops being the lead; until then it waits. An older queued turn holds no ask: a lead
//     whose session ended leaves one that nobody starts. The change is stored
//     with the write that ends the last turn; when time alone ends the wait, a
//     read already shows the ask as the owner's. An ask that is the owner's
//     stays the owner's: only the owner's answer or dismissal ends it.
//  4. Forwards (PostRoomRequest.Forward). A forward is an ask to the owner. An
//     ask with an open forward is never a prompt itself. The two end together:
//     the owner's answer that mentions the lead or the asker ends both and gives
//     the asker a turn, and dismissing either ends both. One exception: when
//     the forward's author is deleted, the forward is dismissed and the ask it
//     forwards becomes the owner's.
//  5. Who answers. A post of the lead that mentions a seat answers that seat's
//     open asks that are with the lead now (AskTo is the lead) and have no
//     open forward. It never answers an ask that is the owner's, nor a
//     forward, and a post that is itself a forward answers nothing. Once an
//     ask is forwarded, only the owner's answer or dismissal settles it, or
//     the end of its forward. The owner may answer (by mentioning the asker)
//     or dismiss an ask that is still with the lead.
//
// Failed turns and a spent budget still wait on the owner.
const (
	AskOpen      = "open"
	AskAnswered  = "answered"
	AskDismissed = "dismissed"
)

// Prompt kinds, RoomPrompt.Kind: what waits on the owner.
const (
	// PromptAsk: an open ask to the owner (contract 1.7: not one to the lead,
	// nor one with an open forward).
	// Seq is the message, Seat who asked.
	PromptAsk = "ask"
	// PromptFailed: a turn failed and was not dismissed. TurnID is the turn.
	PromptFailed = "failed"
	// PromptBudget: a seat-started turn was refused because the budget is spent.
	PromptBudget = "budget"
)

// Request kinds and statuses, RoomRequestSummary.Kind and .Status.
// RequestKindInvite (contract 1.7): the lead asks for invites to its room
// (RequestRoomPayload.Invites).
const (
	RequestKindJoin   = "join"
	RequestKindCreate = "create"
	RequestKindInvite = "invite"

	RequestStatusPending  = "pending"
	RequestStatusApproved = "approved"
	RequestStatusDenied   = "denied"
	RequestStatusExpired  = "expired"
)

// RoomTurn is one turn of a seat in a room, the unit a wake starts. A server
// keeps one queued turn per seat and room (a second mention folds into it),
// one running turn per seat across all rooms, and never changes an ended turn.
// A turn that has been running for more than 20 minutes with no result is
// expired: a GET reports it as failed (with a reason saying so), and the next
// write that touches the room stores that. No GET writes anything.
// A queued turn whose seat has not checked in for 24 hours is cancelled, with a
// reason saying so, reported and stored the same way (contract 1.6). Checking
// in is a poll seat's own read or wait, and for a t3 seat a relay claim by its
// machine; a queued turn is never handed to a seat that has been away that
// long.
// Times are RFC 3339 UTC and empty until the event happens. Reason says why a
// turn ended without a reply (at most 160 bytes).
type RoomTurn struct {
	ID          int64  `json:"id"`
	Room        string `json:"room,omitempty"`
	Seat        string `json:"seat,omitempty"`
	Trigger     string `json:"trigger,omitempty"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	TriggerSeq  int    `json:"trigger_seq,omitempty"`
	RequestedAt string `json:"requested_at,omitempty"`
	StartedAt   string `json:"started_at,omitempty"`
	EndedAt     string `json:"ended_at,omitempty"`
}

// RoomPrompt is one thing a room waits on the owner for (RoomDetailResponse).
type RoomPrompt struct {
	Kind   string `json:"kind"`
	Seq    int    `json:"seq,omitempty"`
	Seat   string `json:"seat,omitempty"`
	TurnID int64  `json:"turn_id,omitempty"`
}

// RoomMessagesResponse is the reply to GET RouteRooms + "/<id>" +
// RoomsMessagesSuffix: the transcript of one room, for a person watching it.
//
// The route is read tier (or a human session) and takes three optional query
// parameters, all whole numbers, none of which moves a read cursor or writes
// anything:
//
//   - QueryLimit: at most this many messages, 1 to RoomMessagesMaxLimit, default
//     RoomMessagesDefaultLimit. Anything else is 400.
//   - QuerySinceSeq: the messages with a seq above it, oldest first, at most
//     the limit of them (so a client that follows a room sends the last seq it
//     has).
//   - QueryBeforeSeq: the messages with a seq below it, the newest ones up to the
//     limit, in ascending order (so a client pages back).
//
// Neither cursor: the newest messages up to the limit, in ascending order.
// QuerySinceSeq and QueryBeforeSeq together, or a value that is not a whole
// number of at least 0, are 400; an id with no room is 404. Messages are in
// ascending seq. HasMoreBefore, for a page with no cursor or with
// QueryBeforeSeq, is true when the room holds a message older than the first
// one returned; for a page with QuerySinceSeq it is always false, whatever lies
// before the cursor. LastSeq is the room's newest seq, whatever the
// page, so a client sees whether newer messages remain. Turns holds the turns
// that the returned messages refer to by TurnID, so a page can show them.
type RoomMessagesResponse struct {
	Messages      []RoomMessageRecord `json:"messages"`
	Turns         []RoomTurn          `json:"turns,omitempty"`
	HasMoreBefore bool                `json:"has_more_before,omitempty"`
	LastSeq       int                 `json:"last_seq,omitempty"`
}
