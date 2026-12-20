package cockpitapi

// Timed discussions (contract 1.8, capability CapabilityRoomsDiscussion).
//
// A discussion is a stretch of time in one room in which every message reaches
// every seat: each message gives every other member a turn, and those turns
// spend no turn budget. The turn budget is the control that keeps agents from
// talking among themselves unwatched, so a discussion is allowed only while the
// owner is present: a person starts it, and it ends by itself when the owner
// goes quiet.
//
// Starting, extending, ending (RoomOwnerDiscuss, RoomOwnerRequest.Minutes):
//   - Minutes is required (400 without it) and is 0 to RoomMaxDiscussionMinutes
//     (400 otherwise). 0 turns the discussion off.
//   - Minutes above 0 counts only from a human session (a session cookie with
//     the server's Origin). From the admin tier it is 403, with an error that
//     says a discussion starts in the browser, because every bearer token on
//     the owner's machine can be reached by its agents (ADR-0008, F12). Minutes
//     0 is allowed from either owner tier.
//   - A closed room is 409, whatever Minutes is. A paused room is 409 for
//     Minutes above 0; Minutes 0 there is in effect (no discussion is on).
//   - With no discussion active, Minutes above 0 starts one: Until is now plus
//     Minutes, TurnsUsed is 0. With one active, it extends or shortens it: Until
//     becomes now plus Minutes and TurnsUsed is kept, so extending never gives
//     back turns. Either way the action counts as a word from the owner (see
//     the away limit below).
//   - Minutes 0 ends an active discussion (DiscussionEndedOff). With none
//     active it is in effect: 2xx, and nothing changes.
//   - The reply is RoomOwnerResponse with Room. A start, an extension and an
//     end each write one system line in the room.
//
// When a discussion is active. At time T, the room's latest discussion is
// active while all of these hold, and ends at the first that fails:
//  1. Nothing ended it: it was not turned off, and the room was not paused or
//     closed since it started (pausing ends it as DiscussionEndedPaused,
//     closing as DiscussionEndedClosed; resuming starts nothing).
//  2. T is before Until.
//  3. T is before AwayAt: the later of the owner's last message in the room
//     (a RoomOwnerSend, MessageKindOwner) and the last RoomOwnerDiscuss that
//     started or extended it, plus RoomDiscussionAwayMinutes. No other owner
//     action counts, and an open browser tab does not either.
//  4. Fewer than RoomMaxDiscussionTurns discussion turns were queued in it.
//
// An end by 2 or 3 needs no timer: a read already reports it ended, and the
// next write that touches the room stores the end and writes its line, before
// that write's own rules apply (so a post after the end reaches no one by the
// discussion). When 2 and 3 both hold, the reason is the one whose time came
// first; at the same instant it is DiscussionEndedTime. An end by 4 is stored by
// the write that queues the last turn. Every end writes exactly one system line,
// which says why it ended and how many seat turns are left of the budget.
//
// What a discussion changes, while it is active:
//   - Every message stored in the room (an owner's RoomOwnerSend or a seat's
//     post; not a duplicate, not a system line) queues a discussion turn for
//     every member that is not its author, not muted, has a session to wake
//     (SeatInfo.State would not be SeatStateEmpty) and has no queued turn in the
//     room already (that turn takes the message, as a second mention folds into
//     one). A seat the message mentions gets its mention turn as today instead.
//     Members are taken in ascending handle order; when the turns would pass
//     RoomMaxDiscussionTurns, the rest get none and the discussion ends.
//   - A discussion turn spends no turn budget and is never refused for it, and
//     neither is a turn a seat's mention starts while the discussion is active.
//     The turn budget and its count do not move; the 1.5 rule that an owner's
//     message starts the count again still holds. When the discussion ends the
//     budget is what it was, so ending it never hands seats a fresh budget.
//   - A discussion turn writes no system line (a mention turn still writes its
//     line). It is a RoomTurn with TurnTriggerMention and the message as its
//     TriggerSeq, so one caused by an owner's message is a turn the owner caused
//     (the lead rules on the Ask* states). A mention that folds into a queued
//     discussion turn makes it a mention turn, which it stays.
//   - The server's wake text of a discussion turn (RelayTurn.Prompt) names the
//     room and the end time and says that a reply is wanted only when it adds
//     something new, and otherwise pass (RouteRoomsPass).
//   - When a discussion ends, its discussion turns that are still queued are
//     cancelled, with a reason saying the discussion ended; a relay claim or a
//     poll seat's read never starts one after the end, and cancels it.
//
// What a client sees: RoomSummary.Discussion (also in RoomDetailResponse.Room)
// is the room's latest discussion, from the first start on, an ended one
// included; ReadRoomResponse.Discussion is the discussion while it is active, in
// every read of every member, a peek and a read with nothing new included.
// A server without CapabilityRoomsDiscussion sends neither and answers
// RoomOwnerDiscuss as an action it does not define (404), so a client offers
// and sends it only to one that advertises the capability.

// RoomDiscussion is a room's latest discussion (contract 1.8). Until is when it
// ends at the latest (RFC 3339 UTC). AwayAt is when the away limit ends it
// unless the owner writes in the room before then (see the rules above); for an
// ended discussion both keep their last values. TurnsUsed is the number of
// discussion turns it has queued, 0 to RoomMaxDiscussionTurns. EndedReason is
// empty while it is active and one of the DiscussionEnded* values once it
// ended.
type RoomDiscussion struct {
	Until       string `json:"until"`
	AwayAt      string `json:"away_at,omitempty"`
	TurnsUsed   int    `json:"turns_used"`
	EndedReason string `json:"ended_reason,omitempty"`
}

// Why a discussion ended, RoomDiscussion.EndedReason.
const (
	// DiscussionEndedTime: Until came.
	DiscussionEndedTime = "time"
	// DiscussionEndedAway: AwayAt came (no word from the owner for
	// RoomDiscussionAwayMinutes).
	DiscussionEndedAway = "away"
	// DiscussionEndedTurns: it queued RoomMaxDiscussionTurns discussion turns.
	DiscussionEndedTurns = "turns"
	// DiscussionEndedOff: the owner turned it off (RoomOwnerDiscuss, Minutes 0).
	DiscussionEndedOff = "off"
	// DiscussionEndedPaused: the room was paused.
	DiscussionEndedPaused = "paused"
	// DiscussionEndedClosed: the room was closed.
	DiscussionEndedClosed = "closed"
)
