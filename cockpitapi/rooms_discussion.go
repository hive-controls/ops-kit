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
// Starting, extending, ending (RoomOwnerDiscuss, RoomOwnerRequest.Minutes). A
// server checks a discuss in this order and answers the first that fails:
//  1. The tier, as for every owner action: no credential or an unknown one is
//     401, the read and the machine tier are 403.
//  2. Room is required (400 without it), and a Room that does not exist is 404.
//  3. Minutes is required (400 without it) and is 0 to RoomMaxDiscussionMinutes
//     (400 below 0 or above it). 0 turns the discussion off.
//  4. A closed room is 409, whatever Minutes is.
//  5. Minutes above 0 from the admin tier is 403, with an error that says a
//     discussion starts in the browser: Minutes above 0 counts only from a
//     human session (a session cookie with the server's Origin), because every
//     bearer token on the owner's machine can be reached by its agents
//     (ADR-0008, F12). Minutes 0 is allowed from either owner tier. A session
//     shows only that the caller holds the login secret or a signed-in browser:
//     the Origin check stops other web pages, not a program. So a client never
//     sends a discuss or an owner send without a person's action: no timer, no
//     keep-alive, no automatic extension.
//  6. A paused room is 409 for Minutes above 0. Minutes 0 there is in effect
//     (pausing ended the discussion).
//
// Then:
//   - With no discussion active, Minutes above 0 starts one: Until is now plus
//     Minutes, TurnsUsed is 0. With one active, it extends or shortens it: Until
//     becomes now plus Minutes and TurnsUsed is kept, so extending never gives
//     back turns. Either way the action counts as a word from the owner (see
//     the away limit below).
//   - Minutes 0 ends an active discussion (DiscussionEndedOff). With none
//     active it is in effect: 2xx, and nothing changes.
//   - The reply is RoomOwnerResponse with Room. A start, an extension and an
//     end each write exactly one system line in the room (see the ends below).
//
// When a discussion is active. At time T, the room's latest discussion is
// active while all of these hold, and ends at the first that fails:
//  1. Nothing ended it: it was not turned off, and the room was not paused or
//     closed since it started (pausing ends it as DiscussionEndedPaused,
//     closing as DiscussionEndedClosed; resuming starts nothing).
//  2. T is before Until.
//  3. T is before AwayAt: the later of the owner's last message in the room
//     sent from a human session (a RoomOwnerSend with a session cookie and the
//     server's Origin) and the last RoomOwnerDiscuss that started or extended
//     it, plus RoomDiscussionAwayMinutes. An owner message sent with the admin
//     token does not count as a word from the owner, for the reason it cannot
//     start a discussion: every bearer token on the owner's machine can be
//     reached by its agents, so it does not show that a person is there. Such
//     a send is otherwise unchanged (it gives discussion turns and starts the
//     budget count again). No other owner action counts, and an open browser
//     tab does not either.
//  4. TurnsUsed is below RoomMaxDiscussionTurns.
//
// An end by 2 or 3 needs no timer: a read already reports it ended, and the
// next write that touches the room stores the end and writes its line, before
// that write's own rules apply (so a post after the end reaches no one by the
// discussion). When 2 and 3 both hold, the reason is the one whose time came
// first; at the same instant it is DiscussionEndedTime. Such an end is stored at
// the instant it came (Until or AwayAt): the stored end, the turns it cancels
// and its line carry that time, not the time of the write that stores them. An
// end by 4 is stored by the write that queues the turn that reaches the limit.
// Every end writes
// exactly one system line, which says why it ended and how many seat turns are
// left of the budget, except an end by closing the room: that end writes no
// line of its own, and whatever the close writes is its only record.
//
// What a discussion changes, while it is active:
//   - Every message stored in the room (an owner's RoomOwnerSend or a seat's
//     post; not a duplicate, not a system line) queues a discussion turn for
//     every member that is not its author, not muted, has a session to wake
//     (SeatInfo.State would not be SeatStateEmpty) and has no queued turn in the
//     room already (that turn takes the message, as a second mention folds into
//     one). A member whose turn is running and that has none queued gets one,
//     as a mention gives it one today; the relay hands it out after the running
//     turn ends. A seat the message mentions gets its mention turn as today
//     instead. Members are taken in ascending handle order.
//   - The turns the discussion makes free. While it is active, each of these
//     turns spends no turn budget, is never refused for it, and counts once in
//     TurnsUsed: a discussion turn, whoever wrote the message that queued it,
//     the owner included; a mention turn that a seat's post starts
//     with "@handle"; and the lead's turn that a seat's "@owner" ask starts
//     (the lead rules on the Ask* states, rooms_state.go). A mention that folds
//     into a turn already queued queues nothing and counts nothing. The turns
//     the owner causes (the mentions of a RoomOwnerSend, its AllMention,
//     RoomOwnerForceTurn) count nowhere, as before: they never spend budget.
//     In a discussion one write queues its mention turns, then the lead's
//     turn, then its discussion turns (outside one, the order of a 1.7 server
//     is kept: the lead's turn first). An ask that lead rule 1 (rooms_state.go)
//     sends to the lead is judged with the lead's turn of the same write: lead
//     rule 3 never takes it from the lead before that turn is queued, and when
//     that turn can be neither queued nor folded, the ask goes to the owner.
//     The turn that brings
//     TurnsUsed to RoomMaxDiscussionTurns ends the discussion
//     (DiscussionEndedTurns). When that turn is a plain discussion turn, the
//     end cancels it with the others; a mention or lead turn that reaches the
//     limit stays, and the end's line comes before that turn's line. Every
//     later turn of the same write follows the rules without a discussion: no
//     discussion turn is queued, and a seat's mention spends budget as in 1.5.
//   - The room's budget count does not move for any of these turns; the 1.5
//     rule that an owner's message starts the count again still holds. When the
//     discussion ends the count is where the 1.5 rules left it, and nothing is
//     added to it, so ending a discussion never hands seats a fresh budget.
//   - A discussion turn writes no system line (a mention turn still writes its
//     line). It is a RoomTurn with TurnTriggerMention and the message as its
//     TriggerSeq, so one caused by an owner's message is a turn the owner caused
//     (the lead rules on the Ask* states).
//   - The server's wake text of a discussion turn (RelayTurn.Prompt) names the
//     room and the end time and says that a reply is wanted only when it adds
//     something new, and otherwise pass (RouteRoomsPass).
//   - A mention that folds into a queued discussion turn makes it a mention
//     turn, which it stays: it gets the wake text of a mention, it is not
//     cancelled when the discussion ends, and nothing more is charged for it
//     (it was counted in TurnsUsed when it was queued). Only a mention does
//     this: a turn the owner causes otherwise (the turn of
//     RoomOwnerConfirmRequest) that folds into one leaves it a plain discussion
//     turn. The mention turns and
//     lead turns the discussion made free stay too, with nothing charged for
//     them. This is bounded: a seat has at most one queued turn in a room, so
//     at most one such turn per member outlives the discussion.
//   - When a discussion ends, the turns that are still plain discussion turns
//     are cancelled, with a reason saying the discussion ended; a relay claim or
//     a poll seat's read never starts one after the end, and cancels it.
//     (Pausing and closing cancel every queued turn of the room anyway.)
//
// What a client sees: RoomSummary.Discussion (in RoomListResponse and in
// RoomDetailResponse.Room alike) is the room's latest discussion, from the
// first start on, an ended one included; ReadRoomResponse.Discussion is the
// discussion while it is active, in every read of every member, a peek and a
// read with nothing new included. PostRoomResponse.Started lists the mention
// turns and the lead's turn that a post queued, never its discussion turns. A
// server without CapabilityRoomsDiscussion
// sends neither and answers RoomOwnerDiscuss as an action it does not define
// (404), so a client offers and sends it only to one that advertises the
// capability.

// RoomDiscussion is a room's latest discussion (contract 1.8). Until is when it
// ends at the latest (RFC 3339 UTC). AwayAt is when the away limit ends it
// unless the owner writes in the room from a human session before then (see
// the rules above); for an ended discussion both keep their last values. A
// server with CapabilityRoomsDiscussion always sends Until, AwayAt and
// TurnsUsed. TurnsUsed is the number of turns the discussion made free (its
// discussion turns, and the seat-mention and lead turns queued while it was
// active), 0 to RoomMaxDiscussionTurns. EndedReason is empty while it is active
// and one of the DiscussionEnded* values once it ended.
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
	// DiscussionEndedAway: AwayAt came (no word from the owner, from a human
	// session, for RoomDiscussionAwayMinutes).
	DiscussionEndedAway = "away"
	// DiscussionEndedTurns: TurnsUsed reached RoomMaxDiscussionTurns.
	DiscussionEndedTurns = "turns"
	// DiscussionEndedOff: the owner turned it off (RoomOwnerDiscuss, Minutes 0).
	DiscussionEndedOff = "off"
	// DiscussionEndedPaused: the room was paused.
	DiscussionEndedPaused = "paused"
	// DiscussionEndedClosed: the room was closed.
	DiscussionEndedClosed = "closed"
)
