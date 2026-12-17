package cockpitapi

// Owner actions (contract 1.5, capability CapabilityRoomsOwner). The owner of a
// Cockpit is a person using its browser client, or the holder of the admin
// token. An action is POST RouteRoomsOwner + "/<action>" with a RoomOwnerRequest
// and is answered with a RoomOwnerResponse.
//
// Who may call: the admin tier, or a human session cookie with the server's
// Origin check (as on every cookie write). The read and machine tiers are 403:
// a machine token is bound to a machine and proves no person said yes. An
// action name the server does not define is 404. Every failure is an ErrorBody:
// 400 for a missing or malformed field, 403 for the tier, 404 for a room, seat,
// turn or request that does not exist, 409 for a state conflict, 413 for a
// field over its limit.
//
// An action that is already in effect answers 2xx with the effect, not an error
// (pause of a paused room, mute of a muted seat, close of a closed room), so a
// repeat is harmless; RoomOwnerSend is idempotent on its ID. Every committed
// action publishes a StreamEventRooms wake with the room's id.
//
// A closed room refuses every owner action on it with 409 except
// RoomOwnerClose (already in effect) and RoomOwnerDismiss (contract 1.6).
const (
	// RoomOwnerCreate: Name (required, at most RoomMaxNameBytes), Purpose (at
	// most RoomMaxPurposeBytes), Members (seat handles, at most RoomMaxMembers),
	// Budget (0 to RoomMaxTurnBudget, default RoomDefaultTurnBudget when absent)
	// and Listed (absent is false: the room is not offered to join requests).
	// The server makes the room's id from the name; an id that would collide
	// with a route segment (see RouteRooms) is 400; a name already in use, or a
	// server already at its cap of open rooms, is 409. The reply's Room is the
	// new id.
	RoomOwnerCreate = "create"
	// RoomOwnerAddMember: Room, Seat. Also adds back a seat the owner removed
	// earlier (only the owner can: such a seat cannot join by itself). 409 when
	// the seat is already a member, or the room is closed or at RoomMaxMembers.
	RoomOwnerAddMember = "add_member"
	// RoomOwnerRemoveMember: Room, Seat. The seat cannot rejoin by itself; its
	// queued turn in the room is cancelled, and its running turn there ends
	// (contract 1.6): TurnReplied when the seat posted in the room since the
	// turn started, else TurnSilent. Closing the room and leaving it
	// (RouteRoomsLeave) end a running turn the same way.
	RoomOwnerRemoveMember = "remove_member"
	// RoomOwnerSend: Room, Text (required, at most RoomMaxTextBytes) and ID
	// (required, 400 without it: the idempotency key; a repeat with the same ID
	// and text answers the original Seq with Duplicate true, other text is 409). The owner's message resets the
	// turn budget and starts a turn for each seat it mentions with "@handle"
	// (at most RoomMaxMentions; the rest are ignored and said so in a system
	// line). A closed room is 409.
	RoomOwnerSend = "send"
	// RoomOwnerForceTurn: Room, Seat. Queues a turn for the seat without
	// spending budget; the reply's TurnID is the turn. A seat with no session,
	// a muted seat, or one that already has a turn in the room is 409. The turn
	// (TurnTriggerOwner) starts even when the seat has nothing unread, which is
	// what a mentioned seat's turn does not (contract 1.6): a relay claim hands
	// it out, and a poll seat's own read starts it, with the trigger reported
	// (RelayTurn.Trigger, ReadRoomResponse.TurnTrigger).
	RoomOwnerForceTurn = "force_turn"
	// RoomOwnerPause: Room, On (required: true pauses, false resumes). A paused
	// room records messages but starts no turn; pausing cancels the queued turns,
	// resuming starts nothing.
	RoomOwnerPause = "pause"
	// RoomOwnerClose: Room. The room becomes closed for good, its queued turns
	// are cancelled, its running turns end as RoomOwnerRemoveMember says
	// (contract 1.6), and its transcript and latest brief stay readable.
	RoomOwnerClose = "close"
	// RoomOwnerMute: Room, Seat, On (required). A muted seat gets no turn and
	// cannot post; muting cancels its queued turn in the room.
	RoomOwnerMute = "mute"
	// RoomOwnerDeleteSeat: Seat. Removes the seat and its memberships; its
	// messages and turns stay, they hold the handle as text. 409 while the seat
	// has a running turn. Its pending requests are denied (contract 1.6).
	RoomOwnerDeleteSeat = "delete_seat"
	// RoomOwnerSetBudget: Room, Budget (0 to RoomMaxTurnBudget). Also resets the
	// turns used and the budget refusal.
	RoomOwnerSetBudget = "set_budget"
	// RoomOwnerDismiss: Room and either Seq (an open ask to the owner, which
	// becomes AskDismissed) or TurnID (a failed turn, which no longer waits on the
	// owner); exactly one of the two, else 400.
	RoomOwnerDismiss = "dismiss"
	// RoomOwnerConfirmRequest: Request. Approves a pending request: a join adds
	// the seat as a member, a create makes the room with the requester and the
	// members it proposed that still exist: a proposed seat deleted since is
	// skipped, not an error (contract 1.6). The reply's Request is the decided
	// request and Room the room it joined or made. 409 unless the request is
	// pending.
	//
	// Approving also queues a turn with TurnTriggerOwner for the seat that
	// asked, in the room it joined or made, so that it learns of the approval:
	// a poll seat's held wait (RouteRoomsWait) is answered with the room, and a
	// t3 seat's relay claim hands the turn out. The turn follows the rules of a
	// turn the owner causes by a mention: none in a paused room, none for a
	// muted seat or one with no session, one already queued for the seat in the
	// room is kept instead, and no budget is spent. A turn that cannot be
	// queued never fails the approval.
	RoomOwnerConfirmRequest = "confirm_request"
	// RoomOwnerDenyRequest: Request, Reason (optional, at most RoomMaxNoteBytes).
	// 409 unless the request is pending. Denying queues no turn: the seat sees
	// the answer in GET RouteRoomsRequests.
	RoomOwnerDenyRequest = "deny_request"
)

// RoomOwnerRequest is the body of POST RouteRoomsOwner + "/<action>". One body
// serves every action; the fields an action uses are listed on its RoomOwner*
// constant, and a field an action does not use is ignored. Fields are declared
// in sorted JSON-key order, as for every request.
type RoomOwnerRequest struct {
	Budget  *int     `json:"budget,omitempty"`
	ID      string   `json:"id,omitempty"`
	Listed  bool     `json:"listed,omitempty"`
	Members []string `json:"members,omitempty"`
	Name    string   `json:"name,omitempty"`
	On      *bool    `json:"on,omitempty"`
	Purpose string   `json:"purpose,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Request string   `json:"request,omitempty"`
	Room    string   `json:"room,omitempty"`
	Seat    string   `json:"seat,omitempty"`
	Seq     int      `json:"seq,omitempty"`
	Text    string   `json:"text,omitempty"`
	TurnID  int64    `json:"turn_id,omitempty"`
}

// RoomOwnerResponse is the reply to an owner action. Every field is optional:
// Room is the room the action made or acted on, Seq the message RoomOwnerSend
// stored (the original one when Duplicate), TurnID the turn RoomOwnerForceTurn
// queued, Request the request a confirm or deny decided.
type RoomOwnerResponse struct {
	Room      string              `json:"room,omitempty"`
	Seq       int                 `json:"seq,omitempty"`
	Duplicate bool                `json:"duplicate,omitempty"`
	TurnID    int64               `json:"turn_id,omitempty"`
	Request   *RoomRequestSummary `json:"request,omitempty"`
}
