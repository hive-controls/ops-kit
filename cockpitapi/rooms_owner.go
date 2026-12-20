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
// RoomOwnerClose (already in effect) and RoomOwnerDismiss (contract 1.6), and
// RoomOwnerShowInvite and RoomOwnerRevokeInvite (contract 1.7).
// RoomOwnerSetAlias names no room and is not refused for a closed one.
//
// Contract 1.7 (capability CapabilityRoomsInvites) adds RoomOwnerInvite,
// RoomOwnerShowInvite, RoomOwnerRevokeInvite and RoomOwnerSetLead, and states
// who may approve a daemon start (rooms_invites.go): an invite action or a
// confirm_request that contains AutoStart is 403 from the admin tier.
//
// Contract 1.8 adds RoomOwnerDiscuss (capability CapabilityRoomsDiscussion) and
// RoomOwnerSetAlias (capability CapabilityRoomsAlias), and the owner's
// AllMention on RoomOwnerSend (capability CapabilityRoomsAll). A server answers
// an action of a capability it does not advertise as one it does not define
// (404), so a client sends it only to a server that advertises it.
const (
	// RoomOwnerCreate: Name (required, at most RoomMaxNameBytes), Purpose (at
	// most RoomMaxPurposeBytes), Members (seat handles, at most RoomMaxMembers),
	// Budget (0 to RoomMaxTurnBudget, default RoomDefaultTurnBudget when absent;
	// above 10 only on a server with CapabilityRoomsInvites)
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
	// RoomOwnerRemoveMember: Room, Seat. Removing the lead clears the lead
	// (contract 1.7). The seat cannot rejoin by itself; its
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
	//
	// Contract 1.8: with CapabilityRoomsAll, "@all" or "@here" in Text starts a
	// turn for every member as AllMention says (rooms_state.go). With
	// CapabilityRoomsDiscussion, while the room's discussion is active the
	// message also gives the other members discussion turns, and, sent from a
	// human session (not with the admin token), it counts as a word from the
	// owner (rooms_discussion.go). A mention of a seat's alias
	// (SeatInfo.Alias) reaches nobody, as before: only a handle is a mention
	// name. With CapabilityRoomsAlias such a mention writes one system line that
	// names the seat whose alias it is; a mention of any other name that is no
	// seat writes nothing for an owner send, as on a 1.7 server.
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
	// Contract 1.7: a room it led has no lead; the invites it asked for that
	// are pending or open are revoked; its open asks are dismissed, and with
	// them their forwards, while an ask one of its forwards passed on becomes
	// the owner's (rooms_state.go).
	RoomOwnerDeleteSeat = "delete_seat"
	// RoomOwnerSetBudget: Room, Budget (0 to RoomMaxTurnBudget; a server without
	// CapabilityRoomsInvites accepts at most 10). Also resets the turns used and
	// the budget refusal.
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
	// pending. Contract 1.7: approving a create makes the seat that asked the
	// room's lead; approving a create or an invite request opens exactly the
	// invites it lists (RoomRequestSummary.Invites); one that holds AutoStart is
	// 403 from the admin tier. The reply carries no code: the seat that asked
	// reads its codes at RouteRoomsSeatInvites, the owner with
	// RoomOwnerShowInvite.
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

	// RoomOwnerInvite (contract 1.7): Room, Invites (1 to
	// RoomMaxProposedMembers, each validated as rooms_invites.go says, with
	// MachineID required). Makes the invites open at once, with no request; 403
	// from the admin tier when one has AutoStart. The reply's Invites are the
	// new invites with their codes.
	RoomOwnerInvite = "invite"
	// RoomOwnerShowInvite (contract 1.7): Invite (an invite id). The reply's
	// Invites hold that invite, with its code while it is open. 404 for an id
	// the server does not hold.
	RoomOwnerShowInvite = "show_invite"
	// RoomOwnerRevokeInvite (contract 1.7): Invite. A pending or open invite
	// becomes revoked: its code no longer works and its handle is free. One
	// already revoked is in effect (2xx); an accepted or expired one is 409.
	RoomOwnerRevokeInvite = "revoke_invite"
	// RoomOwnerSetLead (contract 1.7): Room, Seat. Seat, a member of the room,
	// becomes its lead; no Seat clears the lead, and the owner leads. A seat
	// that does not exist is 404, one that is not a member 409.
	RoomOwnerSetLead = "set_lead"

	// RoomOwnerDiscuss (contract 1.8, CapabilityRoomsDiscussion): Room, Minutes.
	// Starts, extends or (Minutes 0) ends the room's discussion, with the checks
	// in the order rooms_discussion.go gives (tier, the room 400 and 404,
	// Minutes 400, closed 409, admin
	// tier 403 for Minutes above 0, paused 409); only a signed-in person starts
	// or extends one.
	RoomOwnerDiscuss = "discuss"
	// RoomOwnerSetAlias (contract 1.8, CapabilityRoomsAlias): Seat, Alias. Sets
	// the seat's alias, the name others see next to its handle (SeatInfo.Alias);
	// an empty or absent Alias clears it. The handle never changes. A server
	// checks in this order and answers the first that fails:
	//  1. The tier, as for every owner action (read and machine tier 403).
	//  2. Seat is required (400) and must exist (404).
	//  3. An Alias that is the seat's current one (both empty included) is in
	//     effect: 2xx, no line, and it is not judged again, so a handle made
	//     after the alias was set does not undo it.
	//  4. An empty Alias clears the alias.
	//  5. A non-empty Alias follows the alias rules of TakeSeatRequest: the
	//     handle rule (400), AliasPassesFor (400 when it passes for a reserved
	//     name, 409 when it passes for the handle of another seat or of an
	//     invite that has not ended), and 409 when it is another seat's alias.
	//
	// A change (a new alias or a cleared one) writes one system line in each
	// room the seat is a member of now (it has not left and was not removed)
	// that is not closed, and publishes a
	// StreamEventRooms wake for each of them; the reply's Room is empty.
	RoomOwnerSetAlias = "set_alias"
)

// RoomOwnerRequest is the body of POST RouteRoomsOwner + "/<action>". One body
// serves every action; the fields an action uses are listed on its RoomOwner*
// constant, and a field an action does not use is ignored. Fields are declared
// in sorted JSON-key order, as for every request.
//
// Alias and Minutes are contract 1.8 (RoomOwnerSetAlias, RoomOwnerDiscuss).
type RoomOwnerRequest struct {
	Alias   string       `json:"alias,omitempty"`
	Budget  *int         `json:"budget,omitempty"`
	ID      string       `json:"id,omitempty"`
	Invite  string       `json:"invite,omitempty"`
	Invites []InviteSpec `json:"invites,omitempty"`
	Listed  bool         `json:"listed,omitempty"`
	Members []string     `json:"members,omitempty"`
	Minutes *int         `json:"minutes,omitempty"`
	Name    string       `json:"name,omitempty"`
	On      *bool        `json:"on,omitempty"`
	Purpose string       `json:"purpose,omitempty"`
	Reason  string       `json:"reason,omitempty"`
	Request string       `json:"request,omitempty"`
	Room    string       `json:"room,omitempty"`
	Seat    string       `json:"seat,omitempty"`
	Seq     int          `json:"seq,omitempty"`
	Text    string       `json:"text,omitempty"`
	TurnID  int64        `json:"turn_id,omitempty"`
}

// RoomOwnerResponse is the reply to an owner action. Every field is optional:
// Room is the room the action made or acted on, Seq the message RoomOwnerSend
// stored (the original one when Duplicate), TurnID the turn RoomOwnerForceTurn
// queued, Request the request a confirm or deny decided, Invites the invites an
// invite or show_invite action returns (contract 1.7), with their codes.
type RoomOwnerResponse struct {
	Room      string              `json:"room,omitempty"`
	Seq       int                 `json:"seq,omitempty"`
	Duplicate bool                `json:"duplicate,omitempty"`
	TurnID    int64               `json:"turn_id,omitempty"`
	Request   *RoomRequestSummary `json:"request,omitempty"`
	Invites   []RoomInvite        `json:"invites,omitempty"`
}
