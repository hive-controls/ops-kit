package cockpitapi

// SeatIdentity identifies a seat by repo, machine and runtime.
type SeatIdentity struct {
	Repo      string `json:"repo"`
	MachineID string `json:"machine_id"`
	Runtime   string `json:"runtime"`
	Lane      string `json:"lane,omitempty"`
}

// RoomTarget identifies either an explicit seat handle or a session identity.
// It is embedded in most room requests.
type RoomTarget struct {
	Room      string        `json:"room,omitempty"`
	Seat      string        `json:"seat,omitempty"`
	Identity  *SeatIdentity `json:"identity,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
}

// WatcherInfo carries poll-watcher status hints.
type WatcherInfo struct {
	PollState string   `json:"poll_state,omitempty"`
	Waiting   []string `json:"waiting,omitempty"`
}

// TakeSeatRequest registers or refreshes a seat via POST RouteRoomsSeatsTake.
//
// A seat belongs to one session, not to a repository. The session key is
// WakeAddress (the T3 thread id) when WakeKind is WakeKindT3 and SessionID when
// it is WakeKindPoll; the server keeps at most one seat per MachineID and
// session key. The same key takes the same seat back (the reply's Created is
// false). Another key gets a new seat whose handle is free: when the caller
// names none and the server's default for the repo is held by another session,
// the reply's Renamed carries that default. A handle the caller names is given
// when it is free, or when its holder is on the same machine and silent (no
// contact for 24 hours and no queued or running turn); a handle whose holder is
// live is 409, and so is a handle an invite holds (contract 1.7, see
// rooms_invites.go). Lane is a plain attribute of the seat; Repo and Runtime
// are kept for display. Alias is the name others see next to the handle
// (SeatInfo.Alias). A default handle the server makes is never a reserved
// handle, nor one an invite holds. A MachineID that is not the one the machine
// token is bound to is 403, as on every machine-tier write.
//
// The handle rule (contract 1.8 states what earlier servers already did): a
// Handle or a non-empty Alias is 2 to 40 bytes of a-z, 0-9 and "-", starting
// with a letter or a digit, and is not a reserved handle (ReservedHandle);
// otherwise 400. A non-empty Alias that another seat holds as its handle or
// its alias, or that an invite that has not ended holds as its handle, is 409,
// and so is a Handle that another seat holds as its alias (the other rules of
// a Handle are above).
//
// A take by the session that already holds a seat (contract 1.8 states what
// earlier servers already did) keeps the seat's handle: a Handle it names is
// ignored, so a seat is never renamed this way. It updates the seat's Alias
// when the request carries a non-empty one that differs, with the same checks
// as a new alias (the handle rule above); an empty Alias keeps the current
// one, so a seat cannot clear its own alias (the owner can, RoomOwnerSetAlias).
// A take of a silent seat's handle by another session (see above) sets the
// alias the request carries, and an empty Alias clears it. On a server with
// CapabilityRoomsAlias every alias a take sets, on a new take, on a take of a
// silent seat's handle and on a re-take, also follows AliasPassesFor
// (rooms_state.go: 400 or 409), and a change writes the same system line as
// RoomOwnerSetAlias, in the same rooms. An Alias that is the seat's current one
// is not judged again. Only the handle is a mention name: "@" + an alias
// reaches nobody.
type TakeSeatRequest struct {
	Repo        string `json:"repo"`
	MachineID   string `json:"machine_id"`
	Runtime     string `json:"runtime"`
	SessionID   string `json:"session_id,omitempty"`
	WakeKind    string `json:"wake_kind,omitempty"`
	WakeAddress string `json:"wake_address,omitempty"`
	Handle      string `json:"handle,omitempty"`
	Alias       string `json:"alias,omitempty"`
	Lane        string `json:"lane,omitempty"`
}

// SeatInfo describes a registered room seat. State, StateDetail, Doing,
// DoingAt, BusyUntil and WakeKind (contract 1.5) are filled only in the members
// of RoomDetailResponse; everywhere else they are absent. They are
// derived, never stored as such: a server computes them when it answers.
//
// State is one of the SeatState* values, the first that holds: muted, working
// (the seat has a RUNNING turn in this room), waking (the seat has a QUEUED turn
// in this room that waits for its daemon or session to pick it up),
// unreachable (the seat's latest turn failed and was not dismissed), empty (the
// seat has no session to wake) or idle. A queued turn is therefore never
// "working"; it is "waking" until it starts. (The room's own state is different:
// RoomStateWorking holds while any turn is queued or running.)
// StateDetail refines waking: SeatDetailDaemonSilent when the seat's machine
// has not claimed in the last 45 seconds, SeatDetailNotChecking for a poll seat
// that has not read or waited in that time. Doing is the seat's latest "doing"
// in this room, DoingAt when it said so (RFC 3339 UTC). BusyUntil is set while
// the seat is marked busy.
type SeatInfo struct {
	Handle      string `json:"handle"`
	Alias       string `json:"alias,omitempty"`
	Model       string `json:"model,omitempty"`
	Repo        string `json:"repo,omitempty"`
	MachineID   string `json:"machine_id,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	Lane        string `json:"lane,omitempty"`
	State       string `json:"state,omitempty"`
	StateDetail string `json:"state_detail,omitempty"`
	Doing       string `json:"doing,omitempty"`
	DoingAt     string `json:"doing_at,omitempty"`
	BusyUntil   string `json:"busy_until,omitempty"`
	WakeKind    string `json:"wake_kind,omitempty"`
}

// TakeSeatResponse is the reply to POST RouteRoomsSeatsTake. Created is a
// pointer so that absent (the server did not say) differs from false: true for
// a new seat, false for the seat the session already held. Renamed is the
// default handle the server could not give (see TakeSeatRequest); the kit shows
// it as "renamed_from".
type TakeSeatResponse struct {
	Seat    SeatInfo `json:"seat"`
	Created *bool    `json:"created,omitempty"`
	Renamed string   `json:"renamed,omitempty"`
}

// RoomSummary describes one room in GET RouteRooms or RouteRoomsListed. State
// is the room's derived state, one of the RoomState* values (closed, paused,
// waiting, working or quiet, in that precedence); Status is the stored
// lifecycle, one of RoomStatusOpen, RoomStatusPaused and RoomStatusClosed. A
// contract 1.5 server always sends both. A client reads State, and falls back
// to Status only for a server older than 1.5, which may have sent one of them.
//
// Lead (contract 1.7) is the handle of the room's lead, empty when the owner
// leads (see the lead rules on the Ask* states, rooms_state.go).
//
// Discussion (contract 1.8, CapabilityRoomsDiscussion) is the room's latest
// discussion (rooms_discussion.go), an ended one included; absent when the room
// never had one. Every RoomSummary carries it: the items of RoomListResponse
// and the Room of RoomDetailResponse alike.
type RoomSummary struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Purpose       string          `json:"purpose,omitempty"`
	State         string          `json:"state,omitempty"`
	Status        string          `json:"status,omitempty"`
	WaitingReason string          `json:"waiting_reason,omitempty"`
	MemberCount   int             `json:"member_count,omitempty"`
	Members       []SeatInfo      `json:"members,omitempty"`
	Lead          string          `json:"lead,omitempty"`
	Discussion    *RoomDiscussion `json:"discussion,omitempty"`
}

// RoomListResponse is the reply to GET RouteRooms and RouteRoomsListed.
type RoomListResponse struct {
	Rooms []RoomSummary `json:"rooms"`
}

// ReadRoomRequest queries unread or peeked messages in one room. SinceSeq is a
// pointer so that absent differs from 0: a non-nil pointer is always sent,
// including zero and negative values.
//
// A read with neither SinceSeq nor Headers is the seat's own read: it returns
// the room's brief and the seat's unread messages (at most RoomReadMaxUnread of
// the newest, with the number left out in the reply's Skipped), and moves that
// seat's read cursor in that room to the last message returned. It is the only
// request in this contract that moves a read cursor. A read with SinceSeq or
// Headers is a peek: it moves nothing. A server also never moves a cursor for a
// GET, nor for a read of a seat the caller's token is not bound to (403).
type ReadRoomRequest struct {
	RoomTarget
	SinceSeq *int `json:"since_seq,omitempty"`
	Headers  bool `json:"headers,omitempty"`
}

// RoomPinLine mirrors a pinned decision or ask in a room.
type RoomPinLine struct {
	ID     int64  `json:"id"`
	Author string `json:"author,omitempty"`
	Seq    int    `json:"seq,omitempty"`
	Text   string `json:"text"`
	At     string `json:"at,omitempty"`
}

// RoomMessageRecord is one structured room message. Messages are immutable:
// a server never rewrites one (a turn's progress is a RoomTurn, joined by
// TurnID). Seq starts at 1 in each room, rises by one for each message and is
// never reused.
//
// Kind (contract 1.5) is who wrote it: MessageKindOwner (a person using the
// Cockpit), MessageKindSeat or MessageKindSystem (a turn line). Author is the
// seat handle or, for the owner, OwnerMention. Model is the writer's model when
// known. Mentions are the handles the message addressed, OwnerMention among
// them for a seat's ask to the owner. Ask is the state of such an ask, one of
// the Ask* values (see there), empty for a message that is not one. TurnID joins a message
// to the turn that started or answered it. Up and Down count its reactions.
//
// AskTo and Forward (contract 1.7): AskTo is the lead's handle when the ask
// went to the room's lead, empty when it went to the owner; Forward is the seq
// of the ask that a lead's ask passes on (PostRoomRequest.Forward).
type RoomMessageRecord struct {
	Seq      int      `json:"seq"`
	Author   string   `json:"author,omitempty"`
	Doing    string   `json:"doing,omitempty"`
	Body     string   `json:"body,omitempty"`
	Text     string   `json:"text,omitempty"`
	At       string   `json:"at,omitempty"`
	Kind     string   `json:"kind,omitempty"`
	Model    string   `json:"model,omitempty"`
	Mentions []string `json:"mentions,omitempty"`
	Ask      string   `json:"ask,omitempty"`
	TurnID   int64    `json:"turn_id,omitempty"`
	Up       int      `json:"up,omitempty"`
	Down     int      `json:"down,omitempty"`
	AskTo    string   `json:"ask_to,omitempty"`
	Forward  int      `json:"forward,omitempty"`
}

// RoomBrief is a room's stored briefing object. Author is the seat that wrote
// it, Seq the room's last message at that time, and MessagesSince how many
// messages came after it (contract 1.5). A closed room keeps its latest brief.
type RoomBrief struct {
	Summary       string `json:"summary,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	Author        string `json:"author,omitempty"`
	Seq           int    `json:"seq,omitempty"`
	MessagesSince int    `json:"messages_since,omitempty"`
}

// RoomDetailResponse is the reply to GET RouteRooms + "/<id>".
//
// From contract 1.5 it also carries what a person watching the room needs:
// the members with their derived state (see SeatInfo), TurnBudget (0 to
// RoomMaxTurnBudget seat-started turns allowed since the owner last spoke) and
// TurnsUsed, LastSeq (the seq of the newest message, 0 for none), Turns (every
// turn that is not ended, and the RoomRecentTurns most recently ended) and
// Prompts (what waits on the owner). The pointers are absent only on a server
// that does not know the field; 0 is a value. This GET never moves a read
// cursor or writes anything.
//
// Invites (contract 1.7) are the room's invites that are pending or open,
// never with their Code.
type RoomDetailResponse struct {
	Room       RoomSummary  `json:"room"`
	Brief      *RoomBrief   `json:"brief,omitempty"`
	Members    []SeatInfo   `json:"members,omitempty"`
	TurnBudget *int         `json:"turn_budget,omitempty"`
	TurnsUsed  *int         `json:"turns_used,omitempty"`
	LastSeq    int          `json:"last_seq,omitempty"`
	Turns      []RoomTurn   `json:"turns,omitempty"`
	Prompts    []RoomPrompt `json:"prompts,omitempty"`
	Invites    []RoomInvite `json:"invites,omitempty"`
}

// ReadRoomResponse is the reply to POST RouteRoomsRead. A contract 1.5 server
// sends structured Messages and Brief and no Text; a client formats them. Text
// is what an earlier server sent. Skipped is the number of unread messages left
// out because there were more than RoomReadMaxUnread.
//
// A poll seat's own read starts its queued turn in the room, or ends it as
// skipped when nothing is unread from others, unless the owner forced it
// (contract 1.6). TurnTrigger (contract 1.6, optional) is the trigger of the
// turn this read started; TurnTriggerOwner tells the seat that the owner asked
// it to act now, even when nothing is new. Absent when the read started no turn.
//
// Asks (contract 1.7, optional) are the open asks to the reading seat as the
// room's lead that have no open forward (the lead cannot act on those),
// oldest first, at most 20, in every read while they are open,
// whether or not their message is in Messages: ID and Seq are the message's
// seq, Author the asker, At its time, Text at most its first 200 bytes, cut on
// a rune boundary. Absent for any other seat and when there are none. Lead
// (contract 1.7, optional) is the handle of the room's lead in every read of
// every member, a peek and a read with nothing new included; absent when no
// seat leads.
//
// Discussion (contract 1.8, optional, CapabilityRoomsDiscussion) is the room's
// discussion while it is active, in every read of every member, a peek and a
// read with nothing new included; absent when none is active.
type ReadRoomResponse struct {
	Text     string              `json:"text,omitempty"`
	Messages []RoomMessageRecord `json:"messages,omitempty"`
	Pins     []RoomPinLine       `json:"pins,omitempty"`
	Watcher  *WatcherInfo        `json:"watcher,omitempty"`
	Brief    *RoomBrief          `json:"brief,omitempty"`
	Skipped  int                 `json:"skipped,omitempty"`
	// TurnTrigger: see the type comment.
	TurnTrigger string          `json:"turn_trigger,omitempty"`
	Asks        []RoomPinLine   `json:"asks,omitempty"`
	Lead        string          `json:"lead,omitempty"`
	Discussion  *RoomDiscussion `json:"discussion,omitempty"`
}

// PostRoomRequest posts a room message; ID makes the post idempotent. ID, Text
// and Doing are always sent, so an unset Doing is sent as "doing":"".
//
// Idempotency: a post whose ID the room already holds, with the same Text and
// Doing from the same seat, stores nothing and answers 2xx with the original
// seq and Duplicate true; it starts no turn and spends no budget. The same ID
// with other content is 409. The client retries a post once with the same ID
// when it did not get an answer, so a server must treat the retry as above.
// Text is at most RoomMaxTextBytes and Doing RoomMaxDoingBytes (413 beyond, and
// nothing stored); a seat that is muted, removed or not a member is 403, and a
// closed room is 409.
//
// Forward (contract 1.7, optional) is the seq of an open ask to the lead that
// the lead passes on to the owner: the post is an ask to the owner whatever its
// text says (Ask open, AskTo empty, Forward set), with the rules of forwards on
// the Ask* states (rooms_state.go). Only the room's lead may send it: 403 for
// another seat; 409 for a seq that is not an open ask to the poster, and for
// one that has an open forward already, naming that forward. A server without
// CapabilityRoomsInvites ignores the field, so a client sends it only to one
// that advertises it.
//
// Contract 1.8: while the room's discussion is active, the post gives the other
// members discussion turns, and the turns its mentions start (its "@handle"
// and the lead's turn for its "@owner") spend no budget; every one of them
// counts in RoomDiscussion.TurnsUsed (rooms_discussion.go). With
// CapabilityRoomsAll a seat's "@all" or "@here" starts no turn and adds a note,
// and its other mentions work as before (AllMention, rooms_state.go). With
// CapabilityRoomsAlias, the note that says no seat has a mentioned name also
// names the seat whose alias it is.
type PostRoomRequest struct {
	RoomTarget
	ID      string `json:"id"`
	Text    string `json:"text"`
	Doing   string `json:"doing"`
	Forward int    `json:"forward,omitempty"`
}

// PostRoomResponse is the reply to POST RouteRoomsPost.
type PostRoomResponse struct {
	Seq       int          `json:"seq"`
	Duplicate bool         `json:"duplicate,omitempty"`
	Started   []SeatRef    `json:"started,omitempty"`
	Notes     []string     `json:"notes,omitempty"`
	Watcher   *WatcherInfo `json:"watcher,omitempty"`
}

// SeatRef names a seat triggered by a room post.
type SeatRef struct {
	Seat string `json:"seat"`
}

// RoomActionResponse is the generic reply to the room action POSTs. It is one
// struct for eight routes, and every field is optional. The client decodes all
// fields for all routes and reads only the ones marked "read" below; the other
// columns are inferred from the field names and have not been verified against
// a server.
//
//	field       routes that fill it                           read by the kit
//	status      unknown                                       no
//	busy_until  RouteRoomsBusy                                yes
//	pin         RouteRoomsPin (a pin object; shape untyped)   no
//	room        RouteRoomsRequestConfirm (the resulting room) yes
//	up, down    RouteRoomsReact (reaction counts)             yes
//	watcher     all eight                                     yes
//
// The eight routes are RouteRoomsBrief, RouteRoomsJoin, RouteRoomsLeave,
// RouteRoomsPass, RouteRoomsBusy, RouteRoomsPin, RouteRoomsRequestConfirm and
// RouteRoomsReact. Pin is untyped (any); its shape is not part of this
// contract version.
type RoomActionResponse struct {
	Status    string       `json:"status,omitempty"`
	BusyUntil string       `json:"busy_until,omitempty"`
	Pin       any          `json:"pin,omitempty"`
	Room      string       `json:"room,omitempty"`
	Up        int          `json:"up,omitempty"`
	Down      int          `json:"down,omitempty"`
	Watcher   *WatcherInfo `json:"watcher,omitempty"`
}

// RequestRoomPayload requests joining a listed room or proposing a new room.
//
// Invites (contract 1.7) are the invites the request asks for (see
// rooms_invites.go). A create request may hold them next to Members, at most
// RoomMaxProposedMembers of the two together (400 beyond); approving it makes
// the asking seat the room's lead. A request of RequestKindInvite names Room and
// holds 1 to RoomMaxProposedMembers invites (400 otherwise), and only the
// room's lead may send one (403 for another seat). A join request holds none
// (400). A server without CapabilityRoomsInvites ignores the field, so a client
// sends it only to one that advertises it.
//
// A request never changes after it is made (contract 1.7). One that repeats a
// pending request of the same seat (the same kind, and the same room, or for a
// create the same name) is a duplicate (RequestRoomResponse.Duplicate, the
// pending request unchanged) only when its invites are equal; otherwise 409,
// naming the pending request.
type RequestRoomPayload struct {
	RoomTarget
	Kind    string       `json:"kind"`
	Name    string       `json:"name,omitempty"`
	Purpose string       `json:"purpose,omitempty"`
	Members []string     `json:"members,omitempty"`
	Note    string       `json:"note,omitempty"`
	Invites []InviteSpec `json:"invites,omitempty"`
}

// RequestRoomResponse is the reply to POST RouteRoomsRequest.
type RequestRoomResponse struct {
	Request   RoomRequestSummary `json:"request"`
	Duplicate bool               `json:"duplicate,omitempty"`
	Watcher   *WatcherInfo       `json:"watcher,omitempty"`
}

// RoomRequestSummary describes one item in GET RouteRoomsRequests, and the
// request an owner action decides (RoomOwnerResponse.Request). Status is one of
// the RequestStatus* values and Kind one of RequestKindJoin and
// RequestKindCreate. Seat is the handle that asked and Note its note (at most
// RoomMaxNoteBytes), CreatedAt when it asked (RFC 3339 UTC). A pending request
// older than 24 hours reads as expired.
//
// Purpose and Members (contract 1.6) are what a create request proposes: the
// purpose of the new room and the seat handles it would hold besides the seat
// that asked, as the request sent them (RequestRoomPayload). A server sends
// them for a create request wherever the request is shown, so that the owner
// sees what they approve; a join request has neither.
//
// Invites (contract 1.7) are the invites a create or invite request asks for,
// as it sent them, with MachineID filled; a server sends them wherever the
// request is shown, never with a code. Approving the request approves exactly
// these, and denying it revokes them.
type RoomRequestSummary struct {
	ID          string       `json:"id"`
	Status      string       `json:"status"`
	Kind        string       `json:"kind"`
	Room        string       `json:"room,omitempty"`
	RoomName    string       `json:"room_name,omitempty"`
	Name        string       `json:"name,omitempty"`
	ApprovedVia string       `json:"approved_via,omitempty"`
	ResultRoom  string       `json:"result_room,omitempty"`
	Reason      string       `json:"reason,omitempty"`
	Seat        string       `json:"seat,omitempty"`
	Note        string       `json:"note,omitempty"`
	CreatedAt   string       `json:"created_at,omitempty"`
	Purpose     string       `json:"purpose,omitempty"`
	Members     []string     `json:"members,omitempty"`
	Invites     []InviteSpec `json:"invites,omitempty"`
}

// RoomRequestListResponse is the reply to GET RouteRoomsRequests.
type RoomRequestListResponse struct {
	Requests []RoomRequestSummary `json:"requests"`
}

// WaitRoomResponse is the reply to POST RouteRoomsWait: Waiting lists the ids
// of the rooms in which the seat has a turn waiting for it to read. The server
// answers at once when there is one, and otherwise holds the request until one
// appears or the wait ends, which is the request's TimeoutSeconds capped at
// RoomWaitMaxSeconds (a request that names none is held for that long at most),
// and then answers with an empty Waiting. A wait is level-triggered: a turn that
// was cancelled before the answer is not reported. The kit treats a non-empty
// Waiting, or Watcher.PollState "woken", as a wake. A seat that is not bound to
// the caller's machine is 403.
type WaitRoomResponse struct {
	Watcher *WatcherInfo `json:"watcher,omitempty"`
	Waiting []string     `json:"waiting,omitempty"`
}

// BriefRoomRequest is the body of POST RouteRoomsBrief. Room is always sent,
// even when empty; the target fields are sent only when set.
type BriefRoomRequest struct {
	Identity  *SeatIdentity `json:"identity,omitempty"`
	Room      string        `json:"room"`
	Seat      string        `json:"seat,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
	Text      string        `json:"text"`
}

// BusyRoomRequest is the body of POST RouteRoomsBusy. It never carries a room.
// Minutes is omitted unless positive; Clear is omitted unless true.
type BusyRoomRequest struct {
	Clear     bool          `json:"clear,omitempty"`
	Identity  *SeatIdentity `json:"identity,omitempty"`
	Minutes   int           `json:"minutes,omitempty"`
	Seat      string        `json:"seat,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
}

// PinRoomRequest is the body of POST RouteRoomsPin. Room is always sent. A pin
// sends Text (a non-nil pointer is sent even when it points at an empty
// string); a strike sends Strike and no Text. Seq and Strike are omitted
// unless positive.
type PinRoomRequest struct {
	Identity  *SeatIdentity `json:"identity,omitempty"`
	Room      string        `json:"room"`
	Seat      string        `json:"seat,omitempty"`
	Seq       int           `json:"seq,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
	Strike    int           `json:"strike,omitempty"`
	Text      *string       `json:"text,omitempty"`
}

// ConfirmRoomRequest is the body of POST RouteRoomsRequestConfirm. Request is
// always sent. It never carries a room.
type ConfirmRoomRequest struct {
	Identity  *SeatIdentity `json:"identity,omitempty"`
	Request   string        `json:"request"`
	Seat      string        `json:"seat,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
}

// ReactRoomRequest is the body of POST RouteRoomsReact. Reaction, Room and Seq
// are always sent; Seq is sent even when zero or negative.
type ReactRoomRequest struct {
	Identity  *SeatIdentity `json:"identity,omitempty"`
	Reaction  string        `json:"reaction"`
	Room      string        `json:"room"`
	Seat      string        `json:"seat,omitempty"`
	Seq       int           `json:"seq"`
	SessionID string        `json:"session_id,omitempty"`
}

// WaitRoomRequest is the body of POST RouteRoomsWait. TimeoutSeconds is
// omitted unless positive.
type WaitRoomRequest struct {
	Seat           string `json:"seat"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}
