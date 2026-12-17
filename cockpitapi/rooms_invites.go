package cockpitapi

// Invites and the room lead (contract 1.7, capability CapabilityRoomsInvites;
// docs/adr/0010-room-invites-and-lead.md).
//
// An invite is a seat that does not exist yet, promised to one room. A seat asks
// for invites in a request (RequestRoomPayload.Invites), the owner makes them
// directly (RoomOwnerInvite), and one approval of a request approves exactly the
// invites it lists. An approved invite is open: it has a code, and the first
// session on the invite's machine that sends the code to RouteRoomsAccept gets
// the seat, as a member of the room. Who starts that session is not the
// server's concern, with one exception: an invite with AutoStart is started by
// the daemon of its machine (RelayStart). Without it, whoever holds the code
// may use it: the lead, through its own harness, or the owner.
//
// The code. A server returns an open invite's Code, the same each time until
// the invite is accepted, expires or is revoked, and only: to the seat that
// asked for it (RouteRoomsSeatInvites; for an invite with AutoStart, only once
// its start failed), to the owner (RoomOwnerInvite,
// RoomOwnerShowInvite), and to the daemon of the invite's machine in the start
// it hands out (RelayStart). Nowhere else: not in RoomDetailResponse, a request
// summary, a transcript, a log line or an error body. It does not keep the code
// in clear text (for example, it derives it from a key of its own and the
// invite id), and a code carries at least 50 bits that no client can guess. A
// client treats it as opaque text of at most 64 bytes and sends it back
// unchanged.
//
// Validation of an InviteSpec, wherever one is sent (a request or the invite
// owner action); each failure stores nothing of the request:
//   - Seat is required and follows the handle rule of TakeSeatRequest (400).
//     A ReservedHandle is 400. A handle held by a seat,
//     or by another invite that is pending or open, is 409; two invites of one
//     request naming the same handle are 400. An invite reserves its handle
//     from the moment it is made until it ends: TakeSeatRequest naming it is
//     409.
//   - Brief is at most RoomMaxNoteBytes (413).
//   - MachineID, Repo, Provider and Model, when present, are 1 to 128 of
//     A-Z a-z 0-9 . _ : @ + ~ - (the kit's safe-id rule, formats.SafeID), else
//     400. They are names: no invite carries a command, a path, a flag or an
//     environment, and a server stores no other field of one.
//   - MachineID is the machine the session must run on. In a seat's request it
//     defaults to the asking seat's machine; in RoomOwnerInvite it is required
//     (400).
//   - Provider and Model are allowed only with AutoStart, and only together:
//     one without the other is 400 (a harness refuses one alone, so the
//     server refuses it before anyone approves). AutoStart needs
//     Repo (400), and needs the invite's machine to allow daemon starts and to
//     list Repo: the machine's latest relay claim (RelayClaimRequest) sent
//     StartSessions true and named Repo among its Repos. Otherwise 409, with an
//     error that says which of the two is missing and names the machine (a
//     machine that never claimed does not allow starts). This is checked when
//     the invite is made; a hand-out checks it again (RelayStart).
//
// Lifetime (InviteStatus*): an invite in a request is pending; the approval of
// the request makes it open; the first accept makes it accepted. An open invite
// expires 24 hours after its approval (ExpiresAt). A pending invite ends with
// its request: revoked when the request is denied, expired when it expires.
// The owner revokes an invite with RoomOwnerRevokeInvite; closing the room
// revokes its pending and open invites, and deleting a seat those it asked for
// (a session that takes over a silent seat keeps them: it continues that
// seat). An invite that ended never opens again, and its handle is free again.
//
// Who approves: only the owner (RoomOwnerConfirmRequest); a seat never does
// (RouteRoomsRequestConfirm is 403). A confirm_request of a request that holds
// an invite with AutoStart, and an invite action with one, count only from a
// human session (a session cookie with the server's Origin); from the admin
// tier they are 403, with an error that says so, because every bearer token on
// the owner's machine can be reached by its agents (ADR-0008, F12). Every other
// owner action keeps its tiers.

// Invite statuses, RoomInvite.Status.
const (
	InvitePending  = "pending"
	InviteOpen     = "open"
	InviteAccepted = "accepted"
	InviteExpired  = "expired"
	InviteRevoked  = "revoked"
)

// Daemon start states, RoomInvite.Start, for an invite with AutoStart; empty
// for one without, and while the invite is pending. An open invite's start is
// waiting until a claim hands it out, then starting until the daemon reports
// (RouteRoomsRelayStarted): started, or failed with Reason. A server also fails
// a start itself, with a reason saying so: 20 minutes after the hand-out with
// no result (a read shows it), and at once when its daemon restarts (a claim
// with a new RelayStartedAt). A result for a start that was handed out is
// recorded if none was reported before, while the invite is open or accepted,
// also after the server failed the start itself; a server keeps whether a
// failure was reported or its own and never tells them apart by Reason. A
// failed start leaves the invite open: its code still works, from any session
// on its machine.
const (
	StartWaiting  = "waiting"
	StartStarting = "starting"
	StartStarted  = "started"
	StartFailed   = "failed"
)

// InviteSpec is one invite as a seat (RequestRoomPayload.Invites) or the owner
// (RoomOwnerRequest.Invites) proposes it, and as a request shows it to the
// owner (RoomRequestSummary.Invites). See the file comment for the rules of
// each field. Fields are in sorted JSON-key order.
type InviteSpec struct {
	AutoStart bool   `json:"auto_start,omitempty"`
	Brief     string `json:"brief,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
	Model     string `json:"model,omitempty"`
	Provider  string `json:"provider,omitempty"`
	Repo      string `json:"repo,omitempty"`
	Seat      string `json:"seat"`
}

// RoomInvite is one invite as a server shows it. ID is the server's, Status one
// of the Invite* values, AskedBy the seat that asked (empty when the owner made
// it), ExpiresAt when an open invite expires (RFC 3339 UTC). Code is present
// only where the file comment allows it. Start, Reason and ThreadID are the
// daemon start: its Start* state, why it failed, and the thread the daemon
// reported. The InviteSpec fields are those of the invite as approved; a server
// fills MachineID always.
type RoomInvite struct {
	ID        string `json:"id"`
	Room      string `json:"room,omitempty"`
	Status    string `json:"status"`
	AskedBy   string `json:"asked_by,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Code      string `json:"code,omitempty"`
	Start     string `json:"start,omitempty"`
	Reason    string `json:"reason,omitempty"`
	ThreadID  string `json:"thread_id,omitempty"`
	InviteSpec
}

// InviteListResponse is the reply to POST RouteRoomsSeatInvites: every invite
// the seat asked for that is pending or open, with Code on the open ones but,
// for one with AutoStart, only once its start failed. The
// body is a RoomTarget naming the seat (Room, when set, keeps the invites of
// that room); a seat not bound to the caller's machine is 403.
type InviteListResponse struct {
	Invites []RoomInvite `json:"invites"`
}

// AcceptInviteRequest is the body of POST RouteRoomsAccept: a session redeems
// an invite's code and takes its seat. The fields other than Code are those of
// TakeSeatRequest and mean the same; the session key is WakeAddress for
// WakeKindT3 and SessionID for WakeKindPoll. Fields are in sorted JSON-key
// order.
//
// A server checks, in this order:
//  1. MachineID is the machine the token is bound to, else 403 (as on every
//     machine-tier write).
//  2. The session that accepted this invite, and still holds its seat, sends
//     it again: 2xx with the same reply, and nothing changes (a client retries
//     a lost answer safely). Otherwise the code is used: 404 (step 3).
//  3. Code is the code of an open invite, else 404, whether the code is
//     unknown, used, expired or revoked.
//  4. The invite's MachineID is MachineID, else 403, naming the invite's
//     machine.
//  5. The session key holds no seat on this machine, else 409 with an error
//     that names the seat it holds and a hint to ask the owner or the room's
//     lead to add that seat to the room instead (RoomOwnerAddMember). This is
//     what keeps a session started with another session's identity from
//     taking a second seat.
//  6. The room has fewer than RoomMaxMembers members, else 409.
//
// Then, all at once, it makes the seat with the invite's handle, bound to the
// machine and session key, makes it a member of the room, and marks the invite
// accepted.
type AcceptInviteRequest struct {
	Code        string `json:"code"`
	MachineID   string `json:"machine_id"`
	Repo        string `json:"repo,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	WakeAddress string `json:"wake_address,omitempty"`
	WakeKind    string `json:"wake_kind,omitempty"`
}

// AcceptInviteResponse is the reply to POST RouteRoomsAccept: the new seat, the
// room it joined (with its Purpose and Lead) and the invite, accepted, without
// its Code. The invite's Brief is the task of the new seat.
type AcceptInviteResponse struct {
	Seat   SeatInfo    `json:"seat"`
	Room   RoomSummary `json:"room"`
	Invite RoomInvite  `json:"invite"`
}

// RelayStart is one daemon start, handed out in RelayClaimResponse.Starts.
//
// A claim hands out the start of an open invite with AutoStart whose Start is
// waiting, once (a claim whose answer was lost does not hand it out again),
// and only to a claim by the invite's machine that sends StartSessions true and
// names Repo among its Repos; to any other claim it hands out nothing and the
// start keeps waiting. The daemon starts one session in the working folder its
// own configuration gives Repo, with Provider and Model when set, and gives it
// Code to accept; it refuses a repo it does not know, and starts at most 10
// sessions an hour on its machine, reporting any other start as failed with a
// reason saying so. It reports the result to RouteRoomsRelayStarted.
type RelayStart struct {
	Invite   string `json:"invite"`
	Room     string `json:"room"`
	Seat     string `json:"seat"`
	Code     string `json:"code"`
	Repo     string `json:"repo"`
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"`
}

// RelayStartResult is the body of POST RouteRoomsRelayStarted: the result of a
// RelayStart. OK true makes the start started; OK false makes it failed with
// Reason (at most 160 bytes kept) and leaves the invite open. ThreadID is the
// session the daemon started, when it has one. MachineID and OK are always
// sent. A server answers 2xx when it recorded the result and also when there
// is nothing to record (a repeat, or an invite expired or revoked), so the client stops
// retrying; 403 for an invite of another machine; 404 for an invite it does
// not know or whose start it never handed out. Fields are in sorted JSON-key
// order.
type RelayStartResult struct {
	Invite    string `json:"invite"`
	MachineID string `json:"machine_id"`
	OK        bool   `json:"ok"`
	Reason    string `json:"reason,omitempty"`
	ThreadID  string `json:"thread_id,omitempty"`
}
