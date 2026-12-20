package cockpitapi

// MaxRelayTurnID is the largest turn id a relay turn may carry: 2^53 - 1, the
// largest integer a JSON number holds exactly in a float64. Turn ids are whole
// numbers from 1 to MaxRelayTurnID.
const MaxRelayTurnID int64 = 9007199254740991

// RelayTurn describes a claimed turn returned by POST RouteRoomsRelayClaim.
//
// TurnID is untyped: a JSON number decodes to float64, so ids above
// MaxRelayTurnID lose precision before any validation can see them, and the
// client also accepts a legacy string form. A server should send turn_id as a
// JSON integer no larger than MaxRelayTurnID. The client validates the value
// and echoes it back as an integer in RelayDonePayload.
//
// Trigger is the turn's RoomTurn.Trigger (contract 1.6, optional): a server that
// sends it says TurnTriggerOwner for a turn the owner forced, so the daemon can
// tell the woken seat that the owner asked it to act now even when nothing in
// the room is new. Absent means a mention or a server that does not say.
type RelayTurn struct {
	TurnID      any    `json:"turn_id"`
	Room        string `json:"room,omitempty"`
	Handle      string `json:"handle,omitempty"`
	Repo        string `json:"repo,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	Model       string `json:"model,omitempty"`
	WakeKind    string `json:"wake_kind,omitempty"`
	WakeAddress string `json:"wake_address,omitempty"`
	Lane        string `json:"lane,omitempty"`
	Prompt      string `json:"text,omitempty"`
	Trigger     string `json:"trigger,omitempty"`
}

// RelayClaimResponse is the reply to POST RouteRoomsRelayClaim. Starts
// (contract 1.7) are the daemon starts handed out to this claim (RelayStart);
// absent when there are none, and always absent for a claim that did not send
// StartSessions true, so a daemon that does not know them loses none.
type RelayClaimResponse struct {
	Turns  []RelayTurn  `json:"turns"`
	Starts []RelayStart `json:"starts,omitempty"`
}

// RelayDonePayload reports a finished relay turn via POST RouteRoomsRelayDone.
// A server answers 2xx when it recorded the result and also when the turn had
// already ended (a repeat, or a turn that ended otherwise, changes nothing, so
// the client stops retrying); 403 for a turn of another machine; 404 for a turn
// it does not know. OK true ends a running turn as replied when its seat posted
// in the room since the turn started, and as silent when it did not; OK false
// ends it as failed with Reason (at most 160 bytes kept).
// TurnID is always serialized as a JSON integer and is decoded only from a
// JSON integer. MachineID and OK are always sent, so a failed turn carries
// "ok":false and cannot be told apart from an unset field.
//
// T3Status is named after one harness's status field; the wire key t3_status
// cannot be renamed without a MAJOR contract bump.
type RelayDonePayload struct {
	TurnID    int64  `json:"turn_id"`
	MachineID string `json:"machine_id"`
	OK        bool   `json:"ok"`
	Reason    string `json:"reason,omitempty"`
	T3Status  string `json:"t3_status,omitempty"`
	ThreadID  string `json:"thread_id,omitempty"`
	Said      string `json:"said,omitempty"`
}

// RelayClaimRequest is the body of POST RouteRoomsRelayClaim: a machine
// heartbeat that also claims pending turns. Every field is always sent but
// StartSessions; the lists are sent as [] rather than null when empty.
//
// StartSessions (contract 1.7) is sent, true, only by a daemon whose machine
// allows daemon starts (off by default, per machine). With it the claim's Repos
// are the repos it may start in; a server keeps the latest claim's two values
// per machine for the AutoStart check (rooms_invites.go) and hands out starts
// only to such a claim (RelayStart). A claim whose two values differ from the
// stored ones is always stored, also one a server would otherwise answer
// without storing.
//
// What a server does with a claim (contract 1.5):
//   - MachineID must be the one the machine token is bound to (403 otherwise);
//     the claim is also the machine's heartbeat, which a seat's derived state
//     reads (SeatDetailDaemonSilent).
//   - It hands out only turns of WakeKindT3 seats bound to that machine, each
//     turn at most once (a claim whose answer was lost does not hand it out
//     again), re-checking first that the seat is still a member, not muted, and
//     that the room is open, and cancelling the turn when it is not; a turn with
//     nothing unread from others is skipped, not handed out, unless the owner
//     forced it (TurnTriggerOwner, contract 1.6): that turn is handed out even
//     when nothing is unread, with Trigger set. A claim hands out
//     no turn for a seat that already has one running. An empty claim answers
//     {"turns":[]}. A discussion turn (contract 1.8, rooms_discussion.go) is
//     handed out as a mention turn is, with the server's discussion wake text
//     as its Prompt, and never after its discussion ended: the claim cancels
//     it instead.
//   - RelayStartedAt is an opaque epoch: a value the daemon chose when it
//     started. The server compares it by equality only. A claim whose value
//     differs from the machine's previous one means the daemon restarted, and the
//     machine's running turns fail with a reason saying so, as do its daemon
//     starts in starting (contract 1.7, rooms_invites.go). It never compares
//     it with its own clock, with one exception: a value that parses as an RFC
//     3339 time more than five minutes in the future is 422, which the client
//     logs as clock skew. The kit's daemon sends the time of its start in RFC
//     3339 at one-second resolution today, so two restarts within one second
//     send the same value and look like one; a server parses fractional seconds
//     and compares the whole string, so a later kit may send them.
//   - A turn that has run for more than 20 minutes with no result is expired: a
//     GET reports it as failed, and the next write that touches the room stores
//     that (no timer is needed, and no GET writes).
type RelayClaimRequest struct {
	Label          string   `json:"label"`
	MachineID      string   `json:"machine_id"`
	RelayStartedAt string   `json:"relay_started_at"`
	Repos          []string `json:"repos"`
	Runtimes       []string `json:"runtimes"`
	StartSessions  bool     `json:"start_sessions,omitempty"`
}
