package cockpitapi

import "time"

// The wake stream is a server-sent-events (text/event-stream) response from
// GET RouteFleetEventsStream. The kit daemon uses it only as a wake signal:
//
//   - The client sends "Authorization: Bearer <token>", "Accept:
//     text/event-stream" and, when reconnecting, "Last-Event-ID: <id>" with the
//     id of the last event it saw.
//   - An HTTP 401 makes the client refresh its token once and retry. A refusal
//     that remains (401 or 403 on the last credential it may use), a 404 and a
//     redirect (never followed) stop it using the stream for the run; it polls.
//     Other failures reconnect with exponential backoff.
//   - A Last-Event-ID the server cannot resume from (stale: an older cursor, or
//     one from another server run; or foreign: a value it never issued) is
//     answered with one synthetic wake for each event type the server can
//     publish to that consumer. It may also send one for any other event type
//     this contract defines, and it sends no type twice. Each has the data {}
//     (no resource id). Exactly one of them carries the stream's current cursor
//     in its "id:" field and the others carry no "id:"; which one is not fixed.
//     A consumer that has read them all therefore resumes from now:
//     reconnecting with that cursor yields no synthetic wakes. A Last-Event-ID
//     equal to the current cursor is answered with no wake at all. A server need
//     not keep history: a resume is not promised to replay the missed events
//     themselves.
//   - Line ends: a server ends every line of the stream with LF. A consumer must
//     also accept CRLF. A lone CR is not a line end in this contract: a consumer
//     does not split on it, and a server never sends one as one.
//   - The client wakes only on the event types it owns (see below), compared
//     case-insensitively, ignoring surrounding space. The event payload is never
//     read. Any line the server sends, a ":" comment keep-alive included, shows
//     the stream is alive.
//
// The event names a V2 server may send as keep-alives. The client ignores them
// as wake signals; like every other line they show the stream is alive.
const (
	StreamEventPing      = "ping"
	StreamEventHeartbeat = "heartbeat"
	StreamEventKeepalive = "keepalive"
)

// StreamEventData is the JSON object in the "data:" line of a typed wake event.
//
// The wire form of an event is: the type name in "event:", the resource id, if
// any, in the "data:" line as this object, and the stream cursor in "id:". The
// "id:" field is only the cursor a client echoes back in Last-Event-ID; it never
// carries a resource id. An event with no resource id sends "data: {}". An event
// carries a type and at most a resource id, never content. A consumer refetches
// through the normal authenticated routes and must ignore unknown keys.
type StreamEventData struct {
	ID string `json:"id,omitempty"`
}

// StreamPingInterval is how often a Cockpit V2 server sends a StreamEventPing,
// chosen to stay below common proxy idle timeouts. A consumer treats the stream
// as live only if some event arrived within twice this interval.
const StreamPingInterval = 25 * time.Second

// Typed wake events. An event carries a type name and at most a resource id,
// never content: every consumer refetches through the normal authenticated
// routes, so a forged or replayed event can at worst cause one extra pull.
//
// A daemon wakes only on its own types (StreamEventRelay, StreamEventFleetIndex)
// and ignores every other event, so a fleet-wide bus or inventory change does
// not wake every daemon. The legacy server sends only typed events of other
// names (session_pause, session_resume, hum, memory) and a ":" comment as its
// keep-alive, so against a legacy server the daemon uses the stream as liveness
// only. The browser client is a consumer of StreamEventFleetNodes,
// StreamEventBus and StreamEventRooms.
//
// The browser client is also the consumer of StreamEventApprovals (contract
// 1.9); the daemon's consumer of it comes with a later kit version, and until
// then the daemon ignores it like any other type it does not own.
const (
	// StreamEventRelay: relay work may be pending; the daemon calls
	// RouteRoomsRelayClaim.
	StreamEventRelay = "relay"
	// StreamEventFleetIndex: the fleet index changed; the daemon refetches
	// RouteFleetIndex without waiting for its sweep interval.
	StreamEventFleetIndex = "fleet-index"
	// StreamEventFleetNodes: a node's inventory changed; the id is its
	// machine_id.
	StreamEventFleetNodes = "fleet-nodes"
	// StreamEventBus: a bus message changed; the id is the message id. A batch
	// of n stored messages is n of these events, one per message.
	StreamEventBus = "bus"
	// StreamEventRooms: a room changed (a message, a turn, a member, a state);
	// the id is the room id. A server publishes one for every committed room
	// write, and queueing a turn for a WakeKindT3 seat also publishes
	// StreamEventRelay. The browser client is the consumer; the daemon ignores
	// it. An event for a seat that has no room (a seat taken or deleted) has no
	// id.
	StreamEventRooms = "rooms"
	// StreamEventApprovals (contract 1.9, CapabilityApprovals): a phone
	// approval request changed; the id is its request_id, and the data holds
	// nothing else. A server publishes one when it stores a new request, a
	// person's approve or deny, and a machine status that moved the request; it
	// publishes none for a retry, a refusal, an expiry by time or an enrolment.
	StreamEventApprovals = "approvals"
)
