// Package cockpitapi is the versioned wire contract between the kit's Cockpit
// client and any Cockpit server. It holds types and constants only: no HTTP
// code, no behaviour, and no imports beyond the Go standard library, so a
// server can depend on it without pulling in any kit internals.
//
// # What the package covers
//
//   - ContractVersion, and Meta (the body of RouteMeta) with its mode values
//     and capability strings.
//   - Every route path the client calls (routes.go), with its HTTP method and
//     the credential tier it is sent with, plus the query-parameter names and
//     the bus list filter (query.go). It also lists the routes of the Cockpit
//     V2 server that the client does not call yet: the session, fleet nodes
//     and memory entry routes (ADR-0007, Decisions 3, 6 and 7).
//   - The JSON body of every request the client sends and every response it
//     decodes: bus (bus.go), rooms (rooms.go), relay (relay.go), fleet memory
//     (memory.go, including MemoryEntry), the fleet index (fleetindex.go) and
//     ErrorBody. Request structs declare fields in sorted JSON-key order,
//     which keeps their bytes identical to the map-built bodies the client
//     used before they were typed.
//   - The node inventory a daemon pushes and the fleet nodes a server returns:
//     NodePushRequest, NodeInventory, DoctorSummary, Node and NodeListResponse
//     (node.go), with the doctor status and mechanism values.
//   - The wake-stream protocol the daemon consumes (stream.go): the keep-alive
//     names, the typed wake-event names, the StreamEventData payload and
//     StreamPingInterval.
//   - InventoryMaxPushInterval, the longest gap between node inventory pushes.
//   - The relay turn-id bound (MaxRelayTurnID).
//   - The shared size limits of bus messages, memory pushes, node pushes and
//     rooms (limits.go): the largest value a client may send and every
//     conforming server must accept.
//   - The rooms vocabulary (rooms_state.go): turn, room and seat states and
//     the transcript response; and the owner actions with their request and
//     reply (rooms_owner.go); invites, the room lead and daemon starts
//     (rooms_invites.go); timed discussions (rooms_discussion.go), the owner's
//     @all and the alias rule (rooms_state.go).
//   - Phone approval (approvals.go, contract 1.9; 1.10 adds the upload's
//     browser hints): the request, its states and
//     the moves between them (ApprovalMoveAllowed), the passkey assertion, the
//     machine's status reports and passkey enrolment, with the person tier,
//     the shape rule of each body (the Validate methods and
//     ApprovalCommandTextOK) and the approval limits (limits.go).
//   - The human sign-in request body, SessionRequest (session.go), with the
//     fixed responses of POST and DELETE RouteSession. The session cookie's
//     name and attributes are deliberately not part of the contract.
//
// The goldens in testdata pin the bytes of every request body and the JSON of
// every type. A change to any golden is a change to the wire protocol and
// must change ContractVersion (see the digest test).
//
// # What still lives elsewhere
//
// A server author needs the following facts, and they are not in this package.
// Each is either kit-internal behaviour that a conforming server must be
// compatible with, or a gap to close in a later contract version.
//
//   - Authentication behaviour. Which token a client sends is documented in
//     routes.go; how the client resolves, caches and refreshes tokens, and its
//     retry-once-on-401 rule, live in internal/cockpit/client.go. The kit
//     redacts credential-shaped text in ErrorBody values before showing them.
//   - Failure classification. The client treats any 4xx other than 408 and 429
//     as permanent; the daemon retries 408, 429 and 5xx and dead-letters other
//     4xx for relay-done (internal/cockpit/disposition.go, Classify). A
//     bus claim race loss is HTTP 202 with BusClaimResponse.Claimed == 0
//     (documented on that type), not an error status.
//   - Success bodies. The reply to the bus send post is decoded: it must be a
//     JSON object (an array or a bare scalar is a decode failure), and the
//     client reads no key of it. A server reports what it stored there, for
//     example the number of messages stored and the number that were duplicates
//     of an id it already held. Responses to the bus complete, release and
//     read posts and to relay done are not decoded; any 2xx is success.
//     RoomActionResponse and WaitRoomResponse are decoded permissively, and
//     unknown JSON keys are ignored everywhere.
//   - Identifier validation. The relay claim's machine_id pattern, the repo
//     key rule, the label normalisation (at most 40 characters) and the turn_id
//     string forms the daemon accepts live in internal/daemon/relay.go and
//     internal/formats.
//   - The memory content hash. MemoryPushEntry carries content_hash, computed
//     from the entry by internal/store; this package does not define the
//     algorithm. It is opaque client data: a server stores it, returns it, and
//     must not use it to decide that a push changed nothing. A push does not
//     carry superseded_by (only a server sets it). The machine_label a pusher
//     sends is not used for display and a server may ignore it: the label a
//     reader gets on a memory hit or entry is the node registry's current label
//     for that machine_id, and is empty when the machine has no registry record.
//   - Machine identity. A machine_id in a request body must match the rule of
//     internal/cockpit ValidMachineID (1 to 128 of A-Z a-z 0-9 . _ : @ + ~ -, and
//     not "." or ".."). A server refuses a write that names a malformed one at
//     every tier that may write, the admin tier included, with a permanent 4xx
//     (400 or 403) in the ErrorBody shape, and stores nothing of it. A machine
//     token bound to a machine_id is refused (403) for a write naming another.
//     Machine ids are compared byte for byte, case-sensitive, and are never
//     folded or normalised, wherever a server compares them (the binding, the
//     admin check of RouteApprovals, the limits, a list filter): "M1" and "m1"
//     are two machines.
//   - Failure and retry. DELETE RouteSession can answer 403 (the cross-origin
//     rule of its route), any write can answer 503 with a Retry-After header
//     when the server's store is busy, and a memory search can answer 503 with
//     Retry-After when the server is at its cap of concurrent searches or the
//     search timed out. A client retries a 503 after that delay and never
//     treats it as a permanent refusal.
//   - Timestamps. NodeInventory.CollectedAt and DoctorSummary.GeneratedAt are
//     reported by the machine, and so is BusEnvelope.CreatedAt; none is a
//     server observation. Only a server's own receive time
//     (Node.InventoryReceivedAt) and last contact (Node.LastSeen) are observed
//     by the server.
//   - Bus authority. Agent names are self-asserted and there is no project
//     isolation: a server binds a machine-tier credential to its machine for a
//     send, and nothing finer. Any machine-tier credential can therefore claim,
//     complete, release or mark read any message, naming whatever agent it
//     likes (a server may refuse a claim by an agent the message is not
//     addressed to). A claim that loses the race answers 202 with
//     BusClaimResponse.Claimed == 0, never an error status. A client does not
//     treat a bus agent name as an identity.
//   - Bus status values. BusEnvelope.Status and the status query parameter
//     use the lifecycle states of the local message store (internal/store),
//     for example unread, in_progress, done and failed.
//   - The event-ingest route. RouteEvents is listed, but the kit client never
//     calls it, so its request shape is not part of this contract version.
//   - The local node inventory. The daemon's own NodeInventory
//     (internal/daemon/inventory.go) is a read-only snapshot served on its
//     loopback API and carries absolute local paths. The type in this package
//     is the pushed form, with those paths removed; it is a different type
//     that happens to share a name.
//   - Client limits and timeouts. The response size cap, request timeouts and
//     polling cadence are client policy. The sizes a client may send are not:
//     they are the constants of limits.go.
//   - The daemon's own local HTTP API (/v1/health, /v1/wait, /v1/inventory on
//     the loopback wake server) is not served by Cockpit and is not covered.
//
// # Versioning
//
// ContractVersion is "MAJOR.MINOR". A MAJOR bump is an incompatible change,
// such as renaming a JSON field (the wire field t3_status, for example, is named
// after one harness and cannot be renamed without one). A MINOR bump is a
// backward-compatible addition, such as a new type, route or optional field.
// A new optional field must be omitted from the JSON when unset, so that every
// existing golden stays byte-identical. docs/adr/0007-cockpit-v2-control-plane.md
// records the decisions that build on this contract; a client and server are
// compatible when their MAJOR numbers match, and features are gated by the
// capability strings of Meta, not by the MINOR number.
package cockpitapi

import "time"

// ContractVersion is the MAJOR.MINOR version of this wire contract. A MAJOR
// bump signals an incompatible change; a MINOR bump signals a backward
// compatible addition.
//
// The rule for a bump: bump MINOR whenever the set of conforming servers or
// clients changes, even when only comment text changes, because a comment here
// is a rule a server or client is held to. Keep the number only for a
// clarification under which every earlier conforming implementation still
// conforms.
//
// 1.1 adds the Cockpit V2 handshake and node-inventory types, the memory entry
// read, the bus list cursor and the typed wake events, all additive; no 1.0
// request or type changed its JSON.
//
// 1.2 adds SessionRequest, the body of the human sign-in at POST RouteSession,
// and documents its fixed responses; no 1.1 request or type changed its JSON.
//
// 1.3 adds the shared size limits (limits.go), CapabilityRooms and the optional
// FleetMemoryHit.Truncated flag, and corrects comments; no 1.2 request or type
// changed its JSON.
//
// 1.10 adds two required fields to the approval upload, ApprovalUpload.RPID
// and ApprovalUpload.CredentialIDs, and the limit ApprovalMaxCredentialIDs.
// The reason: to approve, the page calls navigator.credentials.get with the
// request's challenge, the machine's pinned RP ID and the machine's credential
// ids (docs/adr/0008-remote-approval-queue.md, "The flow that will be built",
// step 6), and 1.9 gave the page neither. The machine holds both in its trust
// file and now sends them with each request. They are hints for the browser's
// prompt: the server stores them as sent, returns them on the upload's reply
// and on every read (Approval, ApprovalListResponse), and never checks them
// against anything, an enrolment included. They are in no challenge and in no
// digest: the Challenge and the CommandDigest of a request are the same bytes
// as under 1.9. The capability is still CapabilityApprovals; no route, state,
// move or other field changed. No released server or client ever spoke 1.9's
// approvals family: no ops-kit release carries contract 1.9, and no ops-cockpit
// release serves it.
//
// To conform to 1.10, a 1.9 implementation of approvals changes in these ways:
//   - A server requires both fields on every upload, the admin tier's
//     included, and refuses a missing or malformed one with 400 at the shape
//     step (RouteApprovals, step 4; ApprovalUpload.Validate), storing nothing.
//     It stores them as sent, returns them wherever it returns the request,
//     and counts them in the equality of a retry (step 5a), so the same id
//     with another RPID or other CredentialIDs is 409.
//   - A client that uploads sends both, filled from its trust file, and sends
//     the body it first built on every retry of the same request.
//
// As for every MINOR, a client gates on the capability and not on the number
// (Meta). A 1.10 machine that uploads to a 1.9 server that advertises
// CapabilityApprovals has its upload accepted, because a server ignores
// unknown keys in a request body; that server neither stores nor returns the
// two fields, so its page has no hints. Nothing is trusted more for it: the
// machine decides alone either way. The 1.9 conformance suite has no cases for
// the two fields, and a 1.9 server that advertises approvals fails the 1.10
// suite's approvals family; a server is tested with the suite of the kit
// version it pins.
//
// 1.9 adds phone approval behind CapabilityApprovals (approvals.go,
// docs/adr/0008-remote-approval-queue.md): the routes RouteApprovals (upload,
// list, read, approve, deny, status) and RouteApprovalEnrolments (create, read,
// complete); their bodies and replies (ApprovalUpload, Approval,
// ApprovalListResponse, ApprovalAssertion, ApprovalDenyRequest, ApprovalStatus,
// EnrolmentIntent, EnrolmentCompletion, Enrolment); the person tier, which no
// bearer token satisfies and which alone may approve, deny or complete an
// enrolment; the states of a request and the moves between them
// (ApprovalMoveAllowed); the shape rules (the Validate methods,
// ApprovalCommandTextOK, PlainASCII); the approval limits (limits.go); the
// query names QueryMachineID and QueryState; and the wake event
// StreamEventApprovals. Every addition is new: no 1.8 request, reply, route or
// type changed, and a server that does not advertise the capability answers
// every 1.8 request as before. A server that advertises it differs to a 1.8
// client in two places only, and neither changes what a 1.8 client does:
//   - Meta.Capabilities holds "approvals", which a 1.8 client does not know
//     and ignores (it gates only on the capabilities it knows).
//   - The wake stream may carry StreamEventApprovals, including as one of the
//     synthetic wakes for a stale Last-Event-ID (stream.go). A 1.8 daemon
//     ignores it, as it ignores every type it does not own.
//
// A 1.8 conformance suite fails against a server that advertises approvals, as
// it fails for every capability it has no cases for; a server is tested with
// the suite of the kit version it pins.
//
// 1.9 also fixes, for every server with CapabilityFleetNodes, the order in
// which a node push is checked (RouteFleetNodes): the credential and the
// machine binding before the document, so a push naming another machine is
// 403 even when its document is invalid. 1.8 gave the same statuses but not
// their order. No JSON changes, and no client changes. A server that read the
// document first gave 400 there; it does not conform to 1.9.
//
// 1.8 adds three capabilities that a server may advertise one by one:
// CapabilityRoomsDiscussion, timed discussions (rooms_discussion.go:
// RoomOwnerDiscuss, RoomOwnerRequest.Minutes, RoomDiscussion on RoomSummary and
// ReadRoomResponse, RoomMaxDiscussionMinutes, RoomMaxDiscussionTurns and
// RoomDiscussionAwayMinutes); CapabilityRoomsAlias, the owner's
// RoomOwnerSetAlias (RoomOwnerRequest.Alias) and the alias rule
// (AliasPassesFor), with a line in each room when an alias changes; and
// CapabilityRoomsAll, the owner's "@all" (AllMention, HereMention). It states
// what earlier servers already did: the handle rule of TakeSeatRequest, and
// that a take by the session that holds a seat keeps its handle and updates
// its alias. Every JSON change is an addition: no 1.7 request or type changed
// its JSON. But on a server that advertises the capability, 1.8 changes two
// answers to 1.7 requests:
//   - With CapabilityRoomsAlias, a take (TakeSeatRequest) whose Alias passes for
//     a reserved name or for another seat's handle (AliasPassesFor: for
//     example "owner-helper", or "claude-2" when a seat "claude" exists) is
//     refused with 400 or 409, where a 1.7 server accepted it. This holds for a
//     new take too, so a 1.7 client that registers with such an alias now gets
//     an error.
//   - With CapabilityRoomsAll, an owner send (RoomOwnerSend) whose text
//     contains "@all" or "@here" wakes every member that can answer, where a
//     1.7 server woke none, and a 1.7 opskit still describes such a send with
//     its 1.7 wording.
//
// Besides these two, the wording of some notes and lines changes, and no status
// or JSON does:
//   - With CapabilityRoomsAll, a seat's post with "@all" or "@here" gets the
//     note that only the owner can use it, where a 1.7 server said no seat has
//     that name.
//   - With CapabilityRoomsAlias, a mention of a seat's alias names that seat:
//     in the note a seat's post gets, and in a system line that an owner send
//     now writes (a 1.7 server wrote none for an owner send).
//   - With CapabilityRoomsAlias, an alias change made by a take writes a line in
//     each open room of the seat.
//
// 1.7 adds, all additive, behind CapabilityRoomsInvites (rooms_invites.go,
// docs/adr/0010-room-invites-and-lead.md): invites (InviteSpec, RoomInvite,
// RequestRoomPayload.Invites and RoomRequestSummary.Invites, request kind
// RequestKindInvite, RoomDetailResponse.Invites) and their codes; accepting one
// (RouteRoomsAccept, AcceptInviteRequest, AcceptInviteResponse) and the seat's
// own invites (RouteRoomsSeatInvites, InviteListResponse); the room lead
// (RoomSummary.Lead, the lead rules on the Ask* states, RoomMessageRecord.AskTo
// and .Forward, PostRoomRequest.Forward, and ReadRoomResponse.Asks, the lead's
// open asks in every read); daemon starts
// (RelayClaimRequest.StartSessions, RelayClaimResponse.Starts, RelayStart,
// RouteRoomsRelayStarted, RelayStartResult); the owner actions invite,
// show_invite, revoke_invite and set_lead; only the owner approves (the seat
// route RouteRoomsRequestConfirm is 403), and a daemon start only from a human
// session, never the admin tier. A handle an
// invite holds is 409 to TakeSeatRequest. RoomMaxTurnBudget rises from 10 to
// 30; a server without the capability may still refuse more than 10. No 1.6
// request or type changed its JSON.
//
// 1.6 adds, all additive: RoomRequestSummary.Purpose and Members (what a create
// request proposes); the reserved handle "you" (ReservedHandle, which also
// names the reserved handles owner, all and here); the cancellation of a queued
// turn whose seat has not checked in for 24 hours (RoomTurn); and states that
// RouteRoomsRequestConfirm belongs to CapabilityRooms; and a turn the owner
// forced (RoomOwnerForceTurn) is never skipped for having nothing unread, with
// its trigger reported to the seat (optional RelayTurn.Trigger and
// ReadRoomResponse.TurnTrigger). It also states four rules of the owner
// actions: a closed room refuses every owner action on it except close and
// dismiss with 409; closing a room, removing a member and leaving
// (RouteRoomsLeave) end the seat's running turn in the room; confirming a
// create request skips proposed seats that no longer exist; deleting a seat
// denies its pending requests. No 1.5 request or type changed its JSON.
//
// 1.5 adds rooms, all additive: the transcript route (GET RouteRooms + "/<id>" +
// RoomsMessagesSuffix, RoomMessagesResponse), the owner actions (RouteRoomsOwner,
// RoomOwnerRequest, RoomOwnerResponse, CapabilityRoomsOwner), the "rooms" wake
// event (StreamEventRooms), the turn, prompt and state vocabulary (rooms_state.go),
// the room size limits (limits.go), and optional fields on SeatInfo,
// RoomMessageRecord, RoomBrief, RoomRequestSummary, RoomDetailResponse and
// ReadRoomResponse. No 1.4 request or type changed its JSON. It also states the
// rules a rooms server follows on routes of earlier versions: a seat belongs to
// one session (TakeSeatRequest), a post is idempotent on its id (PostRoomRequest),
// only a seat's own read moves a read cursor (ReadRoomRequest), the wait is held
// for at most RoomWaitMaxSeconds (WaitRoomResponse), and the answers of the relay
// claim and done (RelayClaimRequest, RelayDonePayload).
//
// 1.4 changes no JSON and no route; it changes what a conforming server or
// client does, in eight places:
//   - machine_label: the label of a memory hit or entry is the node registry's
//     current label for its machine_id; the label a pusher sends is not used
//     for display (see the memory content hash note in the package comment).
//   - a stale or foreign Last-Event-ID on the wake stream is answered with one
//     synthetic wake per event type, exactly one of them carrying the cursor
//     (stream.go).
//   - an error body: a contract-versioned server sends application/json and an
//     object with a non-empty "error"; a client tolerates anything else (ErrorBody).
//   - DELETE RouteSession with the session cookie and no Origin header is 403
//     (routes.go).
//   - a bus batch of n messages is n "bus" wake events, one per message (stream.go).
//   - a write naming a malformed machine_id is refused at every tier that may
//     write (package comment, "Machine identity").
//   - the fields a claim and a completion set on a bus message (BusEnvelope), the
//     "open" status filter (BusListParams), and a 404 for an id a server does not
//     hold (RouteMemory, RouteFleetNodes).
//   - the wake stream's line ends: LF from a server, LF or CRLF accepted by a
//     consumer, a lone CR is not a line end (stream.go).
const ContractVersion = "1.10"

// Mode values reported in Meta.Mode.
const (
	// MetaModeFleet is the shared, network-reachable instance: bus, memory,
	// the fleet board and, later, rooms and approvals.
	MetaModeFleet = "fleet"
	// MetaModeLocal is the loopback-only settings instance for one machine.
	MetaModeLocal = "local"
)

// Capability strings reported in Meta.Capabilities. A client gates a feature
// on the capability, never on the MINOR number.
//
// Capabilities assigned to later steps are not constants yet and are added with
// their consumer: "artifacts.architecture" (step 6).
const (
	// CapabilityBus: the bus routes.
	CapabilityBus = "bus"
	// CapabilityMemory: memory push, memory entry read and memory search.
	CapabilityMemory = "memory"
	// CapabilityMemorySearchFTS: memory search is keyword (full-text) ranked.
	CapabilityMemorySearchFTS = "memory.search.fts"
	// CapabilityStreamTyped: the wake stream sends typed events (StreamEvent*).
	CapabilityStreamTyped = "stream.typed"
	// CapabilityFleetNodes: the fleet nodes routes and the node inventory push.
	CapabilityFleetNodes = "fleet.nodes"
	// CapabilityFleetIndex: RouteFleetIndex.
	CapabilityFleetIndex = "fleet.index"
	// CapabilityRooms: the rooms routes, including the transcript route
	// (RoomsMessagesSuffix) and the rules stated on the rooms types. A step-3
	// server does not advertise it.
	CapabilityRooms = "rooms"
	// CapabilityRoomsOwner: the owner actions (RouteRoomsOwner). A server that
	// advertises it also advertises CapabilityRooms.
	CapabilityRoomsOwner = "rooms.owner"
	// CapabilityRoomsInvites (contract 1.7): invites and RouteRoomsAccept, the
	// room lead, daemon starts and a turn budget up to RoomMaxTurnBudget. A
	// server that advertises it also advertises CapabilityRooms and
	// CapabilityRoomsOwner; a 1.6 server does not advertise it.
	CapabilityRoomsInvites = "rooms.invites"
	// CapabilityRoomsDiscussion (contract 1.8): timed discussions
	// (RoomOwnerDiscuss, RoomDiscussion, rooms_discussion.go).
	CapabilityRoomsDiscussion = "rooms.discussion"
	// CapabilityRoomsAlias (contract 1.8): RoomOwnerSetAlias, the alias rule
	// (AliasPassesFor) and the line an alias change writes.
	CapabilityRoomsAlias = "rooms.alias"
	// CapabilityRoomsAll (contract 1.8): the owner's "@all" and "@here"
	// (AllMention).
	//
	// A server that advertises any of the three also advertises CapabilityRooms
	// and CapabilityRoomsOwner; a 1.7 server advertises none of them.
	CapabilityRoomsAll = "rooms.all"
	// CapabilityApprovals (contract 1.9): phone approval, RouteApprovals and
	// RouteApprovalEnrolments with every method they list, and
	// StreamEventApprovals (approvals.go). A server that advertises it serves
	// all of them; one that does not answers 404 on them and is still a
	// conforming 1.9 server. From contract 1.10 an upload also carries
	// ApprovalUpload.RPID and CredentialIDs.
	CapabilityApprovals = "approvals"
)

// Meta describes a running Cockpit server and the contract it implements,
// served by GET RouteMeta. The kit client does not call RouteMeta yet.
//
// There are two forms. An unauthenticated caller receives only ContractVersion
// and Mode (the sign-in page needs the mode before a session exists); the
// read tier or a human session receives every field. ServerVersion and
// Capabilities are omitted from the JSON when unset, so the unauthenticated
// form is the one with an empty ServerVersion. A full form always has a
// ServerVersion; a full form with no capabilities omits the key as well.
type Meta struct {
	ContractVersion string   `json:"contract_version"`
	ServerVersion   string   `json:"server_version,omitempty"`
	Mode            string   `json:"mode"`
	Capabilities    []string `json:"capabilities,omitempty"`
}

// InventoryMaxPushInterval is the longest a daemon goes between node inventory
// pushes (POST RouteFleetNodes), so a quiet, healthy machine still refreshes.
// A server treats a node's inventory as stale when Node.InventoryReceivedAt is
// older than twice this interval.
const InventoryMaxPushInterval = time.Hour

// ErrorBody is the JSON body of a non-2xx Cockpit response. A refusal from a
// contract-versioned server (one that answers RouteMeta with a ContractVersion)
// has Content-Type application/json and a body that is a JSON object with a
// non-empty "error"; "hint" is optional, and unknown keys are ignored, as
// everywhere in this contract. The rule applies to a request the server parsed
// and routed. The HTTP library's own answer to a request it could not parse (a
// 400 for a malformed request line or header, a 431 for headers over its limit)
// is made before any handler runs, is outside the rule, and is not a
// nonconformance. This clarification (made at contract 1.4) widens what
// conforms, so every server that conformed before still does. A client must still tolerate a missing or
// non-JSON body, which a legacy server sends: the kit client falls back to a
// snippet of the raw body when Error is empty.
type ErrorBody struct {
	Error string `json:"error"`
	Hint  string `json:"hint"`
}
