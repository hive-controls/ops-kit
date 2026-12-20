package cockpitapi

// Route paths served by a Cockpit server, relative to its base URL. Query
// strings and path parameters are appended by the caller.
//
// Each constant's comment gives the HTTP method and the credential tier the
// kit client uses today. There are three tiers, each a bearer token:
//
//   - read: the client's read token (config key read_token_ref).
//   - machine: the client's write token (config key ingest_token_ref).
//   - admin: the client's admin token (config key admin_token_ref).
//
// Contract 1.9 adds a fourth tier that is not a bearer token, the person tier
// of the approval routes (approvals.go): a signed-in browser session with the
// server's Origin. The kit client never sends it.
//
// Base URLs: every GET below goes to the API base URL with the read token.
// Every POST below goes to the Ingest base URL with the machine token, and
// that includes the read-only RouteRoomsRead and RouteRoomsWait. The two base
// URLs are configured separately and can be different hosts. The wake stream
// uses its own configured stream URL and, today, the admin token.
//
// docs/adr/0007-cockpit-v2-control-plane.md decides that the wake stream moves
// to the machine tier and that a single cockpit_url will cover one origin;
// that is a later change and nothing here depends on it.
const (
	// RouteMeta: GET. Needs no credential: an unauthenticated caller gets only
	// the ContractVersion and Mode of Meta; the read tier or a human session
	// gets the full Meta.
	RouteMeta = "/v1/meta"

	// RouteSession: the human sign-in of a Cockpit server, used by its browser
	// client and not by the kit. POST exchanges the server's login secret (never
	// a bearer token) for a session cookie; the body is a SessionRequest. It
	// answers 204 with a session cookie on success; 400 for a malformed body;
	// 401 for a wrong secret; 403 when an Origin header is present and is not
	// the server's public origin; 429 with a Retry-After header (seconds) when
	// rate limited; and 501 when the server has no login secret configured.
	// DELETE revokes the session, has no body and answers 204, or 403 under the
	// same cross-origin rule as POST. A DELETE that carries the session cookie and
	// no Origin header at all is refused with 403 too (a browser always sends an
	// Origin on that request), and the session stays. Either method can answer 503 with a
	// Retry-After header when the server's store is busy; a client retries it
	// and does not treat it as a permanent refusal. Neither takes a bearer tier. The cookie's name and attributes are not part of the
	// contract (it is HttpOnly and no client reads it); a client learns whether
	// it is signed in from the full form of Meta at GET RouteMeta.
	RouteSession = "/v1/session"

	// RouteEvents is the Cockpit ingest service's fleet-event ingest path. The
	// kit client never calls it; its request shape is not part of this
	// contract version.
	RouteEvents = "/v1/events"
	// RouteFleetEventsStream: GET, admin tier today. Server-sent events; see
	// stream.go for the protocol. A Cockpit V2 server also accepts the machine
	// or read tier, and a human session cookie from a browser.
	RouteFleetEventsStream = "/v1/fleet-events/stream"
	// RouteFleetIndex: GET, read tier. Returns a FleetIndex.
	RouteFleetIndex = "/v1/fleet/index"

	// RouteFleetNodes: POST, machine tier, pushes a node's inventory; the body is
	// a NodePushRequest and the reply body is not read. GET, read tier, lists
	// the fleet's nodes and returns NodeListResponse. With "/<machine_id>"
	// appended (path-escaped) the GET returns one Node, or 404 for a machine id
	// the server holds no record of.
	//
	// A push is checked in this order (contract 1.9; it fixes the order, not the
	// statuses, which 1.8 already gave): the credential, then the machine
	// binding, and only then the document. No credential or an unknown one is
	// 401; a credential that is not a machine or admin token, or a machine token
	// whose push names another machine id, is 403; then, and only then, a
	// document that breaks a rule of NodePushRequest (a name against
	// InventoryNameRule, say) is 400, and nothing of it is stored. A malformed
	// machine id keeps the rule of doc.go, "Machine identity" (400 or 403). Only
	// a body that is not a JSON object, or is over NodePushMaxBodyBytes, may be
	// refused before the binding, because the machine id is read from it. So a
	// 401 or 403 says the credential or its binding is wrong, whatever the
	// document holds.
	RouteFleetNodes = "/v1/fleet/nodes"

	// RouteBusMessages: POST, machine tier, sends messages; the body is a bare
	// JSON array of BusEnvelope (not an object). GET, read tier, lists messages
	// with the Query* filters of BusListParams, plus QueryCursor, and returns
	// BusListResponse.
	RouteBusMessages = "/v1/bus/messages"
	// RouteBusClaim: POST, machine tier. Body BusClaimRequest, reply BusClaimResponse.
	RouteBusClaim = "/v1/bus/claim"
	// RouteBusComplete: POST, machine tier. Body BusCompleteRequest.
	RouteBusComplete = "/v1/bus/complete"
	// RouteBusRelease: POST, machine tier. Body BusReleaseRequest.
	RouteBusRelease = "/v1/bus/release"
	// RouteBusRead: POST, machine tier. Body BusReadRequest.
	RouteBusRead = "/v1/bus/read"

	// RouteRooms: GET, read tier, lists rooms (RoomListResponse). It takes the
	// QuerySeat filter or QueryStatus=RoomStatusClosed. With "/<id>" appended
	// (the id path-escaped) it returns one RoomDetailResponse, or 404 for an id
	// the server holds no room for; with "/<id>" + RoomsMessagesSuffix appended
	// it returns that room's RoomMessagesResponse (contract 1.5). A human session
	// satisfies the read tier on these GETs. No GET of this family moves a read
	// cursor or writes anything.
	//
	// A room id is a single path segment that is never the first segment of
	// another route of this family: "listed", "requests", "seats", "relay",
	// "owner", "read", "post", "brief", "join", "leave", "pass", "busy", "pin",
	// "request", "react" and "wait" are reserved, and creating a room whose id
	// would be one of them is 400.
	RouteRooms = "/v1/rooms"
	// RouteRoomsListed: GET, read tier. Lists joinable rooms (RoomListResponse).
	RouteRoomsListed = "/v1/rooms/listed"
	// RouteRoomsSeatsTake: POST, machine tier. Body TakeSeatRequest, reply TakeSeatResponse.
	RouteRoomsSeatsTake = "/v1/rooms/seats/take"
	// RouteRoomsAccept: POST, machine tier (contract 1.7, CapabilityRoomsInvites).
	// Body AcceptInviteRequest, reply AcceptInviteResponse.
	RouteRoomsAccept = "/v1/rooms/seats/accept"
	// RouteRoomsSeatInvites: POST, machine tier (contract 1.7). Body RoomTarget
	// (the seat), reply InviteListResponse: the invites the seat asked for, with
	// the codes of the open ones. A POST, not a GET, because a code is shown only
	// to the seat that asked, and only the machine tier is bound to a seat.
	RouteRoomsSeatInvites = "/v1/rooms/seats/invites"
	// RouteRoomsRead: POST, machine tier (although it only reads). Body ReadRoomRequest, reply ReadRoomResponse.
	RouteRoomsRead = "/v1/rooms/read"
	// RouteRoomsPost: POST, machine tier. Body PostRoomRequest, reply PostRoomResponse.
	// It is idempotent on the request's ID (see PostRoomRequest).
	RouteRoomsPost = "/v1/rooms/post"
	// RouteRoomsBrief: POST, machine tier. Body BriefRoomRequest, reply RoomActionResponse.
	RouteRoomsBrief = "/v1/rooms/brief"
	// RouteRoomsJoin: POST, machine tier. Body RoomTarget, reply RoomActionResponse.
	RouteRoomsJoin = "/v1/rooms/join"
	// RouteRoomsLeave: POST, machine tier. Body RoomTarget, reply RoomActionResponse.
	// Leaving ends the seat's running turn in the room as RoomOwnerRemoveMember
	// says (contract 1.6).
	RouteRoomsLeave = "/v1/rooms/leave"
	// RouteRoomsPass: POST, machine tier. Body RoomTarget, reply RoomActionResponse.
	RouteRoomsPass = "/v1/rooms/pass"
	// RouteRoomsBusy: POST, machine tier. Body BusyRoomRequest, reply RoomActionResponse.
	RouteRoomsBusy = "/v1/rooms/busy"
	// RouteRoomsPin: POST, machine tier. Body PinRoomRequest, reply RoomActionResponse.
	RouteRoomsPin = "/v1/rooms/pin"
	// RouteRoomsRequest: POST, machine tier. Body RequestRoomPayload, reply RequestRoomResponse.
	RouteRoomsRequest = "/v1/rooms/request"
	// RouteRoomsRequests: GET, read tier, with QueryStatus=RequestStatusAll
	// and QuerySeat. Returns RoomRequestListResponse.
	RouteRoomsRequests = "/v1/rooms/requests"
	// RouteRoomsRequestConfirm: POST, machine tier. Body ConfirmRoomRequest, reply RoomActionResponse.
	// It is a seat route of capability CapabilityRooms (the kit's client sends it with the machine
	// token, as room_manage confirm), not an owner action: the owner decides a request with
	// RoomOwnerConfirmRequest and RoomOwnerDenyRequest (capability CapabilityRoomsOwner).
	// With CapabilityRoomsInvites it is always 403 (contract 1.7): a seat never approves a request.
	RouteRoomsRequestConfirm = "/v1/rooms/request/confirm"
	// RouteRoomsReact: POST, machine tier. Body ReactRoomRequest, reply RoomActionResponse.
	RouteRoomsReact = "/v1/rooms/react"
	// RouteRoomsWait: POST, machine tier (although it only waits). Body
	// WaitRoomRequest, reply WaitRoomResponse, held for at most
	// RoomWaitMaxSeconds (see WaitRoomResponse).
	RouteRoomsWait = "/v1/rooms/wait"
	// RouteRoomsRelayClaim: POST, machine tier. Body RelayClaimRequest, reply RelayClaimResponse
	// (see RelayClaimRequest for the rules a server follows).
	RouteRoomsRelayClaim = "/v1/rooms/relay/claim"
	// RouteRoomsRelayDone: POST, machine tier. Body RelayDonePayload; the reply body is not read
	// (see RelayDonePayload for the answers).
	RouteRoomsRelayDone = "/v1/rooms/relay/done"
	// RouteRoomsRelayStarted: POST, machine tier (contract 1.7). Body
	// RelayStartResult; the reply body is not read (see RelayStartResult).
	RouteRoomsRelayStarted = "/v1/rooms/relay/started"
	// RouteRoomsOwner: POST, admin tier or a human session (contract 1.5,
	// capability CapabilityRoomsOwner), with "/<action>" appended, one of the
	// RoomOwner* actions. Body RoomOwnerRequest, reply RoomOwnerResponse. An
	// action name the server does not define is 404.
	RouteRoomsOwner = "/v1/rooms/owner"
	// RoomsMessagesSuffix follows "/<id>" on RouteRooms: GET, read tier, the
	// transcript of one room (RoomMessagesResponse).
	RoomsMessagesSuffix = "/messages"

	// RouteMemory: POST, machine tier. The body is a bare JSON array of
	// MemoryPushEntry (the client sends one element). The reply has no body and
	// the client reads none: a server answers 201 for a new entry and 200
	// otherwise.
	// With "/<id>" appended (path-escaped) the GET, read tier, returns one
	// MemoryEntry, or 404 for an id the server does not hold. The id "search" is
	// taken by RouteMemorySearch.
	RouteMemory = "/v1/memory"
	// RouteMemorySearch: GET, read tier, with QuerySearch, QueryLimit and
	// optionally QueryRepo. Returns FleetMemorySearchResponse. A server may
	// answer 503 with a Retry-After header when it is at its cap of concurrent
	// searches or a search timed out; a client retries it after that delay and
	// does not treat it as a permanent refusal.
	RouteMemorySearch = "/v1/memory/search"

	// RouteApprovals: phone approval requests (contract 1.9, capability
	// CapabilityApprovals; the tiers, the states and the moves are in
	// approvals.go). A server without the capability answers 404 on it and on
	// every path under it, and a client sends none of them to such a server.
	// Every refusal is in the ErrorBody shape. Each method is checked in the
	// order given, and the first check that fails is the answer.
	//
	// POST, machine route (machine or admin tier). Body ApprovalUpload. Checks:
	//  1. Tier: no credential or an unknown one 401; the read tier or a session
	//     cookie alone 403.
	//  2. The body is not a JSON object of that type: 400.
	//  3. Binding: on the machine tier, a MachineID that is not the token's own
	//     machine is 403. On the admin tier, a MachineID that holds a machine
	//     token at that moment is 403, and nothing is stored or counted; the
	//     admin tier uploads only for a machine id with no token. A machine id
	//     holds a machine token when the server has issued one for it and the
	//     owner has not removed that machine from the server: a revoked, expired
	//     or never-used token still counts until then, and a server that cannot
	//     tell treats the id as holding one (403). Ids are compared as doc.go's
	//     "Machine identity" says. The server sets Approval.Uploader from the
	//     tier that passed this step.
	//  4. Shape and limits: a MachineID that breaks the machine identity rule
	//     (doc.go) is 400, and so is any field ApprovalUpload.Validate refuses
	//     (a CommandText that ApprovalCommandTextOK refuses included, and, from
	//     contract 1.10, a missing or malformed RPID or CredentialIDs), and an
	//     ExpiresAt more than ApprovalMaxTTLSeconds after the server's clock.
	//  5. State, in this order:
	//     a. A RequestID the server holds: an upload equal to the stored one in
	//        every field of ApprovalUpload (RPID and CredentialIDs included,
	//        the list entry by entry in order; unknown keys are ignored) is 200
	//        with the stored Approval as it reads now (a retry); any other is
	//        409. Neither changes or counts anything.
	//     b. A Challenge equal to that of any request the server holds under
	//        another RequestID: 409. One challenge is never on two requests.
	//     c. MachineID already has ApprovalMaxPendingPerMachine requests that
	//        read pending now and have the Uploader this upload would get: 409.
	//     d. The server received ApprovalMaxPerHour requests of MachineID with
	//        the Uploader this upload would get in the last 3600 seconds (by
	//        ReceivedAt; only stored new requests count, never a retry or a
	//        refusal): 429, with a Retry-After header of the
	//        whole seconds, at least 1, until the oldest of them is an hour old.
	//  Then it stores the request, pending (or expired, when its ExpiresAt is
	//  already at or before the server's clock), with ReceivedAt now and an
	//  empty MachineStatus, answers 201 with the Approval, and publishes
	//  StreamEventApprovals with the request id.
	//
	// GET, read route (read tier or above, or a session cookie). Query: optional
	// QueryMachineID (one machine's requests; a value that breaks the machine
	// identity rule is 400), QueryState (ApprovalListPending,
	// ApprovalListDecided or ApprovalListAll, the default; any other value is
	// 400) and QueryLimit (an integer from 1 to ApprovalListMaxLimit, default
	// ApprovalListDefaultLimit; anything else is 400). Checks: the tier (no
	// credential or an unknown one 401), then the query. Reply 200
	// ApprovalListResponse.
	//
	// With "/<id>" appended (the request id), GET, read route: the tier, then
	// 404 for an id the server does not hold. Reply 200 Approval.
	//
	// With "/<id>" + ApprovalsApproveSuffix, POST, person route. Body
	// ApprovalAssertion. Checks: the tier (the person tier, approvals.go); 404
	// for an id the server does not hold; 400 for a body that is not such a JSON
	// object or that ApprovalAssertion.Validate refuses; 409 when the request
	// does not read pending now (decided, or expired). Then it stores the
	// assertion exactly as sent, moves the request to approved with DecidedAt
	// now, answers 200 with the Approval and publishes StreamEventApprovals.
	// The state check and the move are one step. Approve is not repeatable:
	// a page that gets 409 reads the request (approvals.go).
	//
	// With "/<id>" + ApprovalsDenySuffix, POST, person route. Body
	// ApprovalDenyRequest ("{}" for none). The same checks in the same order
	// (ApprovalDenyRequest.Validate for the body). Then it moves the request to
	// denied with DecidedAt now and Reason, answers 200 with the Approval and
	// publishes StreamEventApprovals.
	//
	// With "/<id>" + ApprovalsStatusSuffix, POST, machine route. Body
	// ApprovalStatus. Checks: the tier (the machine tier only: no credential or
	// an unknown one 401; the read tier, the admin tier or a session cookie
	// alone 403); 404 for an id the server does not hold; 403 when the
	// request's MachineID is not the token's own machine; 400 for a body that
	// is not such a JSON object or that ApprovalStatus.Validate refuses; then
	// the state: a State equal to the request's state now is 204, changes
	// nothing and publishes nothing (a retry: the first status stands, so a
	// second "rejected" with another Check is dropped), and a move that
	// ApprovalMoveAllowed refuses for ApprovalByMachine is 409. Then it appends
	// the status to MachineStatus, moves the request (DecidedAt is set when it
	// leaves pending), answers 204 with no body, and publishes
	// StreamEventApprovals. A 409 means that the server's record differs from
	// the machine's; approvals.go says what the machine then does.
	//
	// Any other path under RouteApprovals is 404.
	RouteApprovals = "/v1/approvals"
	// ApprovalsApproveSuffix, ApprovalsDenySuffix and ApprovalsStatusSuffix
	// follow "/<id>" on RouteApprovals.
	ApprovalsApproveSuffix = "/approve"
	ApprovalsDenySuffix    = "/deny"
	ApprovalsStatusSuffix  = "/status"

	// RouteApprovalEnrolments: registering a person's passkey for one machine
	// (contract 1.9, CapabilityApprovals). The same rules as RouteApprovals: no
	// route without the capability, ErrorBody refusals, checks in the order
	// given. No wake event is published for an enrolment: the machine that asked
	// reads it back.
	//
	// POST, machine route. Body EnrolmentIntent. Checks, in the order of an
	// upload: the tier (the machine tier only, as for a status: the admin tier
	// is 403); 400 for a body that is not such a JSON object; 403 for a
	// MachineID that is not the token's own machine; 400 for a MachineID that
	// breaks the machine identity rule, a field EnrolmentIntent.Validate
	// refuses, or an ExpiresAt more than EnrolmentMaxTTLSeconds after the
	// server's clock; then the state, in this order:
	//  a. An EnrolmentID the server holds: 200 with the stored Enrolment when
	//     the intent is equal to the stored one in every field of
	//     EnrolmentIntent, and 409 otherwise. Neither counts anything.
	//  b. A RegChallenge or PopChallenge equal to either challenge of an
	//     enrolment the server holds under another EnrolmentID: 409.
	//  c. MachineID already has EnrolmentMaxOpenPerMachine enrolments that read
	//     open now: 409.
	//  d. The server received EnrolmentMaxPerHour enrolments of MachineID in the
	//     last 3600 seconds (by ReceivedAt; only stored new ones count): 429,
	//     with Retry-After as for an upload.
	// Then it stores the enrolment, open (or expired when its ExpiresAt is
	// already at or before the server's clock), with ReceivedAt now, and
	// answers 201 with the Enrolment. Enrolment ids and request ids are
	// separate: the same value may name one of each.
	//
	// With "/<id>" appended, GET, read route: the tier, then 404 for an id the
	// server does not hold. Reply 200 Enrolment, with the completion once a
	// person sent it.
	//
	// With "/<id>" + EnrolmentsCompleteSuffix, POST, person route. Body
	// EnrolmentCompletion. Checks: the person tier; 404; 400 for a body that is
	// not such a JSON object or that EnrolmentCompletion.Validate refuses; 409
	// when the enrolment does not read open now (completed, or expired). Then it
	// stores the completion exactly as sent, moves the enrolment to completed
	// with CompletedAt now and answers 200 with the Enrolment.
	//
	// Any other path under RouteApprovalEnrolments is 404.
	RouteApprovalEnrolments = "/v1/approval-enrolments"
	// EnrolmentsCompleteSuffix follows "/<id>" on RouteApprovalEnrolments.
	EnrolmentsCompleteSuffix = "/complete"
)
