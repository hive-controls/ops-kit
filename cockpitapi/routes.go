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
)
