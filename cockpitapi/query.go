package cockpitapi

// Query-parameter names and fixed values used by the GET routes.
const (
	// QueryToProject filters bus messages by recipient project.
	QueryToProject = "to_project"
	// QueryID selects bus messages by exact id.
	QueryID = "id"
	// QueryIncludeRead, when "true", includes already-read bus messages.
	QueryIncludeRead = "include_read"
	// QueryToAgent filters bus messages by recipient agent.
	QueryToAgent = "to_agent"
	// QueryLimit bounds the number of results on RouteBusMessages,
	// RouteMemorySearch, the room messages route (RoomMessagesResponse) and
	// GET RouteApprovals.
	QueryLimit = "limit"
	// QuerySeat filters RouteRooms and RouteRoomsRequests by seat handle.
	QuerySeat = "seat"
	// QueryStatus filters bus messages by status, RouteRooms by room status and
	// RouteRoomsRequests by request status.
	QueryStatus = "status"
	// QuerySearch is the RouteMemorySearch query text.
	QuerySearch = "q"
	// QueryRepo restricts RouteMemorySearch to one repo.
	QueryRepo = "repo"
	// QueryCursor pages RouteBusMessages to older messages: it carries the
	// BusListResponse.NextCursor of the previous page, opaque and valid only
	// with the same other parameters. A server orders and pages a bus list by
	// its own arrival sequence, newest first; BusEnvelope.CreatedAt is data the
	// sending client reported and orders nothing. A list is complete only when
	// the reply carries no NextCursor: a server may cut a page by size and
	// return fewer rows than Limit. The kit client sends QueryCursor from
	// `opskit bus inbox --cursor` (internal/cockpit Client.ListBusMessagesPage);
	// BusListParams has no field for it.
	QueryCursor = "cursor"

	// QuerySinceSeq and QueryBeforeSeq select a page of the room messages route:
	// the messages with a seq above, or below, the value (RoomMessagesResponse).
	QuerySinceSeq  = "since_seq"
	QueryBeforeSeq = "before_seq"

	// QueryMachineID filters GET RouteApprovals by the requests' machine_id
	// (contract 1.9).
	QueryMachineID = "machine_id"
	// QueryState filters GET RouteApprovals by state: ApprovalListPending,
	// ApprovalListDecided or ApprovalListAll (contract 1.9).
	QueryState = "state"

	// QueryTrue is the value sent for boolean parameters such as QueryIncludeRead.
	QueryTrue = "true"
	// RoomStatusClosed is the QueryStatus value that lists closed rooms on RouteRooms.
	RoomStatusClosed = "closed"
	// RequestStatusAll is the QueryStatus value that lists requests in every
	// state on RouteRoomsRequests.
	RequestStatusAll = "all"
)

// BusListParams is the filter for GET RouteBusMessages. A client sends a
// parameter only when its field is set: strings when non-empty, IncludeRead
// as QueryTrue when true, and Limit when positive (zero and negative limits
// are never sent). Project maps to QueryToProject and Agent to QueryToAgent.
//
// Status "open" lists the messages that are not finished: those "unread" and
// those "in_progress". A V2 server applies IncludeRead to Status "unread" and
// "open" as the kit's
// local store does: they hide already-read messages unless IncludeRead is set,
// and an empty Status does the same. The legacy server instead let "unread" and
// "open" bypass that default and return already-read messages, so a client
// that wants only unread messages omits Status and filters the reply itself,
// which is correct against both. A V2 server's Agent filter returns the
// messages addressed to that agent and the unaddressed ones.
type BusListParams struct {
	Project     string
	ID          string
	IncludeRead bool
	Status      string
	Agent       string
	Limit       int
}
