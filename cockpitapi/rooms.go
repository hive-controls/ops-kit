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

// SeatInfo describes a registered room seat.
type SeatInfo struct {
	Handle    string `json:"handle"`
	Alias     string `json:"alias,omitempty"`
	Model     string `json:"model,omitempty"`
	Repo      string `json:"repo,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
	Runtime   string `json:"runtime,omitempty"`
	Lane      string `json:"lane,omitempty"`
}

// TakeSeatResponse is the reply to POST RouteRoomsSeatsTake. Created is a
// pointer so that absent (the server did not say) differs from false.
type TakeSeatResponse struct {
	Seat    SeatInfo `json:"seat"`
	Created *bool    `json:"created,omitempty"`
	Renamed string   `json:"renamed,omitempty"`
}

// RoomSummary describes one room in GET RouteRooms or RouteRoomsListed.
type RoomSummary struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Purpose       string     `json:"purpose,omitempty"`
	State         string     `json:"state,omitempty"`
	Status        string     `json:"status,omitempty"`
	WaitingReason string     `json:"waiting_reason,omitempty"`
	MemberCount   int        `json:"member_count,omitempty"`
	Members       []SeatInfo `json:"members,omitempty"`
}

// RoomListResponse is the reply to GET RouteRooms and RouteRoomsListed.
type RoomListResponse struct {
	Rooms []RoomSummary `json:"rooms"`
}

// ReadRoomRequest queries unread or peeked messages in one room. SinceSeq is a
// pointer so that absent differs from 0: a non-nil pointer is always sent,
// including zero and negative values.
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

// RoomMessageRecord is one structured room message.
type RoomMessageRecord struct {
	Seq    int    `json:"seq"`
	Author string `json:"author,omitempty"`
	Doing  string `json:"doing,omitempty"`
	Body   string `json:"body,omitempty"`
	Text   string `json:"text,omitempty"`
	At     string `json:"at,omitempty"`
}

// RoomBrief is a room's stored briefing object.
type RoomBrief struct {
	Summary   string `json:"summary,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// RoomDetailResponse is the reply to GET RouteRooms + "/<id>".
type RoomDetailResponse struct {
	Room    RoomSummary `json:"room"`
	Brief   *RoomBrief  `json:"brief,omitempty"`
	Members []SeatInfo  `json:"members,omitempty"`
}

// ReadRoomResponse is the reply to POST RouteRoomsRead.
type ReadRoomResponse struct {
	Text     string              `json:"text,omitempty"`
	Messages []RoomMessageRecord `json:"messages,omitempty"`
	Pins     []RoomPinLine       `json:"pins,omitempty"`
	Watcher  *WatcherInfo        `json:"watcher,omitempty"`
}

// PostRoomRequest posts a room message; ID makes the post idempotent. ID, Text
// and Doing are always sent, so an unset Doing is sent as "doing":"".
type PostRoomRequest struct {
	RoomTarget
	ID    string `json:"id"`
	Text  string `json:"text"`
	Doing string `json:"doing"`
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
type RequestRoomPayload struct {
	RoomTarget
	Kind    string   `json:"kind"`
	Name    string   `json:"name,omitempty"`
	Purpose string   `json:"purpose,omitempty"`
	Members []string `json:"members,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// RequestRoomResponse is the reply to POST RouteRoomsRequest.
type RequestRoomResponse struct {
	Request   RoomRequestSummary `json:"request"`
	Duplicate bool               `json:"duplicate,omitempty"`
	Watcher   *WatcherInfo       `json:"watcher,omitempty"`
}

// RoomRequestSummary describes one item in GET RouteRoomsRequests.
type RoomRequestSummary struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	Kind        string `json:"kind"`
	Room        string `json:"room,omitempty"`
	RoomName    string `json:"room_name,omitempty"`
	Name        string `json:"name,omitempty"`
	ApprovedVia string `json:"approved_via,omitempty"`
	ResultRoom  string `json:"result_room,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// RoomRequestListResponse is the reply to GET RouteRoomsRequests.
type RoomRequestListResponse struct {
	Requests []RoomRequestSummary `json:"requests"`
}

// WaitRoomResponse is the reply to POST RouteRoomsWait.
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
