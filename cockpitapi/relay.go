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
}

// RelayClaimResponse is the reply to POST RouteRoomsRelayClaim.
type RelayClaimResponse struct {
	Turns []RelayTurn `json:"turns"`
}

// RelayDonePayload reports a finished relay turn via POST RouteRoomsRelayDone.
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
// heartbeat that also claims pending turns. Every field is always sent; the
// lists are sent as [] rather than null when empty.
type RelayClaimRequest struct {
	Label          string   `json:"label"`
	MachineID      string   `json:"machine_id"`
	RelayStartedAt string   `json:"relay_started_at"`
	Repos          []string `json:"repos"`
	Runtimes       []string `json:"runtimes"`
}
