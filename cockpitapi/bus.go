package cockpitapi

// BusEnvelope is the wire representation of one bus message at RouteBusMessages.
//
// What a server sets as a message moves on, which the kit's CLI and MCP render
// (internal/bus Get) and the Cockpit web app shows on a message: a claim
// (RouteBusClaim) sets Status "in_progress", ClaimedBy to the claiming agent,
// ClaimedAt and LeaseUntil; a completion (RouteBusComplete) sets Status to the
// outcome ("done" or "failed"), CompletedAt, and ClaimedBy to the completing
// agent (the claimant, or for a message nobody claimed, the completer), and keeps
// ClaimedBy afterwards; the Note of a completion with outcome "failed" is stored
// as LastError.
// ID, ToProject and Subject are always sent, so the zero value serializes as
// empty strings for all three rather than omitting them.
type BusEnvelope struct {
	ID          string `json:"id"`
	FromProject string `json:"from_project,omitempty"`
	ToProject   string `json:"to_project"`
	FromSession string `json:"from_session,omitempty"`
	MachineID   string `json:"machine_id,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Subject     string `json:"subject"`
	Body        string `json:"body,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	ReadAt      string `json:"read_at,omitempty"`
	Status      string `json:"status,omitempty"`
	ToAgent     string `json:"to_agent,omitempty"`
	FromAgent   string `json:"from_agent,omitempty"`
	ClaimedBy   string `json:"claimed_by,omitempty"`
	ClaimedAt   string `json:"claimed_at,omitempty"`
	LeaseUntil  string `json:"lease_until,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
	Attempts    int    `json:"attempts,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// BusListResponse is the reply to GET RouteBusMessages.
//
// NextCursor is set when older messages remain; pass it as QueryCursor to read
// the next page. It is omitted when there is no further page, and a server
// that does not page never sets it. The list is ordered by the server's own
// arrival sequence, newest first (see QueryCursor), and is complete only when
// NextCursor is empty: a page can hold fewer messages than the limit asked for.
type BusListResponse struct {
	Messages   []BusEnvelope `json:"messages"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

// BusClaimResponse is the reply to POST RouteBusClaim. A server answers a lost
// claim race with HTTP 202 and Claimed == 0, plus the current Status and
// ClaimedBy; the client treats any Claimed other than 1 as a conflict.
type BusClaimResponse struct {
	Claimed   int    `json:"claimed"`
	Status    string `json:"status"`
	ClaimedBy string `json:"claimed_by"`
}

// BusClaimRequest is the body of POST RouteBusClaim. LeaseSeconds is omitted
// when the caller asks for the server's default lease.
type BusClaimRequest struct {
	Agent        string `json:"agent"`
	ID           string `json:"id"`
	LeaseSeconds int    `json:"lease_seconds,omitempty"`
}

// BusCompleteRequest is the body of POST RouteBusComplete. Outcome is "done"
// or "failed". Every field is always sent, including an empty Note.
type BusCompleteRequest struct {
	Agent   string `json:"agent"`
	ID      string `json:"id"`
	Note    string `json:"note"`
	Outcome string `json:"outcome"`
}

// BusReleaseRequest is the body of POST RouteBusRelease.
type BusReleaseRequest struct {
	Agent string `json:"agent"`
	ID    string `json:"id"`
}

// BusReadRequest is the body of POST RouteBusRead.
type BusReadRequest struct {
	IDs []string `json:"ids"`
}
