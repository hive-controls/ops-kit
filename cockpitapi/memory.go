package cockpitapi

// FleetMemoryHit is one semantic or hybrid search hit from GET RouteMemorySearch.
// Score is always sent, so a hit with no score serializes as "score":0.
// CreatedAt, Kind and Tags are sent only when the server stores them. Kind is
// the pushed MemoryPushEntry.Subtype. MachineLabel is the node registry's
// current label for MachineID, empty when the machine has no registry record; it
// is not the machine_label the pusher sent.
//
// Truncated is set by a server when it shortened the text of this hit (its
// narrative or body) to keep the search answer small. A client must fetch the
// entry by id (GET RouteMemory with "/<id>" appended, which returns the whole
// MemoryEntry) before it presents the hit as complete. Truncated is omitted
// when the hit is whole, so a server that never shortens does not send it;
// MemoryEntry has no such field because it is never shortened.
type FleetMemoryHit struct {
	ID           string   `json:"id"`
	OriginID     string   `json:"origin_id,omitempty"`
	ContentHash  string   `json:"content_hash,omitempty"`
	Title        string   `json:"title,omitempty"`
	Repo         string   `json:"repo,omitempty"`
	Project      string   `json:"project,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Narrative    string   `json:"narrative,omitempty"`
	Body         string   `json:"body,omitempty"`
	TopType      string   `json:"top_type,omitempty"`
	Action       string   `json:"action,omitempty"`
	MachineID    string   `json:"machine_id,omitempty"`
	MachineLabel string   `json:"machine_label,omitempty"`
	SupersededBy string   `json:"superseded_by,omitempty"`
	CreatedAt    string   `json:"created_at,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Score        float64  `json:"score"`
	Truncated    bool     `json:"truncated,omitempty"`
}

// MemoryEntry is the reply to GET RouteMemory with "/<id>" appended: one stored
// memory entry. It has the fields of FleetMemoryHit without Score, in the same
// order; a test keeps the two in step. Kind is the pushed
// MemoryPushEntry.Subtype. MachineLabel is the node registry's current label for
// MachineID (see FleetMemoryHit). Every field except ID is omitted when empty.
type MemoryEntry struct {
	ID           string   `json:"id"`
	OriginID     string   `json:"origin_id,omitempty"`
	ContentHash  string   `json:"content_hash,omitempty"`
	Title        string   `json:"title,omitempty"`
	Repo         string   `json:"repo,omitempty"`
	Project      string   `json:"project,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Narrative    string   `json:"narrative,omitempty"`
	Body         string   `json:"body,omitempty"`
	TopType      string   `json:"top_type,omitempty"`
	Action       string   `json:"action,omitempty"`
	MachineID    string   `json:"machine_id,omitempty"`
	MachineLabel string   `json:"machine_label,omitempty"`
	SupersededBy string   `json:"superseded_by,omitempty"`
	CreatedAt    string   `json:"created_at,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Tags         []string `json:"tags,omitempty"`
}

// FleetMemorySearchResponse is the reply to GET RouteMemorySearch.
type FleetMemorySearchResponse struct {
	Results []FleetMemoryHit `json:"results"`
}

// MemoryPushEntry is one entry of the bare JSON array posted to RouteMemory.
// ContentHash is opaque to a server, which stores and returns it and does not
// use it to decide that a push changed nothing; there is no SupersededBy here,
// only a server sets that; MachineLabel is not used for display and a server may
// ignore it (a reader gets the node registry's label for MachineID).
// Field sizes are bounded by the Memory*Max constants (limits.go).
// Every key is always sent. Tags is sent as null when nil and as [] when
// empty but non-nil.
type MemoryPushEntry struct {
	Action       string   `json:"action"`
	Body         string   `json:"body"`
	ContentHash  string   `json:"content_hash"`
	CreatedAt    string   `json:"created_at"`
	ID           string   `json:"id"`
	MachineID    string   `json:"machine_id"`
	MachineLabel string   `json:"machine_label"`
	Narrative    string   `json:"narrative"`
	OriginID     string   `json:"origin_id"`
	Repo         string   `json:"repo"`
	Runtime      string   `json:"runtime"`
	Scope        string   `json:"scope"`
	Subtype      string   `json:"subtype"`
	Summary      string   `json:"summary"`
	Tags         []string `json:"tags"`
	ThreadID     string   `json:"thread_id"`
	TopType      string   `json:"top_type"`
}
