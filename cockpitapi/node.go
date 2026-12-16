package cockpitapi

// Node inventory: what a daemon pushes to a Cockpit server with POST
// RouteFleetNodes, and what the server returns from GET RouteFleetNodes.
//
// The pushed inventory is the daemon's local snapshot with every absolute local
// path removed, so a fleet instance never learns a machine's directory layout.
// The full local form stays on the daemon's loopback API and is not part of
// this contract. All timestamps are RFC 3339 in UTC.

// Doctor check statuses, as reported by `opskit doctor`.
const (
	DoctorStatusPass = "pass"
	DoctorStatusWarn = "warn"
	DoctorStatusFail = "fail"
	DoctorStatusSkip = "skip"
)

// Mechanism states of a doctor check: how far a mechanism is from working.
const (
	MechanismAbsent       = "absent"
	MechanismPresentInert = "present-inert"
	MechanismArmed        = "armed"
	MechanismLive         = "live"
)

// NodePushRequest is the body of POST RouteFleetNodes. Label is the same
// operator-chosen machine label the daemon sends on RouteRoomsRelayClaim; it is
// omitted when none is configured. Doctor is omitted when the daemon has no
// summary yet, for example when the first push happens before the doctor run
// finishes or the run timed out.
type NodePushRequest struct {
	Label     string         `json:"label,omitempty"`
	Inventory NodeInventory  `json:"inventory"`
	Doctor    *DoctorSummary `json:"doctor,omitempty"`
}

// NodeInventory is the pushed workstation snapshot. Version is the version of
// this document, 1 today. MachineID is omitted when the daemon has none;
// the server then uses the machine id its token is bound to.
type NodeInventory struct {
	Version       int                   `json:"version"`
	MachineID     string                `json:"machine_id,omitempty"`
	OpskitVersion string                `json:"opskit_version,omitempty"`
	Commit        string                `json:"commit,omitempty"`
	OS            string                `json:"os"`
	Arch          string                `json:"arch"`
	UpdateCheck   *InventoryUpdateCheck `json:"update_check,omitempty"`
	Overlays      []OverlayInventory    `json:"overlays,omitempty"`
	Repos         []RepoInventory       `json:"repos,omitempty"`
	CollectedAt   string                `json:"collected_at"`
}

// InventoryUpdateCheck is the result of the daemon's last release check.
type InventoryUpdateCheck struct {
	CheckedAt       string `json:"checked_at"`
	CurrentVersion  string `json:"current_version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	Prerelease      bool   `json:"prerelease,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
}

// InventoryNameRule is stated here once, for the Name of an OverlayInventory and
// the Slug of a RepoInventory, so a server author and the kit read the same
// sentence. A name is 1 to 128 characters (Unicode code points, valid UTF-8);
// contains none of "/", "\" and ":", no control character (category Cc), no
// U+FFFD, and no format character (category Cf) except U+200C (zero width
// non-joiner, ordinary Persian spelling) and U+200D (zero width joiner, emoji
// sequences); and is not "." or "..". A server refuses the whole push (400) when
// one name breaks the rule, so the kit skips that one item and pushes the rest.

// OverlayInventory summarizes one overlay declared in the machine's profile.
// It has no path. Name follows the name rule above.
type OverlayInventory struct {
	Name              string `json:"name"`
	Enabled           bool   `json:"enabled"`
	TrustedAdoptRules bool   `json:"trusted_adopt_rules,omitempty"`
	Exists            bool   `json:"exists"`
	HeadCommit        string `json:"head_commit,omitempty"`
}

// RepoInventory summarizes one enrolled repository. It has no root path; Slug
// identifies the repository and follows the name rule above.
type RepoInventory struct {
	Slug       string `json:"slug"`
	Projection string `json:"projection,omitempty"`
	PublicRepo bool   `json:"public_repo,omitempty"`
	Exists     bool   `json:"exists"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// DoctorSummary is a machine's `opskit doctor` result reduced to what is safe
// to share: counts and per-check id, status and mechanism state, with no
// message text, which can contain local paths. GeneratedAt is when the doctor
// ran on the machine, not when the server received it.
type DoctorSummary struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Summary       DoctorCounts  `json:"summary"`
	Checks        []DoctorCheck `json:"checks"`
}

// DoctorCounts tallies the statuses of the checks of a DoctorSummary.
type DoctorCounts struct {
	Total int `json:"total"`
	Pass  int `json:"pass"`
	Warn  int `json:"warn"`
	Fail  int `json:"fail"`
	Skip  int `json:"skip"`
}

// DoctorCheck is one check result. Status is one of the DoctorStatus*
// constants. Mechanism is one of the Mechanism* constants and is omitted for a
// check that does not report one.
type DoctorCheck struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	Mechanism string `json:"mechanism,omitempty"`
}

// Node is one machine in the fleet, as returned by GET RouteFleetNodes.
//
// LastSeen is the server time of the machine's latest authenticated contact of
// any kind, shown as "last contact" and never used as health.
// InventoryReceivedAt is the server time of the latest inventory push; the
// inventory is stale when that is older than 2 x InventoryMaxPushInterval.
// Label is the operator-chosen text the machine pushed, shown as-is; a UI shows
// the MachineID alone when it is empty. Inventory, Doctor and
// InventoryReceivedAt are absent for a machine that has not pushed, and Doctor
// is also absent when its push carried no summary. The machine reports
// Inventory.CollectedAt and Doctor.GeneratedAt itself; only InventoryReceivedAt
// and LastSeen are times the server observed.
type Node struct {
	MachineID           string         `json:"machine_id"`
	Label               string         `json:"label,omitempty"`
	LastSeen            string         `json:"last_seen"`
	InventoryReceivedAt string         `json:"inventory_received_at,omitempty"`
	Inventory           *NodeInventory `json:"inventory,omitempty"`
	Doctor              *DoctorSummary `json:"doctor,omitempty"`
}

// NodeListResponse is the reply to GET RouteFleetNodes. It is not paged, so a
// server bounds the fleet it lists; a client does not assume the list names
// every machine of the fleet.
type NodeListResponse struct {
	Nodes []Node `json:"nodes"`
}
