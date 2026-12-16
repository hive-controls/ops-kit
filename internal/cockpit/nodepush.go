package cockpit

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

const (
	// PushStateFilename records the node inventory push state under <data-dir>.
	PushStateFilename = "inventory-push.json"
	// DefaultNodePushTimeout is the deadline of one node inventory push.
	DefaultNodePushTimeout = 5 * time.Second
)

// PushNode posts the node inventory to POST /v1/fleet/nodes on the Ingest base
// URL with the machine credential, bounded by Config.NodePushTimeout (default
// DefaultNodePushTimeout). A non-2xx reply is an *APIError.
func (c *Client) PushNode(ctx context.Context, req cockpitapi.NodePushRequest) error {
	timeout := c.cfg.NodePushTimeout
	if timeout <= 0 {
		timeout = DefaultNodePushTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteFleetNodes, req, nil)
}

// MachineCredentialAvailable reports whether a machine (ingest) token resolves.
// It never returns the token.
func (c *Client) MachineCredentialAvailable(ctx context.Context) bool {
	if c == nil {
		return false
	}
	tok, err := c.getToken(ctx, true, false)
	return err == nil && tok != ""
}

// Push outcome classes: a closed set recorded in inventory-push.json for every
// attempt. They carry no free text and no response body, so the file and doctor
// can name the cause without echoing anything a server sent.
const (
	// PushAcknowledged: the server accepted the document.
	PushAcknowledged = "acknowledged"
	// PushNotServed: the server does not serve node inventory (404, or a full
	// meta that does not advertise the capability).
	PushNotServed = "not_served"
	// PushRefusedAuth: the server did not accept the credential (401, 403).
	PushRefusedAuth = "refused_auth"
	// PushRefused: the server refused the document (another 4xx).
	PushRefused = "refused"
	// PushIncompatible: the contract MAJOR differs, so nothing was sent.
	PushIncompatible = "incompatible"
	// PushUnreachable: transport failure, timeout, 5xx, 408 or 429.
	PushUnreachable = "unreachable"
)

// ValidPushOutcome reports whether s is one of the closed outcome classes.
func ValidPushOutcome(s string) bool {
	switch s {
	case PushAcknowledged, PushNotServed, PushRefusedAuth, PushRefused, PushIncompatible, PushUnreachable:
		return true
	}
	return false
}

// PushRetryHorizon is the longest a running daemon goes between two push
// attempts after one that did not end in an acknowledgement: the retry backoff
// is at most ten minutes, a Retry-After and every other wait are capped at the
// push interval, and the slack covers one attempt's own deadlines. A recorded
// failure older than this was not retried by a running daemon.
const PushRetryHorizon = cockpitapi.InventoryMaxPushInterval + 5*time.Minute

// MaxAckFutureSkew is how far in the future an acknowledgement may be dated
// before it is treated as absent (the clock went backwards since it was written).
const MaxAckFutureSkew = 5 * time.Minute

// PushState is the node inventory push record: the last acknowledged document
// (Digest, AcknowledgedAt) and the last attempt of any outcome.
type PushState struct {
	ServerURL      string
	Digest         string
	AcknowledgedAt time.Time // zero when nothing has been acknowledged
	LastAttemptAt  time.Time // zero when the file predates attempt recording
	Outcome        string    // one of the Push* classes, "" when unknown
	// Refusal is what the Cockpit said when Outcome is PushRefusedAuth.
	Refusal CredentialRefusal
}

// LastAttemptAcknowledged reports whether the last attempt recorded ended in an
// acknowledgement (or the file predates outcome recording). When it did not, the
// acknowledged document is no evidence that the server is current, so a push is
// due whatever its digest and age say.
func (s PushState) LastAttemptAcknowledged() bool {
	return s.Outcome == "" || s.Outcome == PushAcknowledged
}

// AckAge returns how long ago the last acknowledgement was made at now. ok is
// false when there is none, or when it is dated more than MaxAckFutureSkew in
// the future: such an acknowledgement is treated as absent by every consumer.
func (s PushState) AckAge(now time.Time) (age time.Duration, ok bool) {
	if s.Digest == "" || s.AcknowledgedAt.IsZero() {
		return 0, false
	}
	age = now.Sub(s.AcknowledgedAt)
	if age < -MaxAckFutureSkew {
		return 0, false
	}
	if age < 0 {
		age = 0
	}
	return age, true
}

type pushStateFile struct {
	Version        int    `json:"version"`
	ServerURL      string `json:"server_url"`
	Digest         string `json:"digest,omitempty"`
	AcknowledgedAt string `json:"acknowledged_at,omitempty"`
	LastAttemptAt  string `json:"last_attempt_at,omitempty"`
	Outcome        string `json:"outcome,omitempty"`
	CredentialRefusal
}

// WritePushState records an acknowledged push (outcome "acknowledged") in
// <dataDir>/inventory-push.json (0600, atomic).
func WritePushState(dataDir string, st PushState) error {
	return writeStateFile(dataDir, PushStateFilename, pushStateFile{
		Version:        stateFileVersion,
		ServerURL:      normalizeBaseURL(st.ServerURL),
		Digest:         st.Digest,
		AcknowledgedAt: st.AcknowledgedAt.UTC().Format(time.RFC3339),
		LastAttemptAt:  st.AcknowledgedAt.UTC().Format(time.RFC3339),
		Outcome:        PushAcknowledged,
	})
}

// WritePushAttempt records a failed or skipped attempt without disturbing the
// last acknowledgement (digest and time), which are kept when the file belongs
// to the same server. outcome must be a Push* class other than acknowledged;
// refusal is recorded only for PushRefusedAuth.
func WritePushAttempt(dataDir, serverURL, outcome string, at time.Time, refusal CredentialRefusal) error {
	if !ValidPushOutcome(outcome) || outcome == PushAcknowledged {
		return errors.New("cockpit: invalid push attempt outcome")
	}
	next := pushStateFile{
		Version:       stateFileVersion,
		ServerURL:     normalizeBaseURL(serverURL),
		LastAttemptAt: at.UTC().Format(time.RFC3339),
		Outcome:       outcome,
	}
	if outcome == PushRefusedAuth {
		next.CredentialRefusal = refusal.sanitized()
	}
	if prev, ok := ReadPushState(dataDir, serverURL); ok && prev.Digest != "" && !prev.AcknowledgedAt.IsZero() {
		next.Digest = prev.Digest
		next.AcknowledgedAt = prev.AcknowledgedAt.UTC().Format(time.RFC3339)
	}
	return writeStateFile(dataDir, PushStateFilename, next)
}

// ReadPushState reads <dataDir>/inventory-push.json. ok is false when the file
// is missing, unreadable, corrupt, oversized, or recorded for a different
// server URL; the caller then behaves as if nothing was ever attempted. A file
// with no acknowledgement is ok with a zero AcknowledgedAt (see AckAge). An
// unknown outcome string is dropped to "".
func ReadPushState(dataDir, serverURL string) (PushState, bool) {
	var f pushStateFile
	if !readStateFile(dataDir, PushStateFilename, &f) {
		return PushState{}, false
	}
	if f.ServerURL == "" || f.ServerURL != normalizeBaseURL(serverURL) {
		return PushState{}, false
	}
	st := PushState{ServerURL: f.ServerURL}
	if f.Digest != "" {
		if at, err := time.Parse(time.RFC3339, f.AcknowledgedAt); err == nil {
			st.Digest, st.AcknowledgedAt = f.Digest, at
		}
	}
	if at, err := time.Parse(time.RFC3339, f.LastAttemptAt); err == nil {
		st.LastAttemptAt = at
	}
	if ValidPushOutcome(f.Outcome) {
		st.Outcome = f.Outcome
	}
	if st.Outcome == PushRefusedAuth {
		st.Refusal = f.CredentialRefusal.sanitized()
	}
	if st.Digest == "" && st.LastAttemptAt.IsZero() {
		return PushState{}, false
	}
	return st, true
}
