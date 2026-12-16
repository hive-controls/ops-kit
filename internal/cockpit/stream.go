package cockpit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// StreamStateFilename records the wake stream's connection state under <data-dir>.
const StreamStateFilename = "stream-state.json"

// BuildStreamURL turns a configured base (or a full stream URL) into the wake
// stream URL: the stream route is appended unless the path already ends in it.
func BuildStreamURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("empty stream url")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/stream") {
		return trimmed, nil
	}
	return trimmed + cockpitapi.RouteFleetEventsStream, nil
}

// StreamURL is the wake stream URL for cfg (ADR-0007 Decision 5.4): an explicit
// stream_url wins; otherwise it is derived from the API URL (cockpit_url or
// api_url). ResolveConfig fills the API URL from the ingest URL, so a profile
// that sets only ingest_url still derives one. It is "" when neither is set.
func StreamURL(cfg Config) (string, error) {
	for _, base := range []string{cfg.StreamURL, cfg.APIURL} {
		if strings.TrimSpace(base) != "" {
			return BuildStreamURL(base)
		}
	}
	return "", nil
}

// NewStreamRequest is the one construction of a wake stream request, for the
// daemon and the conformance suite alike: GET streamURL with the bearer token (no
// Authorization header when token is empty), "Accept: text/event-stream", and
// "Last-Event-ID" when lastEventID is not empty.
func NewStreamRequest(ctx context.Context, streamURL, token, lastEventID string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, streamURL, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "text/event-stream")
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	return req, nil
}

// StreamHTTPClient is the client's HTTP client with no overall timeout, which a
// stream that stays open needs. A redirect is never followed: Go would resend the
// Authorization header to a target on the same host with another port or scheme.
func (c *Client) StreamHTTPClient() *http.Client {
	hc := *c.HTTPClient()
	hc.Timeout = 0
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hc
}

// MachineToken resolves and caches the machine (ingest tier) bearer token, the
// credential the wake stream is authenticated with (ADR-0007 Decision 5.3).
func (c *Client) MachineToken(ctx context.Context) (string, error) {
	if c == nil {
		return "", ErrUnconfigured
	}
	return c.getToken(ctx, true, false)
}

// RefreshMachineToken clears any cached machine token and resolves a fresh one.
func (c *Client) RefreshMachineToken(ctx context.Context) (string, error) {
	if c == nil {
		return "", ErrUnconfigured
	}
	return c.getToken(ctx, true, true)
}

// Stream outcomes: a closed set recorded in stream-state.json. They carry no
// free text, no URL and no response body.
const (
	// StreamConnecting: the daemon is trying to connect, with the credential named.
	StreamConnecting = "connecting"
	// StreamConnected: the stream is open.
	StreamConnected = "connected"
	// StreamUnreachable: not connected; the daemon is reconnecting with backoff.
	StreamUnreachable = "unreachable"
	// StreamRefusedAuth: the server refused the last credential (401, 403); the
	// daemon has stopped streaming for this run and polls.
	StreamRefusedAuth = "refused_auth"
	// StreamNotServed: the server has no stream route (404, or a redirect, which is
	// never followed); the daemon has stopped streaming for this run and polls.
	StreamNotServed = "not_served"
)

// ValidStreamOutcome reports whether s is one of the closed outcome classes.
func ValidStreamOutcome(s string) bool {
	switch s {
	case StreamConnecting, StreamConnected, StreamUnreachable, StreamRefusedAuth, StreamNotServed:
		return true
	}
	return false
}

// EndsStreaming reports whether the outcome means the daemon has stopped
// streaming for this run (it polls); the other outcomes are a daemon that is
// connected, connecting or reconnecting.
func EndsStreaming(outcome string) bool {
	return outcome == StreamRefusedAuth || outcome == StreamNotServed
}

// Stream credentials: the kinds the daemon records. The machine credential is
// the only one here; a credential the daemon may fall back to registers its own.
const StreamCredentialMachine = "machine"

var streamCredentialLabels = map[string]string{StreamCredentialMachine: "machine credential"}

// ValidStreamCredential reports whether s is a credential kind the daemon records.
func ValidStreamCredential(s string) bool {
	_, ok := streamCredentialLabels[s]
	return ok
}

// StreamCredentialLabel names a recorded credential kind for a human.
func StreamCredentialLabel(kind string) string {
	if l, ok := streamCredentialLabels[kind]; ok {
		return l
	}
	return "credential"
}

// StreamFutureSkew is how far in the future a recorded stream timestamp may be
// before it is read as a clock that differs from the daemon's.
const StreamFutureSkew = 30 * time.Second

// StreamState is the daemon's record of its wake stream. It holds no token, no
// URL query and no event content: only the sanitized stream address, the closed
// outcome, the credential kind and timestamps.
type StreamState struct {
	ServerURL   string
	Outcome     string    // one of the Stream* outcomes
	Credential  string    // the credential kind in use or being tried, "" before the first attempt
	ConnectedAt time.Time // zero unless the stream was connected
	LastSeenAt  time.Time // the last line of any kind (event, comment) received on the current connection
	UpdatedAt   time.Time
	// Refusal is the status the server answered when Outcome is StreamRefusedAuth.
	Refusal CredentialRefusal
}

// ClockDiffers reports whether a recorded timestamp lies further in the future
// than StreamFutureSkew at now.
func (s StreamState) ClockDiffers(now time.Time) bool {
	return s.ConnectedAt.After(now.Add(StreamFutureSkew)) || s.LastSeenAt.After(now.Add(StreamFutureSkew))
}

// LastActivity is the latest of the connection time and the last line received.
func (s StreamState) LastActivity() time.Time {
	if s.LastSeenAt.Before(s.ConnectedAt) {
		return s.ConnectedAt
	}
	return s.LastSeenAt
}

// Live reports whether the state says the stream is connected and the server
// was heard from, or the connection made, no longer than window before now. A
// state whose timestamps are in the future beyond StreamFutureSkew is not live.
func (s StreamState) Live(now time.Time, window time.Duration) bool {
	if s.Outcome != StreamConnected || s.ClockDiffers(now) {
		return false
	}
	ref := s.LastActivity()
	if ref.IsZero() {
		return false
	}
	return now.Sub(ref) <= window
}

type streamStateFile struct {
	Version     int    `json:"version"`
	ServerURL   string `json:"server_url"`
	Outcome     string `json:"outcome"`
	Credential  string `json:"credential,omitempty"`
	ConnectedAt string `json:"connected_at,omitempty"`
	LastSeenAt  string `json:"last_seen_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	CredentialRefusal
}

// SanitizeStreamURL reduces a stream URL to scheme, host and path: userinfo,
// query and fragment are dropped, so the result can be logged or recorded
// without carrying a credential. It is "" for a URL it cannot parse.
func SanitizeStreamURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return normalizeBaseURL((&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String())
}

func fmtStreamTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// WriteStreamState records the stream state in <dataDir>/stream-state.json
// (0600, atomic). Outcome must be one of the Stream* classes.
func WriteStreamState(dataDir string, st StreamState) error {
	if !ValidStreamOutcome(st.Outcome) {
		return errors.New("cockpit: invalid stream outcome")
	}
	if st.Credential != "" && !ValidStreamCredential(st.Credential) {
		return errors.New("cockpit: invalid stream credential")
	}
	return writeStateFile(dataDir, StreamStateFilename, streamStateFile{
		Version:           stateFileVersion,
		ServerURL:         SanitizeStreamURL(st.ServerURL),
		Outcome:           st.Outcome,
		Credential:        st.Credential,
		ConnectedAt:       fmtStreamTime(st.ConnectedAt),
		LastSeenAt:        fmtStreamTime(st.LastSeenAt),
		UpdatedAt:         fmtStreamTime(st.UpdatedAt),
		CredentialRefusal: refusalIf(st.Outcome == StreamRefusedAuth, st.Refusal),
	})
}

var (
	// ErrStreamStateMissing: no state was recorded for this stream URL.
	ErrStreamStateMissing = errors.New("cockpit: no stream state recorded")
	// ErrStreamStateUnreadable: a state file exists but is corrupt, oversized,
	// carries an unknown version or outcome, or is not a regular file path.
	ErrStreamStateUnreadable = errors.New("cockpit: stream state file is unreadable")
)

// ReadStreamState reads <dataDir>/stream-state.json. The error is
// ErrStreamStateMissing when there is no file or it was recorded for a different
// stream URL, and ErrStreamStateUnreadable when a file exists but cannot be
// trusted. An unknown credential name is dropped.
func ReadStreamState(dataDir, streamURL string) (StreamState, error) {
	var f streamStateFile
	if !readStateFile(dataDir, StreamStateFilename, &f) {
		if strings.TrimSpace(dataDir) != "" {
			if _, err := os.Lstat(filepath.Join(dataDir, StreamStateFilename)); err == nil {
				return StreamState{}, ErrStreamStateUnreadable
			}
		}
		return StreamState{}, ErrStreamStateMissing
	}
	if f.Version != stateFileVersion || !ValidStreamOutcome(f.Outcome) || f.ServerURL == "" {
		return StreamState{}, ErrStreamStateUnreadable
	}
	if f.ServerURL != SanitizeStreamURL(streamURL) {
		return StreamState{}, ErrStreamStateMissing
	}
	st := StreamState{ServerURL: f.ServerURL, Outcome: f.Outcome}
	if ValidStreamCredential(f.Credential) {
		st.Credential = f.Credential
	}
	parse := func(s string) time.Time {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}
		}
		return t
	}
	st.ConnectedAt = parse(f.ConnectedAt)
	st.LastSeenAt = parse(f.LastSeenAt)
	st.UpdatedAt = parse(f.UpdatedAt)
	if st.Outcome == StreamRefusedAuth {
		st.Refusal = f.CredentialRefusal.sanitized()
	}
	return st, nil
}
