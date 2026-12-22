// Package cockpit implements the typed HTTP client for the Cockpit server's
// API and Ingest services, supporting live cross-machine Bus v2, Chat Rooms,
// relay claim/done, and Fleet Memory search/push with standalone offline fallback.
package cockpit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/store"
)

const (
	defaultHTTPTimeout       = 20 * time.Second
	defaultRedeliverBudget   = 3 * time.Second
	maxResponseBodyBytes     = 4 << 20
	errNoTokenPrefix         = "no Cockpit token configured"
	testModeEnvVar           = "OPSKIT_TEST_MODE"
	apiURLEnvVar             = "OPSKIT_COCKPIT_API_URL"
	ingestURLEnvVar          = "OPSKIT_COCKPIT_INGEST_URL"
	streamURLEnvVar          = "OPSKIT_COCKPIT_STREAM_URL"
	machineIDEnvVar          = "OPSKIT_COCKPIT_MACHINE_ID"
	labelEnvVar              = "OPSKIT_COCKPIT_LABEL"
	readTokenRefEnvVar       = "OPSKIT_COCKPIT_READ_TOKEN_REF"
	ingestTokenRefEnvVar     = "OPSKIT_COCKPIT_INGEST_TOKEN_REF"
	adminTokenRefEnvVar      = "OPSKIT_COCKPIT_ADMIN_TOKEN_REF"
	directReadTokenEnvVar    = "OPSKIT_COCKPIT_READ_TOKEN"
	directIngestTokenEnvVar  = "OPSKIT_COCKPIT_INGEST_TOKEN"
	directAdminTokenEnvVar   = "OPSKIT_COCKPIT_ADMIN_TOKEN"
	legacyIngestURLEnvVar    = "CLAUDE_OPS_INGEST_URL"
	legacyAPIURLEnvVar       = "CLAUDE_OPS_API_URL"
	legacyDirectWriteEnvVar  = "CLAUDE_OPS_DROPLET_TOKEN"
	legacyDirectReadEnvVar   = "CLAUDE_OPS_READ_TOKEN"
	redeliverDefaultBatchLim = 50
)

var (
	// ErrUnconfigured indicates no Cockpit API/Ingest URL is configured on this machine.
	ErrUnconfigured = errors.New("cockpit endpoints not configured")
	// ErrNonLoopbackInTestMode is returned when TestMode refuses an external URL.
	ErrNonLoopbackInTestMode = errors.New("cockpit refused non-loopback URL in test mode")
	// ErrNoToken indicates neither equip/secret ref nor env bearer token resolved.
	ErrNoToken = errors.New(errNoTokenPrefix)
)

// APIError captures an HTTP non-2xx response from Cockpit without leaking credentials.
type APIError struct {
	StatusCode int
	Method     string
	Path       string
	ErrMsg     string
	Hint       string
	// RetryAfter is the server's Retry-After on the response (seconds or an HTTP
	// date), zero when absent or unparseable. Callers cap it.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := e.ErrMsg
	if msg == "" {
		msg = fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	if e.Hint != "" {
		return fmt.Sprintf("cockpit %s %s (%d): %s (hint: %s)", e.Method, e.Path, e.StatusCode, msg, e.Hint)
	}
	return fmt.Sprintf("cockpit %s %s (%d): %s", e.Method, e.Path, e.StatusCode, msg)
}

// DecodeError is a 2xx reply whose body is not the JSON the route promises. Its
// text is "decode cockpit response <route>: <cause>".
type DecodeError struct {
	Route string
	Err   error
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("decode cockpit response %s: %v", e.Route, e.Err)
}
func (e *DecodeError) Unwrap() error { return e.Err }

// ClaimConflictError indicates Cockpit rejected a Bus v2 CAS claim because the
// message was already claimed or closed by another seat/agent.
type ClaimConflictError struct {
	ID        string
	Status    string
	ClaimedBy string
}

func (e *ClaimConflictError) Error() string {
	return fmt.Sprintf("fleet claim conflict on %s: status=%s claimed_by=%s", e.ID, e.Status, e.ClaimedBy)
}

func (e *ClaimConflictError) Unwrap() error { return store.ErrAlreadyClaimed }

// IsClientError reports whether err is a permanent HTTP 4xx Cockpit error
// (excluding transient 408 Request Timeout and 429 Too Many Requests).
func IsClientError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 &&
		apiErr.StatusCode != http.StatusRequestTimeout &&
		apiErr.StatusCode != http.StatusTooManyRequests
}

// IsBusy reports whether err is the Cockpit saying "busy, try again": a 503 (its
// database is busy, or a proxy has no upstream), and the server's Retry-After when
// it sent one. A busy answer says nothing about what the Cockpit serves: it is
// never "not served" and never a capability fact.
func IsBusy(err error) (retryAfter time.Duration, busy bool) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return 0, false
	}
	if apiErr.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	return apiErr.RetryAfter, true
}

// BusyText is the one sentence for a busy Cockpit, for CLI and notes.
func BusyText(retryAfter time.Duration) string {
	if retryAfter > 0 {
		return fmt.Sprintf("the Cockpit is busy; try again in %ds", int(retryAfter.Round(time.Second)/time.Second))
	}
	return "the Cockpit is busy; try again shortly"
}

// Config configures the Cockpit fleet client.
type Config struct {
	APIURL             string
	IngestURL          string
	StreamURL          string
	MachineID          string
	Label              string
	ReadTokenRef       string
	IngestTokenRef     string
	AdminTokenRef      string
	FleetSearchDefault bool
	EquipSecrets       map[string]string
	SecretRegistry     *secrets.Registry
	EnvLookup          func(string) (string, bool)
	HTTPClient         *http.Client
	Timeout            time.Duration
	// DataDir is where the daemon caches the Cockpit handshake. With it the client
	// does not call a route family the cached handshake says the server does not
	// offer (gateRoute); without it the client is not gated.
	DataDir         string
	NodePushTimeout time.Duration // deadline of PushNode; zero means DefaultNodePushTimeout
	ReadTimeout     time.Duration // deadline of GetMemoryEntry, ListNodes and GetNode; zero means DefaultReadTimeout
	// HostName names this host for the origin of memory entries written before a
	// machine id was configured (see PushMemory); nil means os.Hostname.
	HostName func() (string, error)
	TestMode bool
}

// ResolveConfig merges profile.yaml settings and runtime environment overrides.
func ResolveConfig(profile formats.ProfileConfig, env func(string) (string, bool)) Config {
	if env == nil {
		env = os.LookupEnv
	}
	cfg := Config{
		EnvLookup:      env,
		SecretRegistry: secrets.NewDefaultRegistry(),
		Timeout:        defaultHTTPTimeout,
	}

	if profile.Cockpit != nil {
		cfg.APIURL = strings.TrimSpace(profile.Cockpit.APIURL)
		cfg.IngestURL = strings.TrimSpace(profile.Cockpit.IngestURL)
		cfg.StreamURL = strings.TrimSpace(profile.Cockpit.StreamURL)
		cfg.MachineID = strings.TrimSpace(profile.Cockpit.MachineID)
		cfg.Label = strings.TrimSpace(profile.Cockpit.Label)
		cfg.ReadTokenRef = strings.TrimSpace(profile.Cockpit.ReadTokenRef)
		cfg.IngestTokenRef = strings.TrimSpace(profile.Cockpit.IngestTokenRef)
		cfg.AdminTokenRef = strings.TrimSpace(profile.Cockpit.AdminTokenRef)
		cfg.FleetSearchDefault = profile.Cockpit.FleetSearchDefault
	}
	if cfg.APIURL == "" && strings.TrimSpace(profile.CockpitURL) != "" {
		cfg.APIURL = strings.TrimSpace(profile.CockpitURL)
	}
	if cfg.IngestURL == "" && strings.TrimSpace(profile.CockpitURL) != "" {
		cfg.IngestURL = strings.TrimSpace(profile.CockpitURL)
	}

	overrideStr := func(dst *string, keys ...string) {
		for _, k := range keys {
			if v, ok := env(k); ok && strings.TrimSpace(v) != "" {
				*dst = strings.TrimSpace(v)
				return
			}
		}
	}
	overrideStr(&cfg.APIURL, apiURLEnvVar, legacyAPIURLEnvVar)
	overrideStr(&cfg.IngestURL, ingestURLEnvVar, legacyIngestURLEnvVar)
	overrideStr(&cfg.StreamURL, streamURLEnvVar)
	overrideStr(&cfg.MachineID, machineIDEnvVar)
	overrideStr(&cfg.Label, labelEnvVar)
	overrideStr(&cfg.ReadTokenRef, readTokenRefEnvVar)
	overrideStr(&cfg.IngestTokenRef, ingestTokenRefEnvVar)
	overrideStr(&cfg.AdminTokenRef, adminTokenRefEnvVar)

	if cfg.IngestURL == "" && cfg.APIURL != "" {
		cfg.IngestURL = cfg.APIURL
	}
	if cfg.APIURL == "" && cfg.IngestURL != "" {
		cfg.APIURL = cfg.IngestURL
	}

	cfg.APIURL = normalizeBaseURL(cfg.APIURL)
	cfg.IngestURL = strings.TrimSuffix(normalizeBaseURL(cfg.IngestURL), cockpitapi.RouteEvents)
	cfg.StreamURL = normalizeBaseURL(cfg.StreamURL)

	if v, ok := env(testModeEnvVar); ok && isTruthyEnv(v) {
		cfg.TestMode = true
	} else if v, ok := env("ROOMS_RELAY_TEST_MODE"); ok && isTruthyEnv(v) {
		cfg.TestMode = true
	}
	return cfg
}

// Client talks to Cockpit API (reads) and Ingest (writes) services.
type Client struct {
	cfg       Config
	http      *http.Client
	reg       *secrets.Registry
	envLookup func(string) (string, bool)

	mu          sync.Mutex
	cachedRead  string
	cachedWrite string
	cachedAdmin string

	lastHandshakeRefresh time.Time // the last refresh a refusing gate attempted
}

// NewClient constructs a Cockpit client from cfg.
func NewClient(cfg Config) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	httpClient := newHTTPClient(cfg.HTTPClient, timeout)
	reg := cfg.SecretRegistry
	if reg == nil {
		reg = secrets.NewDefaultRegistry()
	}
	envLookup := cfg.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	cfg.APIURL = normalizeBaseURL(cfg.APIURL)
	cfg.IngestURL = strings.TrimSuffix(normalizeBaseURL(cfg.IngestURL), cockpitapi.RouteEvents)
	cfg.StreamURL = normalizeBaseURL(cfg.StreamURL)
	return &Client{
		cfg:       cfg,
		http:      httpClient,
		reg:       reg,
		envLookup: envLookup,
	}
}

// newHTTPClient is the one constructor of Cockpit HTTP clients: base (or a
// default client with timeout when nil) with redirects switched off. Go keeps
// the Authorization header when a redirect changes only the port or the scheme
// of the same host, so a followed redirect could deliver a bearer token to
// another service; a 3xx is returned to the caller instead, which treats it as
// an error. Clients derived from it (the wake stream copies the client) inherit
// this.
func newHTTPClient(base *http.Client, timeout time.Duration) *http.Client {
	hc := &http.Client{Timeout: timeout}
	if base != nil {
		c := *base
		hc = &c
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return hc
}

// Configured reports whether read/write Cockpit endpoints are set.
func (c *Client) Configured() bool {
	return c != nil && (c.cfg.APIURL != "" || c.cfg.IngestURL != "")
}

// Config returns a sanitized snapshot of client settings (containing zero resolved secrets).
func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.cfg
}

// MachineID is the machine id this client stamps on everything it writes: the
// configured cockpit.machine_id, empty when none is configured. It is the one
// answer to "which machine is sending": a machine-bound token is accepted only
// for its own machine (403 otherwise), so the kit never sends a host name or an
// id a row happened to be stored with.
func (c *Client) MachineID() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.cfg.MachineID)
}

// BusEnvelopeOf is the wire form of a stored bus message, for every path that
// sends one (bus.Send and the outbox redelivery). Its machine_id is the
// configured one (MachineID), never the value the row was stored with, so a row
// queued with a host name, or none, is delivered correctly later and a
// machine-bound token is satisfied. With no machine id configured it is omitted.
func (c *Client) BusEnvelopeOf(m store.Message) cockpitapi.BusEnvelope {
	return cockpitapi.BusEnvelope{
		ID:          m.ID,
		FromProject: m.FromProject,
		ToProject:   m.ToProject,
		FromSession: m.FromSession,
		MachineID:   c.MachineID(),
		Kind:        m.Kind,
		Subject:     m.Subject,
		Body:        m.Body,
		CreatedAt:   m.CreatedAt,
		ToAgent:     m.ToAgent,
		FromAgent:   m.FromAgent,
	}
}

// SendBusMessages posts Bus v2 envelopes to Cockpit ingest, as given (build them
// with BusEnvelopeOf). Every envelope is checked against the contract limits. The
// list is split into requests of at most cockpitapi.BusMaxBatch messages and
// cockpitapi.MaxRequestBytes of encoded JSON, sent in order; the server stores
// each message once by id, so a repeat of a prefix after a failure is harmless. A
// message over a limit is a *NotSentError and nothing is sent.
func (c *Client) SendBusMessages(ctx context.Context, msgs []cockpitapi.BusEnvelope) error {
	if len(msgs) == 0 {
		return nil
	}
	if err := c.CheckIdentity(); err != nil {
		return err
	}
	for _, m := range msgs {
		if err := CheckBusEnvelope(m); err != nil {
			return err
		}
	}
	batches, err := splitBusBatches(msgs)
	if err != nil {
		return err
	}
	for _, batch := range batches {
		var out map[string]any
		if err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteBusMessages, batch, &out); err != nil {
			return err
		}
	}
	return nil
}

// ListBusMessages retrieves Bus messages from Cockpit API using the server's exact wire query names.
func (c *Client) ListBusMessages(ctx context.Context, p cockpitapi.BusListParams) ([]cockpitapi.BusEnvelope, error) {
	resp, err := c.ListBusMessagesPage(ctx, p, "")
	if err != nil {
		return nil, err
	}
	return resp.Messages, nil
}

// ListBusMessagesPage is ListBusMessages that also sends cursor (the previous
// page's next_cursor) when it is non-empty and returns the whole reply, so a
// caller can read NextCursor. cockpitapi.BusListParams has no cursor field.
func (c *Client) ListBusMessagesPage(ctx context.Context, p cockpitapi.BusListParams, cursor string) (cockpitapi.BusListResponse, error) {
	q := url.Values{}
	if p.Project != "" {
		q.Set(cockpitapi.QueryToProject, p.Project)
	}
	if p.ID != "" {
		q.Set(cockpitapi.QueryID, p.ID)
	}
	if p.IncludeRead {
		q.Set(cockpitapi.QueryIncludeRead, cockpitapi.QueryTrue)
	}
	if p.Status != "" {
		q.Set(cockpitapi.QueryStatus, p.Status)
	}
	if p.Agent != "" {
		q.Set(cockpitapi.QueryToAgent, p.Agent)
	}
	if p.Limit > 0 {
		q.Set(cockpitapi.QueryLimit, strconv.Itoa(p.Limit))
	}
	if cursor != "" {
		q.Set(cockpitapi.QueryCursor, cursor)
	}
	route := cockpitapi.RouteBusMessages
	if enc := q.Encode(); enc != "" {
		route += "?" + enc
	}
	var resp cockpitapi.BusListResponse
	if err := c.doAPIJSON(ctx, http.MethodGet, route, nil, &resp); err != nil {
		return cockpitapi.BusListResponse{}, err
	}
	return resp, nil
}

// GetBusMessage looks up one Bus message by exact ID via Cockpit API.
func (c *Client) GetBusMessage(ctx context.Context, id string) (*cockpitapi.BusEnvelope, error) {
	msgs, err := c.ListBusMessages(ctx, cockpitapi.BusListParams{ID: id, IncludeRead: true})
	if err != nil {
		return nil, err
	}
	if len(msgs) == 0 {
		return nil, nil
	}
	return &msgs[0], nil
}

// ResolveBusMessageID resolves an exact ID or unique short prefix against Cockpit Bus messages.
func (c *Client) ResolveBusMessageID(ctx context.Context, idOrPrefix, project string) (string, error) {
	needle := strings.TrimSpace(idOrPrefix)
	if needle == "" {
		return "", fmt.Errorf("%w: empty id", store.ErrNotFound)
	}
	exact, err := c.GetBusMessage(ctx, needle)
	if err != nil {
		return "", err
	}
	if exact != nil {
		return exact.ID, nil
	}
	if project == "" {
		return "", fmt.Errorf("%w: %s", store.ErrNotFound, needle)
	}
	list, err := c.ListBusMessages(ctx, cockpitapi.BusListParams{
		Project:     project,
		IncludeRead: true,
		Limit:       200,
	})
	if err != nil {
		return "", err
	}
	var matches []string
	for _, m := range list {
		if strings.HasPrefix(m.ID, needle) {
			matches = append(matches, m.ID)
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("%w: %s", store.ErrNotFound, needle)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("%w: %q matched (%s)", store.ErrAmbiguousPrefix, needle, strings.Join(matches, ", "))
	}
	return matches[0], nil
}

// ClaimBusMessage transitions an unread Bus message to in_progress on Cockpit.
// A live Cockpit server returns HTTP 202 {claimed: 0, status, claimed_by} on a CAS race loss,
// which ClaimBusMessage translates into ClaimConflictError (wrapping store.ErrAlreadyClaimed).
func (c *Client) ClaimBusMessage(ctx context.Context, id, agent string, leaseSeconds int) error {
	payload := cockpitapi.BusClaimRequest{ID: id, Agent: agent}
	if leaseSeconds > 0 {
		payload.LeaseSeconds = leaseSeconds
	}
	var resp cockpitapi.BusClaimResponse
	if err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteBusClaim, payload, &resp); err != nil {
		return err
	}
	if resp.Claimed != 1 {
		return &ClaimConflictError{
			ID:        id,
			Status:    resp.Status,
			ClaimedBy: resp.ClaimedBy,
		}
	}
	return nil
}

// CompleteBusMessage records done or failed on Cockpit with claimant fencing.
func (c *Client) CompleteBusMessage(ctx context.Context, id, agent, outcome, note string) error {
	if err := checkBytes("bus complete", "note", note, cockpitapi.BusMaxNoteBytes, "cockpitapi.BusMaxNoteBytes"); err != nil {
		return err
	}
	payload := cockpitapi.BusCompleteRequest{ID: id, Agent: agent, Outcome: outcome, Note: note}
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteBusComplete, payload, nil)
}

// ReleaseBusMessage returns an in_progress message back to unread on Cockpit.
func (c *Client) ReleaseBusMessage(ctx context.Context, id, agent string) error {
	payload := cockpitapi.BusReleaseRequest{ID: id, Agent: agent}
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteBusRelease, payload, nil)
}

// MarkBusRead marks legacy read receipt IDs on Cockpit, at most
// cockpitapi.BusMaxReadIDs per request.
func (c *Client) MarkBusRead(ctx context.Context, ids []string) error {
	for len(ids) > 0 {
		n := min(len(ids), cockpitapi.BusMaxReadIDs)
		if err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteBusRead, cockpitapi.BusReadRequest{IDs: ids[:n]}, nil); err != nil {
			return err
		}
		ids = ids[n:]
	}
	return nil
}

// RedeliverLocalOutbox flushes local-only Bus rows to Cockpit within budget,
// closing terminal done/failed rows via the two-leg complete call before stamping
// synced_at. It runs the shared RowQueue: a permanent refusal of the send leg
// moves the row to its refused state; a 409 on the complete leg means the Cockpit
// already holds the message in its own state, which wins, so the row is stamped
// synced and reported as a conflict; anything that is not about the row stops the
// run with nothing marked, and the returned error says why.
func (c *Client) RedeliverLocalOutbox(ctx context.Context, msgStore *store.MessageStore, budget time.Duration) (QueueResult, error) {
	if !c.Configured() || msgStore == nil {
		return QueueResult{}, nil
	}
	if budget <= 0 {
		budget = defaultRedeliverBudget
	}
	q := RowQueue[store.Message]{
		Name:  "outbox",
		Batch: redeliverDefaultBatchLim,
		ID:    func(m store.Message) string { return m.ID },
		Fetch: msgStore.UnsyncedOutbox,
		Deliver: func(ctx context.Context, m store.Message) (RowOutcome, bool, error) {
			err := c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{c.BusEnvelopeOf(m)})
			if o := ClassifyRow(err); o.Verdict != RowDelivered {
				return o, false, err
			}
			if m.Status != "done" && m.Status != "failed" {
				return RowOutcome{Verdict: RowDelivered}, false, nil
			}
			agent := m.ClaimedBy
			if strings.TrimSpace(agent) == "" {
				agent = "redeliver-local-only"
			}
			err = c.CompleteBusMessage(ctx, m.ID, agent, m.Status, clampNote(m.LastError))
			o := ClassifyRow(err)
			if o.Verdict == RowRefused && o.Status == http.StatusConflict {
				return RowOutcome{Verdict: RowDelivered}, true, nil
			}
			if o.Verdict == RowRefused {
				o.Reason = "complete: " + o.Reason
			}
			return o, false, err
		},
		MarkSynced: func(ctx context.Context, m store.Message) error { return msgStore.MarkSynced(ctx, m.ID, "") },
		MarkRefused: func(ctx context.Context, m store.Message, o RowOutcome) error {
			return msgStore.MarkRefused(ctx, m.ID, o.Status, o.Reason)
		},
	}
	return q.Run(ctx, budget)
}

// memoryPushBatchLimit is how many of the oldest unsynced entries one fetch takes.
const memoryPushBatchLimit = 20

// PushUnsyncedMemory pushes the oldest unsynced memory entries within budget on
// the shared RowQueue: a delivered entry is stamped synced, a permanent refusal
// (or an entry the kit will not send: over a limit, or from another machine)
// moves it to its refused state and the next is tried, and anything else stops
// the run with nothing marked.
func (c *Client) PushUnsyncedMemory(ctx context.Context, mem *store.MemoryStore, budget time.Duration) (QueueResult, error) {
	if !c.Configured() || mem == nil {
		return QueueResult{}, nil
	}
	q := RowQueue[store.Entry]{
		Name:  "memory",
		Batch: memoryPushBatchLimit,
		ID:    func(e store.Entry) string { return e.ID },
		Fetch: mem.UnsyncedEntries,
		Deliver: func(ctx context.Context, e store.Entry) (RowOutcome, bool, error) {
			err := c.PushMemory(ctx, e)
			return ClassifyRow(err), false, err
		},
		MarkSynced: func(ctx context.Context, e store.Entry) error { return mem.MarkEntrySynced(ctx, e.ID, "") },
		MarkRefused: func(ctx context.Context, e store.Entry, o RowOutcome) error {
			return mem.MarkEntryRefused(ctx, e.ID, o.Status, o.Reason)
		},
	}
	return q.Run(ctx, budget)
}

// clampNote cuts a note to cockpitapi.BusMaxNoteBytes on a rune boundary,
// marking the cut. A note is the local error text of a finished message; the
// server refuses (never truncates) a longer one.
func clampNote(note string) string {
	const marker = "…[truncated]"
	if len(note) <= cockpitapi.BusMaxNoteBytes {
		return note
	}
	cut := cockpitapi.BusMaxNoteBytes - len(marker)
	for cut > 0 && !utf8.RuneStart(note[cut]) {
		cut--
	}
	return note[:cut] + marker
}

// TakeSeat registers/refreshes a seat on Cockpit.
func (c *Client) TakeSeat(ctx context.Context, req cockpitapi.TakeSeatRequest) (cockpitapi.TakeSeatResponse, error) {
	var resp cockpitapi.TakeSeatResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsSeatsTake, req, &resp)
	return resp, err
}

// ListRooms queries GET /v1/rooms or /v1/rooms/listed.
func (c *Client) ListRooms(ctx context.Context, seat string, listed bool) ([]cockpitapi.RoomSummary, error) {
	route := cockpitapi.RouteRooms
	if listed {
		route = cockpitapi.RouteRoomsListed
	} else if strings.TrimSpace(seat) != "" {
		route += "?" + cockpitapi.QuerySeat + "=" + url.QueryEscape(seat)
	}
	var resp cockpitapi.RoomListResponse
	if err := c.doAPIJSON(ctx, http.MethodGet, route, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Rooms, nil
}

// ReadRoom calls POST /v1/rooms/read.
func (c *Client) ReadRoom(ctx context.Context, req cockpitapi.ReadRoomRequest) (cockpitapi.ReadRoomResponse, error) {
	var resp cockpitapi.ReadRoomResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsRead, req, &resp)
	return resp, err
}

// PostRoom calls POST /v1/rooms/post with one automatic retry on network error keeping req.ID identical.
func (c *Client) PostRoom(ctx context.Context, req cockpitapi.PostRoomRequest) (cockpitapi.PostRoomResponse, error) {
	var resp cockpitapi.PostRoomResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsPost, req, &resp)
	if err != nil && isTransportFailure(err) {
		err = c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsPost, req, &resp)
	}
	return resp, err
}

// BriefRoom calls POST /v1/rooms/brief.
func (c *Client) BriefRoom(ctx context.Context, target cockpitapi.RoomTarget, text string) (cockpitapi.RoomActionResponse, error) {
	payload := cockpitapi.BriefRoomRequest{
		Identity:  target.Identity,
		Room:      target.Room,
		Seat:      target.Seat,
		SessionID: target.SessionID,
		Text:      text,
	}
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsBrief, payload, &resp)
	return resp, err
}

// JoinRoom calls POST /v1/rooms/join.
func (c *Client) JoinRoom(ctx context.Context, target cockpitapi.RoomTarget) (cockpitapi.RoomActionResponse, error) {
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsJoin, target, &resp)
	return resp, err
}

// LeaveRoom calls POST /v1/rooms/leave.
func (c *Client) LeaveRoom(ctx context.Context, target cockpitapi.RoomTarget) (cockpitapi.RoomActionResponse, error) {
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsLeave, target, &resp)
	return resp, err
}

// PassRoom calls POST /v1/rooms/pass.
func (c *Client) PassRoom(ctx context.Context, target cockpitapi.RoomTarget) (cockpitapi.RoomActionResponse, error) {
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsPass, target, &resp)
	return resp, err
}

// BusyRoom calls POST /v1/rooms/busy.
func (c *Client) BusyRoom(ctx context.Context, target cockpitapi.RoomTarget, minutes int, clear bool) (cockpitapi.RoomActionResponse, error) {
	target.Room = ""
	payload := cockpitapi.BusyRoomRequest{
		Identity:  target.Identity,
		Seat:      target.Seat,
		SessionID: target.SessionID,
		Clear:     clear,
	}
	if minutes > 0 {
		payload.Minutes = minutes
	}
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsBusy, payload, &resp)
	return resp, err
}

// PinRoom calls POST /v1/rooms/pin.
func (c *Client) PinRoom(ctx context.Context, target cockpitapi.RoomTarget, text string, seq, strike int) (cockpitapi.RoomActionResponse, error) {
	payload := cockpitapi.PinRoomRequest{
		Identity:  target.Identity,
		Room:      target.Room,
		Seat:      target.Seat,
		SessionID: target.SessionID,
	}
	if strike > 0 {
		payload.Strike = strike
	} else {
		payload.Text = &text
	}
	if seq > 0 {
		payload.Seq = seq
	}
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsPin, payload, &resp)
	return resp, err
}

// RequestRoom calls POST /v1/rooms/request.
func (c *Client) RequestRoom(ctx context.Context, req cockpitapi.RequestRoomPayload) (cockpitapi.RequestRoomResponse, error) {
	var resp cockpitapi.RequestRoomResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsRequest, req, &resp)
	return resp, err
}

// ListRoomRequests calls GET /v1/rooms/requests?status=all&seat=...
func (c *Client) ListRoomRequests(ctx context.Context, seat string) ([]cockpitapi.RoomRequestSummary, error) {
	route := cockpitapi.RouteRoomsRequests + "?" + cockpitapi.QueryStatus + "=" + cockpitapi.RequestStatusAll + "&" + cockpitapi.QuerySeat + "=" + url.QueryEscape(seat)
	var resp cockpitapi.RoomRequestListResponse
	if err := c.doAPIJSON(ctx, http.MethodGet, route, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Requests, nil
}

// ConfirmRoomRequest calls POST /v1/rooms/request/confirm.
func (c *Client) ConfirmRoomRequest(ctx context.Context, target cockpitapi.RoomTarget, requestID string) (cockpitapi.RoomActionResponse, error) {
	target.Room = ""
	payload := cockpitapi.ConfirmRoomRequest{
		Identity:  target.Identity,
		Request:   requestID,
		Seat:      target.Seat,
		SessionID: target.SessionID,
	}
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsRequestConfirm, payload, &resp)
	return resp, err
}

// ReactRoom calls POST /v1/rooms/react.
func (c *Client) ReactRoom(ctx context.Context, target cockpitapi.RoomTarget, seq int, reaction string) (cockpitapi.RoomActionResponse, error) {
	payload := cockpitapi.ReactRoomRequest{
		Identity:  target.Identity,
		Reaction:  reaction,
		Room:      target.Room,
		Seat:      target.Seat,
		Seq:       seq,
		SessionID: target.SessionID,
	}
	var resp cockpitapi.RoomActionResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsReact, payload, &resp)
	return resp, err
}

// RoomOwner sends one owner action, POST /v1/rooms/owner/<action>, with the admin
// token (cockpit.admin_token_ref): the owner tier a machine token never has. It is
// not retried: a send carries its own idempotency id, so its caller retries it.
func (c *Client) RoomOwner(ctx context.Context, action string, req cockpitapi.RoomOwnerRequest) (cockpitapi.RoomOwnerResponse, error) {
	var resp cockpitapi.RoomOwnerResponse
	if c == nil {
		return resp, ErrUnconfigured
	}
	err := c.doJSONAuth(ctx, "admin", func(force bool) (string, error) {
		return c.getAdminToken(ctx, force)
	}, c.cfg.APIURL, http.MethodPost, cockpitapi.RouteRoomsOwner+"/"+url.PathEscape(action), req, &resp)
	return resp, err
}

// RelayClaim polls POST /v1/rooms/relay/claim as machine heartbeat + turn
// claim. The reply holds the turns and, for a claim that sent StartSessions,
// the daemon starts (contract 1.7).
func (c *Client) RelayClaim(ctx context.Context, payload cockpitapi.RelayClaimRequest) (cockpitapi.RelayClaimResponse, error) {
	var resp cockpitapi.RelayClaimResponse
	if err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsRelayClaim, payload, &resp); err != nil {
		return cockpitapi.RelayClaimResponse{}, err
	}
	return resp, nil
}

// RelayStarted reports the result of a daemon start, POST /v1/rooms/relay/started
// (contract 1.7).
func (c *Client) RelayStarted(ctx context.Context, payload cockpitapi.RelayStartResult) error {
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsRelayStarted, payload, nil)
}

// AcceptInvite redeems an invite's code for a seat, POST /v1/rooms/seats/accept
// (contract 1.7). A repeat by the same session gets the same answer, so one
// retry of a lost answer is safe.
func (c *Client) AcceptInvite(ctx context.Context, req cockpitapi.AcceptInviteRequest) (cockpitapi.AcceptInviteResponse, error) {
	var resp cockpitapi.AcceptInviteResponse
	err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsAccept, req, &resp)
	if err != nil && isTransportFailure(err) {
		err = c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsAccept, req, &resp)
	}
	return resp, err
}

// SeatInvites lists the invites a seat asked for, with the codes of the open
// ones, POST /v1/rooms/seats/invites (contract 1.7).
func (c *Client) SeatInvites(ctx context.Context, target cockpitapi.RoomTarget) ([]cockpitapi.RoomInvite, error) {
	var resp cockpitapi.InviteListResponse
	if err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsSeatInvites, target, &resp); err != nil {
		return nil, err
	}
	return resp.Invites, nil
}

// RelayDone reports completed/failed relay turn status via POST /v1/rooms/relay/done.
func (c *Client) RelayDone(ctx context.Context, payload cockpitapi.RelayDonePayload) error {
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsRelayDone, payload, nil)
}

// ListClosedRooms queries GET /v1/rooms?status=closed for finalized room briefings.
func (c *Client) ListClosedRooms(ctx context.Context) ([]cockpitapi.RoomSummary, error) {
	var resp cockpitapi.RoomListResponse
	if err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteRooms+"?"+cockpitapi.QueryStatus+"="+cockpitapi.RoomStatusClosed, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Rooms, nil
}

// GetRoom fetches detailed room state, brief summary, and members from GET /v1/rooms/:id.
func (c *Client) GetRoom(ctx context.Context, roomID string) (cockpitapi.RoomDetailResponse, error) {
	var resp cockpitapi.RoomDetailResponse
	err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteRooms+"/"+url.PathEscape(roomID), nil, &resp)
	return resp, err
}

// GetFleetIndex fetches raw live fleet index JSON from GET /v1/fleet/index when exposed by Cockpit.
func (c *Client) GetFleetIndex(ctx context.Context) ([]byte, error) {
	var raw json.RawMessage
	if err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteFleetIndex, nil, &raw); err != nil {
		return nil, err
	}
	return []byte(raw), nil
}

// WaitRoom performs a Cockpit poll-wait request via POST /v1/rooms/wait as fallback when opskit daemon is unavailable.
func (c *Client) WaitRoom(ctx context.Context, seat string, timeoutSeconds int) (cockpitapi.WatcherInfo, error) {
	payload := cockpitapi.WaitRoomRequest{Seat: seat}
	if timeoutSeconds > 0 {
		payload.TimeoutSeconds = timeoutSeconds
	}
	var resp cockpitapi.WaitRoomResponse
	if err := c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteRoomsWait, payload, &resp); err != nil {
		return cockpitapi.WatcherInfo{}, err
	}
	if resp.Watcher != nil {
		return *resp.Watcher, nil
	}
	return cockpitapi.WatcherInfo{Waiting: resp.Waiting}, nil
}

// SearchFleetMemory queries GET /v1/memory/search on Cockpit API with optional repo filter.
func (c *Client) SearchFleetMemory(ctx context.Context, query, repo string, limit int) ([]cockpitapi.FleetMemoryHit, error) {
	if limit <= 0 {
		limit = 10
	}
	q := url.Values{}
	q.Set(cockpitapi.QuerySearch, query)
	q.Set(cockpitapi.QueryLimit, strconv.Itoa(limit))
	if strings.TrimSpace(repo) != "" {
		q.Set(cockpitapi.QueryRepo, strings.TrimSpace(repo))
	}
	route := cockpitapi.RouteMemorySearch + "?" + q.Encode()
	var resp cockpitapi.FleetMemorySearchResponse
	if err := c.doAPIJSON(ctx, http.MethodGet, route, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Results, nil
}

// OwnsOrigin reports whether a memory entry with this origin machine originated
// on this machine: no origin (an entry written before origins were recorded),
// this machine's OriginID, or this host's sanitized name (what the MCP server
// records when no machine id is configured).
func (c *Client) OwnsOrigin(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" || origin == OriginID(c.MachineID()) {
		return true
	}
	hostName := c.cfg.HostName
	if hostName == nil {
		hostName = os.Hostname
	}
	h, err := hostName()
	return err == nil && strings.TrimSpace(h) != "" && origin == OriginID(h)
}

// PushMemory pushes a curated local memory entry to Cockpit POST /v1/memory as a
// 1-element array matching live ingest schema. The configured machine id must be
// valid (CheckIdentity), and a machine pushes only entries that originated on it
// (OwnsOrigin): its own entries are stamped with the configured id, and an entry
// from another machine (an import, a copy) is a *NotSentError, since a
// machine-bound token is refused for any other machine's id. An entry over a
// contract limit is also a *NotSentError; the local entry is never refused.
func (c *Client) PushMemory(ctx context.Context, e store.Entry) error {
	if err := c.CheckIdentity(); err != nil {
		return err
	}
	if !c.OwnsOrigin(e.OriginMachine) {
		return &NotSentError{Reason: fmt.Sprintf("memory entry originated on machine %q, not this machine; a machine pushes only its own entries", strings.TrimSpace(e.OriginMachine))}
	}
	machineID := c.MachineID()
	entry := cockpitapi.MemoryPushEntry{
		ID:           e.ID,
		OriginID:     e.ID,
		TopType:      "memory",
		Repo:         e.Project,
		Scope:        e.Scope,
		Runtime:      e.Runtime,
		MachineID:    machineID,
		MachineLabel: c.cfg.Label,
		Subtype:      e.Kind,
		Action:       e.Kind,
		Summary:      e.Title,
		Narrative:    e.Summary,
		Body:         e.Body,
		Tags:         e.Tags,
		ThreadID:     e.ThreadID,
		ContentHash:  e.ContentHash,
		CreatedAt:    e.CreatedAt,
	}
	if err := CheckMemoryEntry(entry); err != nil {
		return err
	}
	return c.doIngestJSON(ctx, http.MethodPost, cockpitapi.RouteMemory, []cockpitapi.MemoryPushEntry{entry}, nil)
}

func (c *Client) doAPIJSON(ctx context.Context, method, route string, body any, out any) error {
	return c.doJSON(ctx, false, c.cfg.APIURL, method, route, body, out)
}

func (c *Client) doIngestJSON(ctx context.Context, method, route string, body any, out any) error {
	return c.doJSON(ctx, true, c.cfg.IngestURL, method, route, body, out)
}

func (c *Client) doJSON(ctx context.Context, writeTier bool, baseURL, method, route string, body any, out any) error {
	if !writeTier {
		return c.doJSONAuth(ctx, "read", c.readTokenFn(ctx), baseURL, method, route, body, out)
	}
	return c.doJSONAuth(ctx, "ingest", func(force bool) (string, error) {
		return c.getToken(ctx, true, force)
	}, baseURL, method, route, body, out)
}

// Read credential kinds (ReadCredential.Kind): what a read carries.
const (
	ReadsUseReadToken    = "read_token"
	ReadsUseMachineToken = "machine_token"
	ReadsUseNone         = "none"
)

// ReadCredential says which credential reads carry and, for ReadsUseNone, why
// none, in plain words. It never holds a token.
type ReadCredential struct {
	Kind   string
	Reason string
}

// ReadsCredential reports which credential a read would carry now, by the rule
// every read uses (readTierToken). It resolves the references as a read would,
// sends nothing and never returns a token.
func (c *Client) ReadsCredential(ctx context.Context) ReadCredential {
	if c == nil {
		return ReadCredential{Kind: ReadsUseNone, Reason: "no Cockpit is configured"}
	}
	_, rc, _ := c.readTierToken(ctx, false, "")
	return rc
}

// readTokenFn is the tokenFn of one read request (doJSONAuth). It remembers the
// kind of credential the first send carried, so the forced refresh after a 401
// stays on that tier: a request never changes tier.
func (c *Client) readTokenFn(ctx context.Context) func(force bool) (string, error) {
	sent := ""
	return func(force bool) (string, error) {
		tok, rc, err := c.readTierToken(ctx, force, sent)
		if !force {
			sent = rc.Kind
		}
		return tok, err
	}
}

// readTierToken is the credential every read carries (doAPIJSON and the
// handshake): the read token; when none resolves, the machine token, but only
// when the ingest base URL, where the machine token is configured to go, is the
// same address (scheme, host and port) as the API base URL. A configured read
// token is always tried first, so the higher tier never replaces a lower one
// that resolves, and the machine token never reaches an address its writes do
// not already use. sent is the kind the request's first send carried ("" before
// it): a forced refresh re-resolves only that tier, and fails with that tier's
// error when it no longer resolves. With neither it returns the read token's
// error.
func (c *Client) readTierToken(ctx context.Context, force bool, sent string) (string, ReadCredential, error) {
	if force && sent == ReadsUseMachineToken {
		tok, err := c.getToken(ctx, true, true)
		if err == nil && tok != "" {
			return tok, ReadCredential{Kind: ReadsUseMachineToken}, nil
		}
		if err == nil {
			err = ErrNoToken
		}
		return "", ReadCredential{Kind: ReadsUseNone, Reason: "the machine token no longer resolves"}, err
	}
	tok, err := c.getToken(ctx, false, force)
	if err == nil && tok != "" {
		return tok, ReadCredential{Kind: ReadsUseReadToken}, nil
	}
	if err == nil {
		err = ErrNoToken
	}
	switch {
	case force && sent == ReadsUseReadToken:
		return "", ReadCredential{Kind: ReadsUseNone, Reason: "the read token no longer resolves"}, err
	case !sameOrigin(c.cfg.APIURL, c.cfg.IngestURL):
		return "", ReadCredential{Kind: ReadsUseNone, Reason: "no read token resolves, and reads go to a different address than writes, so the machine token is not sent there"}, err
	}
	if mtok, merr := c.getToken(ctx, true, force); merr == nil && mtok != "" {
		return mtok, ReadCredential{Kind: ReadsUseMachineToken}, nil
	}
	return "", ReadCredential{Kind: ReadsUseNone, Reason: "neither a read token nor the machine token resolves"}, err
}

// doJSONAuth is doJSON with the bearer supplied by tokenFn (force=true asks for a
// re-resolved token after a 401). tier names the credential tier in error hints. A
// tokenFn may return "" to send no Authorization header.
func (c *Client) doJSONAuth(ctx context.Context, tier string, tokenFn func(force bool) (string, error), baseURL, method, route string, body any, out any) error {
	if c == nil || baseURL == "" {
		return ErrUnconfigured
	}
	if err := c.gateRoute(ctx, route); err != nil {
		return err
	}
	fullURL := baseURL + route
	if c.cfg.TestMode && !IsLoopbackURL(fullURL) {
		return fmt.Errorf("%w: %s", ErrNonLoopbackInTestMode, baseURL)
	}

	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal cockpit request: %w", err)
		}
	}

	tok, err := tokenFn(false)
	if err != nil {
		return err
	}
	status, rawResp, hdr, err := c.execOnce(ctx, tok, method, fullURL, encoded)
	if err != nil {
		return err
	}
	var refreshErr error
	activeTok := tok
	if status == http.StatusUnauthorized {
		tok2, err2 := tokenFn(true)
		if err2 != nil {
			refreshErr = err2
		} else if tok2 != "" && tok2 != tok {
			activeTok = tok2
			status, rawResp, hdr, err = c.execOnce(ctx, tok2, method, fullURL, encoded)
			if err != nil {
				return err
			}
		}
	}
	pathOnly := route
	if idx := strings.IndexByte(pathOnly, '?'); idx >= 0 {
		pathOnly = pathOnly[:idx]
	}
	if status >= 300 && status < 400 {
		// Never follow, and never echo the target or the body: a Location can
		// carry a query string with a secret in it.
		return &APIError{
			StatusCode: status,
			Method:     method,
			Path:       pathOnly,
			ErrMsg:     "the Cockpit answered with a redirect, which is never followed with credentials",
			Hint:       "set the Cockpit URL in profile.yaml to its final address",
		}
	}
	if status < 200 || status >= 300 {
		var errBody cockpitapi.ErrorBody
		_ = json.Unmarshal(rawResp, &errBody)
		errMsg := strings.TrimSpace(scrubTokenValue(redact.DLP(errBody.Error), tok, activeTok))
		if errMsg == "" {
			snippet := strings.Join(strings.Fields(scrubTokenValue(redact.DLP(string(rawResp)), tok, activeTok)), " ")
			if len(snippet) > 160 {
				snippet = snippet[:157] + "..."
			}
			errMsg = snippet
		}
		var hintParts []string
		if h := strings.TrimSpace(scrubTokenValue(redact.DLP(errBody.Hint), tok, activeTok)); h != "" {
			hintParts = append(hintParts, h)
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			// A 403 with the server's own hint is a refusal, not a wrong token.
			if status == http.StatusUnauthorized || len(hintParts) == 0 {
				hintParts = append(hintParts, fmt.Sprintf("expected %s bearer token", tier))
			}
			if refreshErr != nil {
				hintParts = append(hintParts, fmt.Sprintf("token refresh failed: %s", scrubTokenValue(redact.DLP(refreshErr.Error()), tok, activeTok)))
			}
		}
		return &APIError{
			StatusCode: status,
			Method:     method,
			Path:       pathOnly,
			ErrMsg:     errMsg,
			Hint:       strings.Join(hintParts, "; "),
			RetryAfter: parseRetryAfter(hdr.Get("Retry-After"), time.Now()),
		}
	}
	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return &DecodeError{Route: route, Err: err}
		}
	}
	return nil
}

func (c *Client) execOnce(ctx context.Context, bearer, method, fullURL string, body []byte) (int, []byte, http.Header, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, raw, resp.Header, nil
}

func (c *Client) resolveToken(ctx context.Context, primaryRef string, equipKeys, envKeys []string) (string, error) {
	if primaryRef != "" {
		val, err := c.reg.Resolve(ctx, primaryRef)
		if err != nil {
			return "", fmt.Errorf("%w (%s)", ErrNoToken, redact.DLP(err.Error()))
		}
		if val != "" {
			return val, nil
		}
	}
	var equipErrs []string
	for _, ek := range equipKeys {
		if eqRef := strings.TrimSpace(c.cfg.EquipSecrets[ek]); eqRef != "" {
			val, err := c.reg.Resolve(ctx, eqRef)
			if err == nil && val != "" {
				return val, nil
			}
			if err != nil {
				equipErrs = append(equipErrs, fmt.Sprintf("%s (%s): %s", ek, eqRef, redact.DLP(err.Error())))
			}
		}
	}
	for _, k := range envKeys {
		if v, ok := c.envLookup(k); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), nil
		}
	}
	if len(equipErrs) > 0 {
		return "", fmt.Errorf("%w (equip resolution failed: %s)", ErrNoToken, strings.Join(equipErrs, "; "))
	}
	return "", ErrNoToken
}

// parseRetryAfter reads a Retry-After value: delta-seconds or an HTTP date.
func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil {
		if d := at.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func scrubTokenValue(s string, toks ...string) string {
	for _, t := range toks {
		if len(t) >= 6 && strings.Contains(s, t) {
			s = strings.ReplaceAll(s, t, "[REDACTED]")
		}
	}
	return s
}

func (c *Client) getToken(ctx context.Context, writeTier, forceRefresh bool) (string, error) {
	c.mu.Lock()
	if forceRefresh {
		if writeTier {
			c.cachedWrite = ""
		} else {
			c.cachedRead = ""
		}
	}
	if writeTier && c.cachedWrite != "" {
		tok := c.cachedWrite
		c.mu.Unlock()
		return tok, nil
	}
	if !writeTier && c.cachedRead != "" {
		tok := c.cachedRead
		c.mu.Unlock()
		return tok, nil
	}

	ref := c.cfg.ReadTokenRef
	envKeys := []string{directReadTokenEnvVar, legacyDirectReadEnvVar}
	equipKeys := []string{directReadTokenEnvVar}
	if writeTier {
		ref = c.cfg.IngestTokenRef
		envKeys = []string{directIngestTokenEnvVar, legacyDirectWriteEnvVar}
		equipKeys = []string{directIngestTokenEnvVar}
	}
	c.mu.Unlock()

	if forceRefresh && c.reg != nil {
		c.reg.Invalidate(ref)
		for _, ek := range equipKeys {
			if eqRef := strings.TrimSpace(c.cfg.EquipSecrets[ek]); eqRef != "" {
				c.reg.Invalidate(eqRef)
			}
		}
	}

	resolved, err := c.resolveToken(ctx, ref, equipKeys, envKeys)
	if err != nil {
		return "", err
	}

	c.mu.Lock()
	if writeTier {
		c.cachedWrite = resolved
	} else {
		c.cachedRead = resolved
	}
	c.mu.Unlock()
	return resolved, nil
}

// RefreshIngestToken clears any cached ingest token and resolves a fresh one.
func (c *Client) RefreshIngestToken(ctx context.Context) error {
	_, err := c.getToken(ctx, true, true)
	return err
}

func (c *Client) getAdminToken(ctx context.Context, forceRefresh bool) (string, error) {
	if c == nil {
		return "", ErrUnconfigured
	}
	c.mu.Lock()
	if forceRefresh {
		c.cachedAdmin = ""
	}
	if c.cachedAdmin != "" {
		tok := c.cachedAdmin
		c.mu.Unlock()
		return tok, nil
	}
	ref := c.cfg.AdminTokenRef
	c.mu.Unlock()

	if forceRefresh && c.reg != nil {
		c.reg.Invalidate(ref)
		if eqRef := strings.TrimSpace(c.cfg.EquipSecrets[directAdminTokenEnvVar]); eqRef != "" {
			c.reg.Invalidate(eqRef)
		}
	}

	resolved, err := c.resolveToken(ctx, ref, []string{directAdminTokenEnvVar}, []string{directAdminTokenEnvVar})
	if err != nil {
		return "", err
	}

	c.mu.Lock()
	c.cachedAdmin = resolved
	c.mu.Unlock()
	return resolved, nil
}

// AdminToken resolves and caches the optional Cockpit admin bearer token for /v1/fleet-events/stream.
func (c *Client) AdminToken(ctx context.Context) (string, error) {
	return c.getAdminToken(ctx, false)
}

// RefreshAdminToken clears any cached admin token and resolves a fresh one.
func (c *Client) RefreshAdminToken(ctx context.Context) (string, error) {
	return c.getAdminToken(ctx, true)
}

// HTTPClient returns the configured HTTP client (for shared SSE streaming).
func (c *Client) HTTPClient() *http.Client {
	if c == nil || c.http == nil {
		return newHTTPClient(nil, defaultHTTPTimeout)
	}
	return c.http
}

// IsLoopbackURL reports whether raw is an http(s) URL targeting localhost, 127.0.0.0/8, or ::1 without userinfo.
func IsLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || h == "::1" {
		return true
	}
	if strings.HasPrefix(h, "127.") {
		parts := strings.Split(h, ".")
		if len(parts) == 4 {
			for _, p := range parts {
				n, err := strconv.Atoi(p)
				if err != nil || n < 0 || n > 255 {
					return false
				}
			}
			return true
		}
	}
	return false
}

func isTransportFailure(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return false
	}
	return !errors.Is(err, ErrUnconfigured) && !errors.Is(err, ErrNonLoopbackInTestMode) && !errors.Is(err, ErrNoToken)
}

func normalizeBaseURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func isTruthyEnv(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	return v != "" && v != "0" && v != "false" && v != "no"
}
