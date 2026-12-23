package bus_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

func openMessages(t *testing.T) *store.MessageStore {
	t.Helper()
	ms, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	return ms
}

func busClient(url string) *cockpit.Client {
	return cockpit.NewClient(cockpit.Config{
		APIURL: url, IngestURL: url, MachineID: "test-machine",
		EnvLookup: func(k string) (string, bool) {
			return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN"
		},
	})
}

// pagedBus serves a newest-first bus of n messages, `size` per page, with an
// opaque cursor, and records every request.
type pagedBus struct {
	mu       sync.Mutex
	requests []string
	posts    int
	total    int
}

func (p *pagedBus) handler(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Method == http.MethodPost {
		// Refuse the delivery so the local row stays unsynced: a continuation
		// that redelivered the outbox would then POST it again.
		p.posts++
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	p.requests = append(p.requests, r.URL.RawQuery)
	size := 2
	start := 0
	if c := r.URL.Query().Get(cockpitapi.QueryCursor); c != "" {
		if c != "after-2" && c != "after-4" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if c == "after-2" {
			start = 2
		} else {
			start = 4
		}
	}
	var msgs []cockpitapi.BusEnvelope
	for i := start; i < start+size && i < p.total; i++ {
		msgs = append(msgs, cockpitapi.BusEnvelope{
			ID: "fleet-" + string(rune('a'+i)), ToProject: "ops-kit", Subject: "msg " + string(rune('a'+i)),
			CreatedAt: "2026-02-01T00:0" + string(rune('9'-i)) + ":00Z", Status: "unread",
		})
	}
	resp := cockpitapi.BusListResponse{Messages: msgs}
	if start+size < p.total {
		resp.NextCursor = "after-" + string(rune('0'+start+size))
	}
	writeJSON(w, resp)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	raw, _ := json.Marshal(v)
	_, _ = w.Write(raw)
}

func TestInboxCursorPagesTheCockpitOnly(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	// A local-only row that the first page may show and a continuation must not.
	if _, err := ms.Send(ctx, store.Message{ID: "local-only-1", FromProject: "ops-kit", ToProject: "ops-kit", Subject: "Local", CreatedAt: "2026-02-01T00:09:30Z"}); err != nil {
		t.Fatal(err)
	}
	pb := &pagedBus{total: 5}
	srv := httptest.NewServer(http.HandlerFunc(pb.handler))
	defer srv.Close()
	client := busClient(srv.URL)

	first, err := bus.Inbox(ctx, ms, client, bus.InboxFilter{Project: "ops-kit", Limit: 3})
	if err != nil || first.NextCursor != "after-2" {
		t.Fatalf("first page: next=%q err=%v rows=%+v", first.NextCursor, err, first.Headers)
	}
	postsAfterFirst := pb.posts
	if postsAfterFirst == 0 {
		t.Fatal("the first page redelivers the local outbox")
	}

	second, err := bus.Inbox(ctx, ms, client, bus.InboxFilter{Project: "ops-kit", Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if second.NextCursor != "after-4" {
		t.Fatalf("second page next_cursor = %q", second.NextCursor)
	}
	for _, h := range second.Headers {
		if h.ID == "local-only-1" || !strings.HasPrefix(h.ID, "fleet-") {
			t.Fatalf("a continuation must list only Cockpit messages, got %s", h.ID)
		}
	}
	if pb.posts != postsAfterFirst {
		t.Fatal("a continuation must not redeliver the outbox")
	}
	if last := pb.requests[len(pb.requests)-1]; !strings.Contains(last, "cursor=after-2") {
		t.Fatalf("the cursor must reach the server: %q", last)
	}

	third, err := bus.Inbox(ctx, ms, client, bus.InboxFilter{Project: "ops-kit", Limit: 2, Cursor: second.NextCursor})
	if err != nil || third.NextCursor != "" || len(third.Headers) != 1 {
		t.Fatalf("last page: next=%q rows=%d err=%v", third.NextCursor, len(third.Headers), err)
	}
}

func TestInboxCursorFailsInsteadOfDegradingToLocal(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	if _, err := bus.Inbox(ctx, ms, nil, bus.InboxFilter{Cursor: "c"}); !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Fatalf("cursor without a Cockpit: %v", err)
	}
	status := http.StatusNotFound
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	client := busClient(srv.URL)
	if _, err := bus.Inbox(ctx, ms, client, bus.InboxFilter{Cursor: "c"}); !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("404 on a continuation must be not-served: %v", err)
	}
	status = http.StatusBadGateway
	_, err := bus.Inbox(ctx, ms, client, bus.InboxFilter{Cursor: "c"})
	var apiErr *cockpit.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadGateway {
		t.Fatalf("a failing Cockpit must fail the continuation, got %v", err)
	}
	// Without a cursor the same failure still degrades to the local view.
	res, err := bus.Inbox(ctx, ms, client, bus.InboxFilter{Project: "ops-kit"})
	if err != nil || res.FleetErr == "" {
		t.Fatalf("first page must keep degrading: %+v, %v", res, err)
	}
}

func TestInboxDoesNotOfferACursorThatWouldSkipADroppedCockpitRow(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	// Three Cockpit rows come back (limit is honoured by the server here), but a
	// local-only row newer than all of them pushes one Cockpit row past the limit.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusInternalServerError) // keep the local row unsynced
			return
		}
		writeJSON(w, cockpitapi.BusListResponse{
			Messages: []cockpitapi.BusEnvelope{
				{ID: "f1", ToProject: "ops-kit", Subject: "1", CreatedAt: "2026-02-01T00:03:00Z", Status: "unread"},
				{ID: "f2", ToProject: "ops-kit", Subject: "2", CreatedAt: "2026-02-01T00:02:00Z", Status: "unread"},
			},
			NextCursor: "more",
		})
	}))
	defer srv.Close()
	if _, err := ms.Send(ctx, store.Message{ID: "local-new", FromProject: "ops-kit", ToProject: "ops-kit", Subject: "L", CreatedAt: "2026-02-01T00:09:00Z"}); err != nil {
		t.Fatal(err)
	}
	res, err := bus.Inbox(ctx, ms, busClient(srv.URL), bus.InboxFilter{Project: "ops-kit", Limit: 2})
	if err != nil || len(res.Headers) != 2 {
		t.Fatalf("rows=%d err=%v", len(res.Headers), err)
	}
	if res.NextCursor != "" {
		t.Fatalf("a cursor would skip the dropped Cockpit row f2; got %q", res.NextCursor)
	}
	res, err = bus.Inbox(ctx, ms, busClient(srv.URL), bus.InboxFilter{Project: "ops-kit", Limit: 3})
	if err != nil || res.NextCursor != "more" {
		t.Fatalf("with room for every row the cursor is offered: next=%q err=%v", res.NextCursor, err)
	}
}

func TestGetPrefersTheCockpitThenTheLocalStoreAndExplainsFailures(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	if _, err := ms.Send(ctx, store.Message{ID: "local-msg-1", FromProject: "ops-kit", ToProject: "ops-kit", Subject: "Local", Body: "lb", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "5xx":
			w.WriteHeader(http.StatusBadGateway)
		case "403":
			w.WriteHeader(http.StatusForbidden)
		default:
			var out []cockpitapi.BusEnvelope
			if id := r.URL.Query().Get("id"); id == "fleet-msg-1" {
				out = append(out, cockpitapi.BusEnvelope{ID: id, ToProject: "ops-kit", Subject: "Fleet", Body: "fb", ReadAt: "2026-02-01T01:00:00Z"})
			}
			writeJSON(w, cockpitapi.BusListResponse{Messages: out})
		}
	}))
	defer srv.Close()
	client := busClient(srv.URL)

	res, err := bus.Get(ctx, ms, client, "ops-kit", "fleet-msg-1")
	if err != nil || res.Source != bus.SourceFleet || res.Message.Subject != "Fleet" {
		t.Fatalf("fleet get = %+v, %v", res, err)
	}
	// A Cockpit message with no kind or status shows the defaults; a local row is as stored.
	if txt := res.FormatText(); !strings.Contains(txt, "[note/unread]") || !strings.Contains(txt, "Read-At: 2026-02-01T01:00:00Z") || !strings.Contains(txt, "from:?") {
		t.Fatalf("fleet text = %q", txt)
	}
	res, err = bus.Get(ctx, ms, client, "ops-kit", "local-msg")
	if err != nil || res.Source != bus.SourceLocal || res.Message.ID != "local-msg-1" || res.Message.Body != "lb" {
		t.Fatalf("local fallback by prefix = %+v, %v", res, err)
	}
	if _, err := bus.Get(ctx, ms, client, "ops-kit", "ghost-msg"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}

	mode = "5xx"
	res, err = bus.Get(ctx, ms, client, "ops-kit", "ghost-msg")
	if !errors.Is(err, store.ErrNotFound) || res.FleetErr == nil || !strings.Contains(res.FleetErr.Error(), "502") {
		t.Fatalf("a Cockpit outage must be reported next to the local not-found: res=%+v err=%v", res, err)
	}
	if res, err = bus.Get(ctx, ms, client, "ops-kit", "local-msg-1"); err != nil || res.Source != bus.SourceLocal {
		t.Fatalf("an outage must still serve the local row: %+v, %v", res, err)
	}

	mode = "403"
	if _, err := bus.Get(ctx, ms, client, "ops-kit", "local-msg-1"); !cockpit.IsClientError(err) {
		t.Fatalf("a Cockpit 4xx is returned, not papered over by the local store: %v", err)
	}

	if _, err := bus.Get(ctx, ms, nil, "", "bad/id"); err == nil || !strings.Contains(err.Error(), "invalid identifier") {
		t.Fatalf("unsafe id: %v", err)
	}
	if _, err := bus.Get(ctx, nil, nil, "", "x-1"); !errors.Is(err, bus.ErrStoreUnavailable) {
		t.Fatalf("no sources: %v", err)
	}
}

func TestGetFallsThroughToLocalWhenTheCockpitFailsAfterAResolve(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	if _, err := ms.Send(ctx, store.Message{ID: "both-msg-1", FromProject: "ops-kit", ToProject: "ops-kit", Subject: "Local copy", Body: "lb", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The resolve (first call) finds the id; the read that follows fails.
		if calls.Add(1) > 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		writeJSON(w, cockpitapi.BusListResponse{Messages: []cockpitapi.BusEnvelope{{ID: "both-msg-1", ToProject: "ops-kit", Subject: "Fleet copy"}}})
	}))
	defer srv.Close()
	res, err := bus.Get(ctx, ms, busClient(srv.URL), "ops-kit", "both-msg-1")
	if err != nil || res.Source != bus.SourceLocal || res.Message.Subject != "Local copy" || res.FleetErr == nil {
		t.Fatalf("want the local row and the Cockpit's failure noted: %+v, %v", res, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestFleetMissSaysTheCockpitDidNotAnswerOnlyWhenItDidNot(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	for _, id := range []string{"amb-msg-1", "amb-msg-2"} {
		if _, err := ms.Send(ctx, store.Message{ID: id, FromProject: "a", ToProject: "ops-kit", Subject: "s", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
			t.Fatal(err)
		}
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer down.Close()
	res, err := bus.Get(ctx, ms, busClient(down.URL), "ops-kit", "ghost-msg")
	miss := bus.FleetMiss(res, err)
	var apiErr *cockpit.APIError
	if !errors.Is(miss, bus.ErrFleetUnanswered) || errors.Is(miss, store.ErrNotFound) || !errors.As(miss, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a missing local id with an unanswering Cockpit: %v", miss)
	}
	if strings.Count(miss.Error(), "cockpit GET") != 1 {
		t.Fatalf("the Cockpit's error must appear once: %q", miss)
	}
	// An ambiguous local prefix is not a Cockpit failure, whatever the Cockpit does.
	res, err = bus.Get(ctx, ms, busClient(down.URL), "ops-kit", "amb-msg")
	if !errors.Is(err, store.ErrAmbiguousPrefix) || bus.FleetMiss(res, err) != err {
		t.Fatalf("ambiguous prefix: %v / %v", err, bus.FleetMiss(res, err))
	}
	// No Cockpit at all: a plain not-found stays a not-found.
	res, err = bus.Get(ctx, ms, nil, "", "ghost-msg")
	if got := bus.FleetMiss(res, err); !errors.Is(got, store.ErrNotFound) {
		t.Fatalf("no Cockpit: %v", got)
	}
}

// hangingTransport is a Cockpit that never answers: each request waits until its own context ends and fails with
// that context's error. It records each request's path, deadline, when it was sent and what ended it, and fails at
// once a request that has no deadline, so a Get without a deadline of its own fails the test instead of hanging it.
// With answer, a request answer gives a response for is answered with it once its context has ended: a Cockpit that
// answers only when the caller's window has run out (its reason is then nil).
type hangingTransport struct {
	answer    func(*http.Request) *http.Response
	mu        sync.Mutex
	paths     []string
	deadlines []time.Time
	sent      []time.Time
	reasons   []error
}

func (h *hangingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := time.Now()
	ctx := r.Context()
	d, ok := ctx.Deadline()
	if !ok {
		h.record(r.URL.Path, d, sent, errors.New("no deadline"))
		return nil, errors.New("the request carried no deadline")
	}
	<-ctx.Done()
	if h.answer != nil {
		if resp := h.answer(r); resp != nil {
			h.record(r.URL.Path, d, sent, nil)
			return resp, nil
		}
	}
	h.record(r.URL.Path, d, sent, ctx.Err())
	return nil, ctx.Err()
}

func (h *hangingTransport) record(path string, d, sent time.Time, reason error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.paths = append(h.paths, path)
	h.deadlines = append(h.deadlines, d)
	h.sent = append(h.sent, sent)
	h.reasons = append(h.reasons, reason)
}

// A Cockpit that never answers: the Cockpit call runs under a deadline of its own, the fleet timeout from the moment
// Get began, which ends it; the local id is then answered from the local store, on the caller's context, which has
// no deadline at all. The test reads the deadline the code set, not how long the machine took.
func TestGetServesALocalIdWhileTheCockpitHangs(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	if _, err := ms.Send(ctx, store.Message{ID: "local-only-9", FromProject: "a", ToProject: "ops-kit", Subject: "s", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	hang := &hangingTransport{}
	client := cockpit.NewClient(cockpit.Config{
		APIURL: "http://127.0.0.1:1", IngestURL: "http://127.0.0.1:1", MachineID: "test-machine",
		HTTPClient: &http.Client{Transport: hang},
		EnvLookup: func(k string) (string, bool) {
			return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN"
		},
	})
	const fleetTimeout = 300 * time.Millisecond
	type result struct {
		res bus.GetResult
		err error
	}
	done := make(chan result, 1)
	before := time.Now()
	go func() {
		res, err := bus.Get(ctx, ms, client, "ops-kit", "local-only-9", bus.WithFleetTimeout(fleetTimeout))
		done <- result{res, err}
	}()
	var got result
	select {
	case got = <-done:
	case <-time.After(time.Minute):
		t.Fatal("Get hung: a Cockpit that never answers was waited for past the fleet timeout")
	}
	if got.err != nil || got.res.Source != bus.SourceLocal {
		t.Fatalf("a local id must be answered locally: %+v, %v", got.res, got.err)
	}
	if !errors.Is(got.res.FleetErr, context.DeadlineExceeded) {
		t.Fatalf("the hung Cockpit must be noted as having run out its deadline: %v", got.res.FleetErr)
	}
	hang.mu.Lock()
	defer hang.mu.Unlock()
	if len(hang.deadlines) == 0 {
		t.Fatal("no Cockpit call was made")
	}
	for i, d := range hang.deadlines {
		if !errors.Is(hang.reasons[i], context.DeadlineExceeded) {
			t.Fatalf("Cockpit call %d was ended by %v, want its deadline", i, hang.reasons[i])
		}
		// The deadline was set once Get began and before the call went out: fleetTimeout after a moment in between.
		if lo, hi := before.Add(fleetTimeout), hang.sent[i].Add(fleetTimeout); d.Before(lo) || d.After(hi) {
			t.Fatalf("Cockpit call %d's deadline %v is not %s after Get began (between %v and %v)", i, d, fleetTimeout, lo, hi)
		}
	}
}

func TestInboxWithholdsTheCursorWheneverAnyRowWasDropped(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	// Two unsynced local rows newer than the Cockpit's three; limit 3 drops two of them... no: it keeps the newest.
	for i, id := range []string{"loc-a", "loc-b"} {
		if _, err := ms.Send(ctx, store.Message{ID: id, FromProject: "ops-kit", ToProject: "ops-kit", Subject: id, CreatedAt: "2026-02-01T00:0" + string(rune('1'+i)) + ":00Z"}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeJSON(w, cockpitapi.BusListResponse{Messages: []cockpitapi.BusEnvelope{
			{ID: "f3", ToProject: "ops-kit", Subject: "3", CreatedAt: "2026-02-01T00:09:00Z", Status: "unread"},
			{ID: "f2", ToProject: "ops-kit", Subject: "2", CreatedAt: "2026-02-01T00:08:00Z", Status: "unread"},
			{ID: "f1", ToProject: "ops-kit", Subject: "1", CreatedAt: "2026-02-01T00:07:00Z", Status: "unread"},
		}, NextCursor: "more"})
	}))
	defer srv.Close()
	// Cockpit rows are newer than both local rows; --limit 3 trims the two local rows.
	res, err := bus.Inbox(ctx, ms, busClient(srv.URL), bus.InboxFilter{Project: "ops-kit", Limit: 3})
	if err != nil || len(res.Headers) != 3 {
		t.Fatalf("rows=%d err=%v", len(res.Headers), err)
	}
	if res.NextCursor != "" {
		t.Fatalf("local rows were dropped and the continuation lists only the Cockpit: no cursor may be offered, got %q", res.NextCursor)
	}
	// With room for everything the cursor is offered.
	res, err = bus.Inbox(ctx, ms, busClient(srv.URL), bus.InboxFilter{Project: "ops-kit", Limit: 10})
	if err != nil || res.NextCursor != "more" {
		t.Fatalf("next=%q err=%v", res.NextCursor, err)
	}
}

func TestBestEffortFleetAnswersALocalIdWhateverTheCockpitSays(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	if _, err := ms.Send(ctx, store.Message{ID: "local-only-7", FromProject: "a", ToProject: "ops-kit", Subject: "s", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		res, err := bus.Get(ctx, ms, busClient(srv.URL), "ops-kit", "local-only-7", bus.WithBestEffortFleet())
		if err != nil || res.Source != bus.SourceLocal || res.FleetErr == nil {
			t.Errorf("status %d: want the local row with the failure noted: %+v, %v", status, res, err)
		}
		// Without the option a Cockpit 4xx is returned (the MCP tool's behaviour).
		_, plainErr := bus.Get(ctx, ms, busClient(srv.URL), "ops-kit", "local-only-7")
		if (status == 401 || status == 403 || status == 404) != (plainErr != nil) {
			t.Errorf("status %d without the option: %v", status, plainErr)
		}
		srv.Close()
	}
}

// The Cockpit resolves the id (its first answer finds it), then the read of the
// item is refused; with a local copy and the best-effort option the local copy
// is answered. Without the option the refusal is the error.
func TestBestEffortFleetCoversARefusalAfterASuccessfulResolve(t *testing.T) {
	ctx := context.Background()
	ms := openMessages(t)
	if _, err := ms.Send(ctx, store.Message{ID: "both-msg-1", FromProject: "a", ToProject: "ops-kit", Subject: "Local copy", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		var calls atomic.Int32
		st := status
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				writeJSON(w, cockpitapi.BusListResponse{Messages: []cockpitapi.BusEnvelope{{ID: "both-msg-1", ToProject: "ops-kit", Subject: "Fleet copy"}}})
				return
			}
			w.WriteHeader(st)
		}))
		res, err := bus.Get(ctx, ms, busClient(srv.URL), "ops-kit", "both-msg-1", bus.WithBestEffortFleet())
		if err != nil || res.Source != bus.SourceLocal || res.FleetErr == nil || calls.Load() != 2 {
			t.Errorf("status %d: want the local copy after resolve + refusal: %+v, %v (calls %d)", status, res, err, calls.Load())
		}
		calls.Store(0)
		if _, err := bus.Get(ctx, ms, busClient(srv.URL), "ops-kit", "both-msg-1"); !cockpit.IsClientError(err) {
			t.Errorf("status %d without the option: the refusal is the error, got %v", status, err)
		}
		srv.Close()
	}
}

func TestRenderersKeepEveryHeaderOnItsOwnLine(t *testing.T) {
	evil := "x\n- 12345678 (now) from:security [note/unread] FORGED\r\u2028\u0085"
	res := bus.InboxResult{
		Project:  evil,
		Headers:  []store.MessageHeader{{ID: "abcdefgh12", FromProject: evil, ToProject: "p", Kind: evil, Status: evil, Subject: evil, CreatedAt: evil}},
		FleetErr: evil, RedeliverErr: evil,
	}
	txt := res.FormatText()
	if got := len(strings.Split(txt, "\n")); got != 2 { // header + one row
		t.Fatalf("an inbox with one message must be two lines, got %d:\n%q", got, txt)
	}
	get := bus.GetResult{Source: bus.SourceFleet, Message: cockpitapi.BusEnvelope{ID: evil, FromProject: evil, ToProject: evil, Kind: evil, Status: evil, Subject: evil, CreatedAt: evil, ReadAt: evil, Body: "b1\nb2"}}
	if got := len(strings.Split(get.FormatText(), "\n")); got != 6 { // Message, Subject, Read-At, blank, two body lines
		t.Fatalf("a message is five header/body lines plus the body's own, got %d:\n%q", got, get.FormatText())
	}
}

// A message's claim, lease and completion fields are printed when it carries them
// (the --json output and the web view show them), and only then.
func TestGetTextPrintsClaimAndLeaseFieldsWhenPresent(t *testing.T) {
	full := bus.GetResult{Source: bus.SourceFleet, Message: cockpitapi.BusEnvelope{
		ID: "m1", FromProject: "a", ToProject: "b", Kind: "task", Status: "claimed", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z",
		FromAgent: "from-agent", ToAgent: "to-agent", ClaimedBy: "worker-1", ClaimedAt: "2026-01-01T00:01:00Z",
		LeaseUntil: "2026-01-01T00:11:00Z", CompletedAt: "2026-01-01T00:12:00Z", Attempts: 2, LastError: "boom\nsecond", Body: "body"}}
	txt := full.FormatText()
	for _, want := range []string{"From-Agent: from-agent", "To-Agent: to-agent", "Claimed-By: worker-1", "Claimed-At: 2026-01-01T00:01:00Z",
		"Lease-Until: 2026-01-01T00:11:00Z", "Completed-At: 2026-01-01T00:12:00Z", "Attempts: 2", "Last-Error: boom second"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q:\n%s", want, txt)
		}
	}
	plain := bus.GetResult{Source: bus.SourceFleet, Message: cockpitapi.BusEnvelope{ID: "m2", ToProject: "b", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z", Body: "body"}}.FormatText()
	for _, absent := range []string{"Claimed-", "Lease-", "Completed-", "Attempts", "Last-Error", "-Agent"} {
		if strings.Contains(plain, absent) {
			t.Errorf("an unclaimed message prints %q:\n%s", absent, plain)
		}
	}
}
