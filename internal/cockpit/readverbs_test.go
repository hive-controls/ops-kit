package cockpit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

var readEnv = map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1"}

func TestGetMemoryEntryEscapesTheIDAndUsesTheReadCredential(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.EscapedPath(), r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "a/b c", Title: "T", Tags: []string{"x"}})
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)
	got, err := c.GetMemoryEntry(context.Background(), "a/b c")
	if err != nil || got.ID != "a/b c" || got.Title != "T" || len(got.Tags) != 1 {
		t.Fatalf("entry = %+v, %v", got, err)
	}
	if gotPath != "/v1/memory/a%2Fb%20c" {
		t.Fatalf("path = %q, want the id path-escaped", gotPath)
	}
	if gotAuth != "Bearer read-tok-1" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
}

func TestGetMemoryEntryNeverRequestsTheSearchRoute(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)
	for _, id := range []string{"search", "", "  "} {
		_, err := c.GetMemoryEntry(context.Background(), id)
		var apiErr *cockpit.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("id %q: want a local 404 APIError, got %v", id, err)
		}
	}
	if hits != 0 {
		t.Fatalf("%d requests reached the server; the id %q is the search route", hits, "search")
	}
}

func TestListNodesAndGetNode(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/v1/fleet/nodes":
			_ = json.NewEncoder(w).Encode(cockpitapi.NodeListResponse{Nodes: []cockpitapi.Node{{MachineID: "m-1"}, {MachineID: "m-2"}}})
		case "/v1/fleet/nodes/m%2F3":
			_ = json.NewEncoder(w).Encode(cockpitapi.Node{MachineID: "m/3", Label: "L"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"no such machine"}`))
		}
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)
	nodes, err := c.ListNodes(context.Background())
	if err != nil || len(nodes) != 2 || nodes[1].MachineID != "m-2" {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}
	n, err := c.GetNode(context.Background(), "m/3")
	if err != nil || n.Label != "L" {
		t.Fatalf("node = %+v, %v", n, err)
	}
	_, err = c.GetNode(context.Background(), "ghost")
	var apiErr *cockpit.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound || !strings.Contains(apiErr.ErrMsg, "no such machine") {
		t.Fatalf("unknown machine: %v", err)
	}
	if _, err := c.GetNode(context.Background(), " "); err == nil {
		t.Fatal("a blank machine id must be rejected before any request")
	}
	if len(paths) != 3 {
		t.Fatalf("requests = %v", paths)
	}
}

// sentCall is one request a deadlineTransport saw: its path, its context's deadline, when it was sent and what
// ended it (nil for an answer).
type sentCall struct {
	path     string
	deadline time.Time
	sent     time.Time
	ended    error
}

// errNoDeadline ends a request that carries no deadline of its own.
var errNoDeadline = errors.New("the request carried no deadline")

// deadlineTransport records each request's deadline, when it was sent and what ended it, and fails at once a
// request that has no deadline, so a call without a deadline of its own fails the test instead of hanging it. With
// base it sends each request on through base; without one it is a Cockpit that never answers: each request waits
// until its own context ends and fails with that context's error.
type deadlineTransport struct {
	base  http.RoundTripper
	mu    sync.Mutex
	calls []sentCall
}

func (d *deadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := sentCall{path: r.URL.Path, sent: time.Now()}
	ctx := r.Context()
	var ok bool
	if c.deadline, ok = ctx.Deadline(); !ok {
		c.ended = errNoDeadline
		d.record(c)
		return nil, errNoDeadline
	}
	if d.base != nil {
		resp, err := d.base.RoundTrip(r)
		c.ended = err
		d.record(c)
		return resp, err
	}
	<-ctx.Done()
	c.ended = ctx.Err()
	d.record(c)
	return nil, ctx.Err()
}

func (d *deadlineTransport) record(c sentCall) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, c)
}

func (d *deadlineTransport) sentCalls() []sentCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]sentCall(nil), d.calls...)
}

// wantDeadline fails the test unless c carried the deadline timeout after a moment between before (when the call
// began) and its send: the deadline the code set, not how long the machine took.
func wantDeadline(t *testing.T, what string, c sentCall, before time.Time, timeout time.Duration) {
	t.Helper()
	if lo, hi := before.Add(timeout), c.sent.Add(timeout); c.deadline.Before(lo) || c.deadline.After(hi) {
		t.Fatalf("%s: the call to %s had the deadline %v (ended by %v), want %s after a moment between the call's start and the send (between %v and %v)",
			what, c.path, c.deadline, c.ended, timeout, lo, hi)
	}
}

// The read verbs run under the read deadline: Config.ReadTimeout when set, which
// ends a call to a Cockpit that never answers, and DefaultReadTimeout otherwise.
// The test reads the deadline each call carried and what ended it, not how long
// the machine took.
func TestReadVerbsAreBoundedByTheReadDeadline(t *testing.T) {
	const readTimeout = 150 * time.Millisecond
	for _, c := range []struct {
		name    string
		timeout time.Duration // Config.ReadTimeout
		want    time.Duration
		base    http.RoundTripper
	}{
		// A Cockpit that never answers: the configured read deadline ends each call.
		{"configured", readTimeout, readTimeout, nil},
		// No timeout configured: each call carries DefaultReadTimeout, read from a Cockpit that refuses at once.
		{"default", 0, cockpit.DefaultReadTimeout, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &deadlineTransport{base: c.base}
			cl := metaClient(t, "http://127.0.0.1:1", readEnv, func(cfg *cockpit.Config) {
				cfg.ReadTimeout = c.timeout
				// The shared HTTP client's own limit must not be what stops these.
				cfg.HTTPClient = &http.Client{Transport: rec, Timeout: time.Minute}
			})
			calls := []struct {
				name string
				call func() error
			}{
				{"GetMemoryEntry", func() error { _, err := cl.GetMemoryEntry(context.Background(), "id-1"); return err }},
				{"ListNodes", func() error { _, err := cl.ListNodes(context.Background()); return err }},
				{"GetNode", func() error { _, err := cl.GetNode(context.Background(), "m-1"); return err }},
			}
			for i, call := range calls {
				before := time.Now()
				err := call.call()
				sent := rec.sentCalls()
				if len(sent) != i+1 {
					t.Fatalf("%s: %d Cockpit call(s) in all, want one more", call.name, len(sent))
				}
				wantDeadline(t, call.name, sent[i], before, c.want)
				if c.base == nil && (!errors.Is(err, context.DeadlineExceeded) || !errors.Is(sent[i].ended, context.DeadlineExceeded)) {
					t.Errorf("%s: want the call ended by its deadline and a deadline error, got %v (call ended by %v)", call.name, err, sent[i].ended)
				}
			}
		})
	}
}

func TestDefaultReadTimeoutIsTight(t *testing.T) {
	if cockpit.DefaultReadTimeout != cockpit.DefaultNodePushTimeout || cockpit.DefaultReadTimeout > 10*time.Second {
		t.Fatalf("DefaultReadTimeout = %v", cockpit.DefaultReadTimeout)
	}
}

func TestListBusMessagesPageSendsTheCursorAndReturnsNextCursor(t *testing.T) {
	var query map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query()
		_ = json.NewEncoder(w).Encode(cockpitapi.BusListResponse{
			Messages:   []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "p", Subject: "s"}},
			NextCursor: "cur-2",
		})
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)

	page, err := c.ListBusMessagesPage(context.Background(), cockpitapi.BusListParams{Project: "p", Limit: 5}, "cur-1")
	if err != nil || page.NextCursor != "cur-2" || len(page.Messages) != 1 {
		t.Fatalf("page = %+v, %v", page, err)
	}
	if got := query[cockpitapi.QueryCursor]; len(got) != 1 || got[0] != "cur-1" {
		t.Fatalf("cursor query = %v", got)
	}
	if got := query[cockpitapi.QueryLimit]; len(got) != 1 || got[0] != "5" {
		t.Fatalf("limit query = %v", got)
	}

	// The unchanged list call sends no cursor and still returns just the messages.
	msgs, err := c.ListBusMessages(context.Background(), cockpitapi.BusListParams{Project: "p"})
	if err != nil || len(msgs) != 1 {
		t.Fatalf("msgs = %+v, %v", msgs, err)
	}
	if _, has := query[cockpitapi.QueryCursor]; has {
		t.Fatalf("ListBusMessages must not send a cursor: %v", query)
	}
}
