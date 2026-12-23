package bus_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// hangGuard is how long a test in this package waits before it calls the code hung. It only catches a hang: no test
// asserts that anything took less than it.
const hangGuard = time.Minute

// inboxWindow is the window bus.Inbox gives each of its Cockpit steps.
const inboxWindow = 2 * time.Second

// clientOver is busClient reaching the Cockpit through rt.
func clientOver(url string, rt http.RoundTripper) *cockpit.Client {
	return cockpit.NewClient(cockpit.Config{
		APIURL: url, IngestURL: url, MachineID: "test-machine",
		HTTPClient: &http.Client{Transport: rt},
		EnvLookup: func(k string) (string, bool) {
			return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN"
		},
	})
}

type inboxOutcome struct {
	res bus.InboxResult
	err error
}

// runInbox runs bus.Inbox on a context with no deadline of its own and fails the test if it hangs.
func runInbox(t *testing.T, ms *store.MessageStore, client *cockpit.Client, filter bus.InboxFilter) inboxOutcome {
	t.Helper()
	done := make(chan inboxOutcome, 1)
	go func() {
		res, err := bus.Inbox(context.Background(), ms, client, filter)
		done <- inboxOutcome{res, err}
	}()
	select {
	case got := <-done:
		return got
	case <-time.After(hangGuard):
		t.Fatal("Inbox hung: a Cockpit that never answers was waited for past every window")
		return inboxOutcome{}
	}
}

// wantWindow fails the test unless call i went to path and carried a deadline of window after a moment between lo
// (the earliest the window may start) and the call's send.
func wantWindow(t *testing.T, h *hangingTransport, i int, path string, lo time.Time) {
	t.Helper()
	d, sent := h.deadlines[i], h.sent[i]
	if h.paths[i] != path {
		t.Fatalf("Cockpit call %d went to %s, want %s (calls %v)", i, h.paths[i], path, h.paths)
	}
	if first, last := lo.Add(inboxWindow), sent.Add(inboxWindow); d.Before(first) || d.After(last) {
		t.Fatalf("Cockpit call %d to %s had the deadline %v, want %s after a moment between %v and its send %v (between %v and %v)",
			i, path, d, inboxWindow, lo, sent, first, last)
	}
}

// A Cockpit that never answers, and an outbox row to redeliver: the redelivery and the list each run under a window
// of their own, and the list's starts only after the redelivery's has ended, so the redelivery cannot use up the
// list's time. The test reads the deadline each call carried and what ended it, not how long the machine took.
func TestInboxGivesTheListAWindowOfItsOwnAfterTheRedelivery(t *testing.T) {
	t.Parallel()
	ms := openMessages(t)
	if _, err := ms.Send(context.Background(), store.Message{ID: "outbox-1", FromProject: "ops-kit", ToProject: "repo-a", Subject: "s", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	hang := &hangingTransport{}
	client := clientOver("http://127.0.0.1:1", hang)

	before := time.Now()
	got := runInbox(t, ms, client, bus.InboxFilter{Project: "repo-a"})
	if got.err != nil || len(got.res.Headers) != 1 || got.res.Headers[0].ID != "outbox-1" {
		t.Fatalf("the inbox must answer with the local row: %+v, %v", got.res, got.err)
	}
	if got.res.RedeliverErr == "" || got.res.FleetErr == "" {
		t.Fatalf("both Cockpit steps must report the hung Cockpit: %+v", got.res)
	}

	hang.mu.Lock()
	defer hang.mu.Unlock()
	if len(hang.deadlines) != 2 {
		t.Fatalf("%d Cockpit call(s) %v, want 2: the redelivery, then the list", len(hang.deadlines), hang.paths)
	}
	for i, reason := range hang.reasons {
		if !errors.Is(reason, context.DeadlineExceeded) {
			t.Fatalf("Cockpit call %d to %s was ended by %v, want its own deadline", i, hang.paths[i], reason)
		}
	}
	wantWindow(t, hang, 0, cockpitapi.RouteBusMessages, before)
	// The list's window starts once the redelivery's has run out.
	wantWindow(t, hang, 1, cockpitapi.RouteBusMessages, hang.deadlines[0])
}

// A continuation (--cursor) whose cached handshake is old and refuses the bus: the gate fetches the handshake once,
// and that fetch takes its whole window before the Cockpit answers that it serves the bus. The list then runs under a
// window of its own that starts after the fetch, so the gate cannot use up the list's time.
func TestInboxCursorGivesTheListAWindowOfItsOwnAfterTheGate(t *testing.T) {
	t.Parallel()
	ms := openMessages(t)
	dataDir := t.TempDir()
	const url = "http://127.0.0.1:1"
	old := time.Now().Add(-2 * cockpit.HandshakeRefreshInterval)
	lacking := &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityMemory}}
	if err := cockpit.WriteMetaCache(dataDir, url, lacking, old); err != nil {
		t.Fatal(err)
	}
	serving := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityBus}}
	hang := &hangingTransport{answer: func(r *http.Request) *http.Response {
		if r.URL.Path == cockpitapi.RouteMeta {
			return jsonResponse(http.StatusOK, serving)
		}
		return nil
	}}
	client := clientOver(url, hang)

	before := time.Now()
	got := runInbox(t, ms, client, bus.InboxFilter{Project: "repo-a", Cursor: "page-2", DataDir: dataDir})
	if !errors.Is(got.err, context.DeadlineExceeded) {
		t.Fatalf("the continuation must fail with the list's own deadline: %+v, %v", got.res, got.err)
	}

	hang.mu.Lock()
	defer hang.mu.Unlock()
	if len(hang.deadlines) != 2 || hang.reasons[0] != nil || !errors.Is(hang.reasons[1], context.DeadlineExceeded) {
		t.Fatalf("Cockpit calls %v ended by %v, want the handshake (answered) and then the list (ended by its deadline)", hang.paths, hang.reasons)
	}
	if lo, hi := before.Add(cockpit.HandshakeProbeTimeout), hang.sent[0].Add(cockpit.HandshakeProbeTimeout); hang.paths[0] != cockpitapi.RouteMeta || hang.deadlines[0].Before(lo) || hang.deadlines[0].After(hi) {
		t.Fatalf("the handshake call to %s had the deadline %v, want %s after a moment between %v and %v", hang.paths[0], hang.deadlines[0], cockpit.HandshakeProbeTimeout, before, hang.sent[0])
	}
	// The list's window starts once the handshake's has run out.
	wantWindow(t, hang, 1, cockpitapi.RouteBusMessages, hang.deadlines[0])
}
