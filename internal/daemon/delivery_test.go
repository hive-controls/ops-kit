package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

type deliveryFixture struct {
	d       *Daemon
	mem     *store.MemoryStore
	msgs    *store.MessageStore
	now     *time.Time
	mu      sync.Mutex
	pushed  []string // memory entry titles that reached the server, in order
	sent    []string // bus message ids that reached the server
	reply   func(path, key string) (int, http.Header)
	hang    string      // a route whose requests never answer until their context ends
	hung    deadlineLog // the requests held on that route: their deadlines and what ended them
	started time.Time
}

// deliveryIngestURL is the ingest URL of the fixture's Cockpit client.
const deliveryIngestURL = "http://127.0.0.1:18080"

// newDeliveryFixture builds a daemon against a fake Cockpit. Each pre runs with
// the daemon's data directory before the daemon is created, so a test can leave
// the record a previous run would have left.
func newDeliveryFixture(t *testing.T, pre ...func(dataDir string)) *deliveryFixture {
	t.Helper()
	tmp := t.TempDir()
	for _, p := range pre {
		p(filepath.Join(tmp, "data"))
	}
	f := &deliveryFixture{}
	var err error
	if f.mem, err = store.OpenMemoryStore(filepath.Join(tmp, "mem.db")); err != nil {
		t.Fatal(err)
	}
	if f.msgs, err = store.OpenMessageStore(filepath.Join(tmp, "msg.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.mem.Close(); _ = f.msgs.Close() })
	cur := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	f.now, f.started = &cur, cur
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var raw []byte
		if req.Body != nil {
			raw, _ = io.ReadAll(req.Body)
		}
		key := ""
		switch req.URL.Path {
		case cockpitapi.RouteMemory:
			var es []cockpitapi.MemoryPushEntry
			_ = json.Unmarshal(raw, &es)
			if len(es) == 1 {
				key = es[0].Summary // the kit's title travels as Summary
			}
		case cockpitapi.RouteBusMessages:
			var es []cockpitapi.BusEnvelope
			_ = json.Unmarshal(raw, &es)
			if len(es) == 1 {
				key = es[0].ID
			}
		}
		f.mu.Lock()
		reply, hang := f.reply, f.hang
		f.mu.Unlock()
		if hang != "" && req.URL.Path == hang {
			return f.hung.hang(req)
		}
		status, hdr := http.StatusOK, http.Header{}
		if reply != nil {
			status, hdr = reply(req.URL.Path, key)
		}
		if status/100 == 2 {
			f.mu.Lock()
			if req.URL.Path == cockpitapi.RouteMemory {
				f.pushed = append(f.pushed, key)
			} else if req.URL.Path == cockpitapi.RouteBusMessages {
				f.sent = append(f.sent, key)
			}
			f.mu.Unlock()
		}
		resp := jsonResponse(status, map[string]any{"error": "reply " + fmt.Sprint(status)})
		for k, v := range hdr {
			resp.Header[k] = v
		}
		return resp, nil
	})
	f.d, err = New(Options{
		DataDir:             filepath.Join(tmp, "data"),
		MachineID:           "mac-test-1",
		Cockpit:             newTestCockpitClient(t, rt, "", ""),
		Memory:              f.mem,
		Messages:            f.msgs,
		JanitorSyncInterval: 15 * time.Second,
		PurgeInterval:       24 * time.Hour,
		Now:                 func() time.Time { return *f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// K2/K4/K5 for the memory push: refused entries (the server's 400, an entry over
// a limit, an entry from another machine) take their terminal state, none of them
// delays the good entry behind them, and the local entries are kept.
func TestJanitorMemoryPushRefusesPermanentlyAndNeverStarves(t *testing.T) {
	ctx := context.Background()
	f := newDeliveryFixture(t)
	f.reply = func(path, key string) (int, http.Header) {
		if strings.HasPrefix(key, "server-refuses-") {
			return http.StatusBadRequest, nil
		}
		return http.StatusOK, nil
	}
	for i := 0; i < 25; i++ { // more than one batch of refusals ahead of the good entry
		if _, err := f.mem.WriteEntry(ctx, store.Entry{ID: fmt.Sprintf("r-%02d", i), Title: fmt.Sprintf("server-refuses-%02d", i), CreatedAt: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC).Format(time.RFC3339)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.mem.WriteEntry(ctx, store.Entry{ID: "too-big", Title: "too-big", Body: strings.Repeat("x", cockpitapi.MemoryMaxBodyBytes+1), CreatedAt: "2026-01-02T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mem.WriteEntry(ctx, store.Entry{ID: "foreign", Title: "foreign", OriginMachine: "another-machine", CreatedAt: "2026-01-02T00:00:01Z"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mem.WriteEntry(ctx, store.Entry{ID: "good", Title: "good", OriginMachine: "mac-test-1", CreatedAt: "2026-01-03T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}

	f.d.runJanitor(ctx)

	if fmt.Sprint(f.pushed) != "[good]" {
		t.Fatalf("pushed = %v, want only the good entry", f.pushed)
	}
	list, total, err := f.mem.RefusedEntries(ctx, 100)
	if err != nil || total != 27 {
		t.Fatalf("refused = %d (%v), want 27", total, err)
	}
	byID := map[string]store.RefusedEntry{}
	for _, r := range list {
		byID[r.ID] = r
	}
	if r := byID["r-00"]; r.Status != 400 || !strings.HasPrefix(r.Reason, "HTTP 400") {
		t.Fatalf("server refusal = %+v", r)
	}
	if r := byID["too-big"]; r.Status != 0 || !strings.Contains(r.Reason, "MemoryMaxBodyBytes") {
		t.Fatalf("over-limit refusal = %+v, want status 0 naming the limit", r)
	}
	if r := byID["foreign"]; r.Status != 0 || !strings.Contains(r.Reason, "another-machine") {
		t.Fatalf("foreign-origin refusal = %+v", r)
	}
	// Local entries are never lost or shrunk.
	if e, err := f.mem.GetEntry(ctx, "too-big"); err != nil || len(e.Body) != cockpitapi.MemoryMaxBodyBytes+1 {
		t.Fatalf("local entry = (%d bytes, %v), want it intact", len(e.Body), err)
	}
	// Refusals are not a failure of the sync: normal interval, and nothing is retried.
	if got := f.d.memorySync.next.Sub(*f.now); got != 15*time.Second {
		t.Fatalf("next memory sync in %v, want the normal 15s: a refusal is not a backoff", got)
	}
	*f.now = f.now.Add(time.Minute)
	f.d.runJanitor(ctx)
	if fmt.Sprint(f.pushed) != "[good]" {
		t.Fatalf("pushed after a second tick = %v, want no retry of refused entries", f.pushed)
	}
}

// The server's Retry-After is a lower bound for the next attempt, capped; the
// rows are not marked.
func TestJanitorHonoursRetryAfterWithACap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		retryAfter string
		want       time.Duration
	}{
		{"above the default backoff", "120", 120 * time.Second},
		{"below the default backoff", "5", 30 * time.Second}, // 2 x 15s
		{"capped", "86400", maxJanitorSyncBackoff},
	} {
		for _, queue := range []string{"memory", "outbox"} {
			t.Run(tc.name+"/"+queue, func(t *testing.T) {
				ctx := context.Background()
				f := newDeliveryFixture(t)
				f.reply = func(path, key string) (int, http.Header) {
					h := http.Header{}
					h.Set("Retry-After", tc.retryAfter)
					return http.StatusServiceUnavailable, h
				}
				if queue == "memory" {
					_, _ = f.mem.WriteEntry(ctx, store.Entry{ID: "e", Title: "t"})
				} else {
					_, _ = f.msgs.Send(ctx, store.Message{ID: "m", ToProject: "p", Subject: "s"})
				}
				f.d.runJanitor(ctx)
				qs := &f.d.outboxSync
				if queue == "memory" {
					qs = &f.d.memorySync
				}
				if got := qs.next.Sub(*f.now); got != tc.want {
					t.Fatalf("next %s sync in %v, want %v", queue, got, tc.want)
				}
				if _, total, _ := f.mem.RefusedEntries(ctx, 1); total != 0 {
					t.Fatal("a 503 marked an entry refused")
				}
				if _, total, _ := f.msgs.Refused(ctx, 1); total != 0 {
					t.Fatal("a 503 marked a message refused")
				}
			})
		}
	}
}

// The bus outbox on the daemon tick: refused rows are logged and listed, and the
// good row behind fifty of them reaches the server in the same tick.
func TestJanitorOutboxRefusesPermanentlyAndNeverStarves(t *testing.T) {
	ctx := context.Background()
	f := newDeliveryFixture(t)
	f.reply = func(path, key string) (int, http.Header) {
		if path == cockpitapi.RouteBusMessages && strings.HasPrefix(key, "bad-") {
			return http.StatusRequestEntityTooLarge, nil
		}
		return http.StatusOK, nil
	}
	for i := 0; i < 50; i++ {
		_, _ = f.msgs.Send(ctx, store.Message{ID: fmt.Sprintf("bad-%02d", i), ToProject: "p", Subject: "s", CreatedAt: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC).Format(time.RFC3339)})
	}
	_, _ = f.msgs.Send(ctx, store.Message{ID: "good", ToProject: "p", Subject: "s", CreatedAt: "2026-02-01T00:00:00Z"})

	f.d.runJanitor(ctx)

	if fmt.Sprint(f.sent[len(f.sent)-1:]) != "[good]" {
		t.Fatalf("sent = %v, want the good row delivered", f.sent)
	}
	if _, total, _ := f.msgs.Refused(ctx, 100); total != 50 {
		t.Fatalf("refused = %d, want 50", total)
	}
	if got := f.d.outboxSync.next.Sub(*f.now); got != 15*time.Second {
		t.Fatalf("next outbox sync in %v, want the normal interval after refusals only", got)
	}
}

// S5: the two queues have one backoff each. A bus outbox that keeps stopping
// (a route the Cockpit does not serve) backs off on its own and never delays the
// memory push, and a stop is logged when it starts, when its class changes and
// when it clears, not on every attempt.
func TestJanitorQueuesBackOffIndependentlyAndLogStopsOnTransitions(t *testing.T) {
	ctx := context.Background()
	f := newDeliveryFixture(t)
	logger, err := NewRotatingLogger(StatePaths(f.d.dataDir).Log, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	f.d.logger = logger
	status := http.StatusServiceUnavailable
	f.reply = func(path, key string) (int, http.Header) {
		if path == cockpitapi.RouteBusMessages {
			return status, nil
		}
		return http.StatusOK, nil
	}
	_, _ = f.msgs.Send(ctx, store.Message{ID: "m", ToProject: "p", Subject: "s"})
	_, _ = f.mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "e1"})

	f.d.runJanitor(ctx)
	if got := f.d.outboxSync.next.Sub(*f.now); got != 30*time.Second {
		t.Fatalf("outbox backoff = %v, want 30s", got)
	}
	if got := f.d.memorySync.next.Sub(*f.now); got != 15*time.Second || f.d.memorySync.backoff != 0 {
		t.Fatalf("memory next = %v (backoff %v), want the normal 15s: its queue did not stop", got, f.d.memorySync.backoff)
	}
	if fmt.Sprint(f.pushed) != "[e1]" {
		t.Fatalf("pushed = %v, want the memory entry delivered in the same pass", f.pushed)
	}

	// Later attempts at the same stop log nothing and double the backoff.
	for i, want := range []time.Duration{60 * time.Second, 120 * time.Second} {
		*f.now = f.d.outboxSync.next
		f.d.runJanitor(ctx)
		if got := f.d.outboxSync.next.Sub(*f.now); got != want {
			t.Fatalf("attempt %d: outbox backoff = %v, want %v", i+2, got, want)
		}
	}
	// The class changes: logged once more.
	status = http.StatusNotFound
	*f.now = f.d.outboxSync.next
	f.d.runJanitor(ctx)
	// The stop clears: logged once.
	status = http.StatusOK
	*f.now = f.d.outboxSync.next
	f.d.runJanitor(ctx)
	if f.d.outboxSync.stopClass != "" || f.d.outboxSync.backoff != 0 {
		t.Fatalf("outbox state after recovery = %+v, want it cleared", f.d.outboxSync)
	}
	raw, _ := os.ReadFile(StatePaths(f.d.dataDir).Log)
	log := string(raw)
	if n := strings.Count(log, "bus outbox delivery stopped"); n != 2 {
		t.Fatalf("%d stop lines, want 2 (started, class changed):\n%s", n, log)
	}
	if n := strings.Count(log, "bus outbox delivery resumed"); n != 1 {
		t.Fatalf("%d resume lines, want 1:\n%s", n, log)
	}
	if strings.Contains(log, "memory push delivery") {
		t.Fatalf("the memory queue never stopped, yet logged:\n%s", log)
	}

	// The state doctor reads recorded the delivery and no stop.
	st, ok := cockpit.ReadDeliveryState(f.d.dataDir, f.d.cockpit.Config().IngestURL)
	if !ok || st.Outbox.StopClass != "" || st.Outbox.LastSuccessAt.IsZero() || st.Memory.LastSuccessAt.IsZero() {
		t.Fatalf("delivery state = %+v (%v)", st, ok)
	}
}

// S4: a stop is recorded while it lasts, for doctor.
func TestJanitorRecordsTheStopReasonForDoctor(t *testing.T) {
	ctx := context.Background()
	f := newDeliveryFixture(t)
	f.reply = func(path, key string) (int, http.Header) { return http.StatusNotFound, nil }
	_, _ = f.mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "e1"})
	f.d.runJanitor(ctx)
	st, ok := cockpit.ReadDeliveryState(f.d.dataDir, f.d.cockpit.Config().IngestURL)
	if !ok || st.Memory.StopClass != cockpit.StopNotServed || st.Memory.StopSince.IsZero() || st.Outbox.StopClass != "" {
		t.Fatalf("delivery state = %+v (%v), want memory stopped as %s", st, ok, cockpit.StopNotServed)
	}
	if _, total, _ := f.mem.RefusedEntries(ctx, 1); total != 0 {
		t.Fatal("a 404 refused the entry")
	}
}

// S-a and B1-r (2): a restart starts from what the last run recorded, and the
// first pass that completes without a stop clears it, even with nothing to send.
func TestRecordedStopsAreSeededAndClearedByAnEmptyPass(t *testing.T) {
	ago := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f := newDeliveryFixture(t, func(dataDir string) {
		if err := cockpit.WriteDeliveryState(dataDir, cockpit.DeliveryState{ServerURL: deliveryIngestURL,
			Outbox: cockpit.QueueState{LastSuccessAt: ago, StopClass: cockpit.StopCredential, StopSince: ago.Add(time.Hour)},
			Memory: cockpit.QueueState{StopClass: cockpit.StopNotServed, StopSince: ago.Add(2 * time.Hour)}}); err != nil {
			t.Fatal(err)
		}
	})
	logger, err := NewRotatingLogger(StatePaths(f.d.dataDir).Log, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	f.d.logger = logger
	if f.d.outboxSync.stopClass != cockpit.StopCredential || f.d.memorySync.stopClass != cockpit.StopNotServed {
		t.Fatalf("seeded stops = %q / %q, want the recorded ones", f.d.outboxSync.stopClass, f.d.memorySync.stopClass)
	}

	f.d.runJanitor(context.Background()) // both queues are empty: nothing to send, nothing stops

	st, ok := cockpit.ReadDeliveryState(f.d.dataDir, deliveryIngestURL)
	if !ok || st.Outbox.StopClass != "" || st.Memory.StopClass != "" || !st.Outbox.StopSince.IsZero() {
		t.Fatalf("state after an empty pass = %+v (%v), want both stops cleared", st, ok)
	}
	if !st.Outbox.LastSuccessAt.Equal(ago) {
		t.Fatalf("last success = %v, want it kept (%v): clearing a stop is not a delivery", st.Outbox.LastSuccessAt, ago)
	}
	raw, _ := os.ReadFile(StatePaths(f.d.dataDir).Log)
	for _, want := range []string{"bus outbox delivery resumed (was stopped: credential)", "memory push delivery resumed (was stopped: not_served)"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("log lacks %q:\n%s", want, raw)
		}
	}
}

// A record kept for another server URL is not this daemon's history.
func TestRecordedStopsOfAnotherServerAreNotSeeded(t *testing.T) {
	f := newDeliveryFixture(t, func(dataDir string) {
		_ = cockpit.WriteDeliveryState(dataDir, cockpit.DeliveryState{ServerURL: "http://127.0.0.1:9999",
			Outbox: cockpit.QueueState{StopClass: cockpit.StopCredential, StopSince: time.Now()}})
	})
	if f.d.outboxSync.stopClass != "" {
		t.Fatalf("seeded a stop %q from another server's record", f.d.outboxSync.stopClass)
	}
}

// S5, the other direction: a stop of the memory push never gates the bus outbox.
func TestAMemoryStopDoesNotGateTheOutbox(t *testing.T) {
	ctx := context.Background()
	f := newDeliveryFixture(t)
	f.reply = func(path, key string) (int, http.Header) {
		if path == cockpitapi.RouteMemory {
			return http.StatusNotFound, nil
		}
		return http.StatusOK, nil
	}
	_, _ = f.msgs.Send(ctx, store.Message{ID: "m", ToProject: "p", Subject: "s"})
	_, _ = f.mem.WriteEntry(ctx, store.Entry{ID: "e", Title: "e"})
	f.d.runJanitor(ctx)
	if f.d.memorySync.stopClass != cockpit.StopNotServed {
		t.Fatalf("memory stop = %q, want not_served", f.d.memorySync.stopClass)
	}
	if got := f.d.outboxSync.next.Sub(*f.now); got != 15*time.Second || f.d.outboxSync.backoff != 0 || f.d.outboxSync.stopClass != "" {
		t.Fatalf("outbox next in %v (backoff %v, stop %q), want the normal interval: only memory stopped", got, f.d.outboxSync.backoff, f.d.outboxSync.stopClass)
	}
	if fmt.Sprint(f.sent) != "[m]" {
		t.Fatalf("sent = %v, want the bus row delivered", f.sent)
	}
	// And on the next due pass of the outbox, while the memory queue is still backing off.
	_, _ = f.msgs.Send(ctx, store.Message{ID: "m2", ToProject: "p", Subject: "s"})
	*f.now = f.now.Add(15 * time.Second)
	f.d.runJanitor(ctx)
	if fmt.Sprint(f.sent) != "[m m2]" || f.d.memorySync.stopClass != cockpit.StopNotServed {
		t.Fatalf("sent = %v (memory stop %q), want m2 delivered although the memory queue is stopped", f.sent, f.d.memorySync.stopClass)
	}
}

// S-f: a route that never answers costs its queue the budget, not the tick: the
// other queue's pass starts within it, and the hanging queue is stopped as
// unreachable. The hanging call runs under the queue's deadline, the budget from
// the moment the pass began, which ends it; the test reads that deadline, not how
// long the machine took, and its timer only catches a hang.
func TestAHangingRouteDoesNotHoldUpTheOtherQueue(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a hanging route costs its queue the budget, not the tick (waits for it)")
	}
	ctx := context.Background()
	f := newDeliveryFixture(t)
	f.hang = cockpitapi.RouteBusMessages
	_, _ = f.msgs.Send(ctx, store.Message{ID: "m", ToProject: "p", Subject: "s"})
	_, _ = f.mem.WriteEntry(ctx, store.Entry{ID: "e", Title: "e"})

	done := make(chan struct{})
	before := time.Now()
	go func() { f.d.runJanitor(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("the janitor tick hung: the hanging route held it past its budget")
	}
	f.hung.wantDeadline(t, "the bus outbox's call", before, outboxRedeliverBudget)
	f.mu.Lock()
	pushed := fmt.Sprint(f.pushed)
	f.mu.Unlock()
	if pushed != "[e]" {
		t.Fatalf("pushed = %s, want the memory entry delivered in the same tick", pushed)
	}
	if f.d.outboxSync.stopClass != cockpit.StopUnreachable {
		t.Fatalf("outbox stop = %q, want unreachable", f.d.outboxSync.stopClass)
	}
	if left, _ := f.msgs.UnsyncedOutbox(ctx, 10); len(left) != 1 {
		t.Fatalf("%d bus rows queued, want the row kept", len(left))
	}
}

// S6: room-briefing entries carry this machine's origin id, the same one the
// client's ownership check compares with.
func TestRoomBriefingEntriesCarryTheOriginID(t *testing.T) {
	ctx := context.Background()
	longID := strings.Repeat("ab-", 30) + "host" // valid for the server, changed by sanitising
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.Path == cockpitapi.RouteRooms:
			return jsonResponse(http.StatusOK, cockpitapi.RoomListResponse{Rooms: []cockpitapi.RoomSummary{{ID: "room-1", Name: "R", Purpose: "a purpose"}}}), nil
		case req.URL.Path == cockpitapi.RouteRooms+"/room-1":
			return jsonResponse(http.StatusOK, cockpitapi.RoomDetailResponse{Room: cockpitapi.RoomSummary{ID: "room-1", Name: "R", Purpose: "a purpose"}}), nil
		}
		return jsonResponse(http.StatusNotFound, map[string]string{"error": "no"}), nil
	})
	tmp := t.TempDir()
	mem, err := store.OpenMemoryStore(filepath.Join(tmp, "mem.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	d, err := New(Options{DataDir: filepath.Join(tmp, "data"), MachineID: longID, Cockpit: newTestCockpitClient(t, rt, "", ""), Memory: mem,
		Now: func() time.Time { return time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	d.sweepClosedRoomBriefings(ctx)
	e, err := mem.GetEntry(ctx, "room-briefing-room-1")
	if err != nil {
		t.Fatal(err)
	}
	if e.OriginMachine != cockpit.OriginID(longID) || e.OriginMachine == longID {
		t.Fatalf("origin = %q, want %q (not the raw id)", e.OriginMachine, cockpit.OriginID(longID))
	}
}

// A credential stop records which refusal it was (401 or 403), and a later pass
// that stops for the same class with a different status replaces it, so doctor's
// hint follows what the Cockpit last said.
func TestJanitorRecordsTheCredentialRefusalStatus(t *testing.T) {
	ctx := context.Background()
	f := newDeliveryFixture(t)
	status := http.StatusForbidden
	f.reply = func(path, key string) (int, http.Header) { return status, nil }
	_, _ = f.mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "e1"})
	read := func() cockpit.QueueState {
		st, ok := cockpit.ReadDeliveryState(f.d.dataDir, f.d.cockpit.Config().IngestURL)
		if !ok {
			t.Fatal("no delivery state recorded")
		}
		return st.Memory
	}
	f.d.runJanitor(ctx)
	if q := read(); q.StopClass != cockpit.StopCredential || q.Refusal.Status != http.StatusForbidden {
		t.Fatalf("after a 403: %+v", q)
	}
	status = http.StatusUnauthorized
	*f.now = f.now.Add(time.Hour)
	f.d.runJanitor(ctx)
	if q := read(); q.StopClass != cockpit.StopCredential || q.Refusal.Status != http.StatusUnauthorized {
		t.Fatalf("after a 401 the recorded refusal must follow: %+v", q)
	}
	// A pass that completes clears the stop and the refusal with it.
	f.reply = nil
	*f.now = f.now.Add(time.Hour)
	f.d.runJanitor(ctx)
	if q := read(); q.StopClass != "" || q.Refusal != (cockpit.CredentialRefusal{}) {
		t.Fatalf("after a clean pass: %+v", q)
	}
}
