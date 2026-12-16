package cockpit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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

// fakeCockpit is a loopback server for the delivery tests. bound is the machine
// the token is bound to ("" for an unbound token): like the real server, a body
// that names another machine is 403, and an empty one is stamped (bound) or 400.
type fakeCockpit struct {
	t     *testing.T
	srv   *httptest.Server
	bound string

	mu       sync.Mutex
	requests []fakeRequest
	// respond decides the reply of a bus send; nil accepts everything.
	respond func(env cockpitapi.BusEnvelope) (status int, header http.Header, body string)
	// complete decides the reply of bus/complete; nil accepts.
	complete func(req cockpitapi.BusCompleteRequest) (int, string)
	// memory decides the reply of a memory push; nil accepts.
	memory func(e cockpitapi.MemoryPushEntry) (int, string)
}

type fakeRequest struct {
	Path  string
	Bytes int
	Envs  []cockpitapi.BusEnvelope
	IDs   []string
	Note  string
	Mem   []cockpitapi.MemoryPushEntry
}

func newFakeCockpit(t *testing.T, bound string) *fakeCockpit {
	f := &fakeCockpit{t: t, bound: bound}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func writeFake(w http.ResponseWriter, status int, hdr http.Header, body string) {
	for k, v := range hdr {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (f *fakeCockpit) serve(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	_ = json.NewDecoder(r.Body).Decode(&raw)
	req := fakeRequest{Path: r.URL.Path, Bytes: len(raw)}
	status, body := http.StatusOK, `{"ok":true}`
	var hdr http.Header
	machineOK := func(id string) (int, string) {
		if f.bound != "" && id != "" && id != f.bound {
			return http.StatusForbidden, `{"error":"machine_id does not match the token's machine"}`
		}
		if f.bound == "" && id == "" {
			return http.StatusBadRequest, `{"error":"machine_id is required: this credential is not bound to a machine"}`
		}
		return 0, ""
	}
	switch r.URL.Path {
	case cockpitapi.RouteBusMessages:
		_ = json.Unmarshal(raw, &req.Envs)
		f.mu.Lock()
		resp := f.respond
		f.mu.Unlock()
		for _, e := range req.Envs {
			if st, b := machineOK(e.MachineID); st != 0 {
				status, body = st, b
				break
			}
			if resp != nil {
				if st, h, b := resp(e); st != 0 {
					status, hdr, body = st, h, b
					break
				}
			}
		}
	case cockpitapi.RouteBusRead:
		var in cockpitapi.BusReadRequest
		_ = json.Unmarshal(raw, &in)
		req.IDs = in.IDs
	case cockpitapi.RouteBusComplete:
		var in cockpitapi.BusCompleteRequest
		_ = json.Unmarshal(raw, &in)
		req.Note = in.Note
		f.mu.Lock()
		c := f.complete
		f.mu.Unlock()
		if c != nil {
			status, body = c(in)
		}
	case cockpitapi.RouteMemory:
		_ = json.Unmarshal(raw, &req.Mem)
		f.mu.Lock()
		m := f.memory
		f.mu.Unlock()
		for _, e := range req.Mem {
			if st, b := machineOK(e.MachineID); st != 0 {
				status, body = st, b
				break
			}
			if m != nil {
				if st, b := m(e); st != 0 {
					status, body = st, b
					break
				}
			}
		}
	}
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	writeFake(w, status, hdr, body)
}

func (f *fakeCockpit) reqs() []fakeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeRequest(nil), f.requests...)
}

func (f *fakeCockpit) sentIDs() []string {
	var ids []string
	for _, r := range f.reqs() {
		for _, e := range r.Envs {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

func (f *fakeCockpit) client(machineID string) *cockpit.Client {
	return cockpit.NewClient(cockpit.Config{
		APIURL: f.srv.URL, IngestURL: f.srv.URL, MachineID: machineID, TestMode: true,
		HostName: func() (string, error) { return "Dev Laptop.local", nil },
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_INGEST_TOKEN" || k == "OPSKIT_COCKPIT_READ_TOKEN" {
				return "tok-delivery-test", true
			}
			return "", false
		},
	})
}

func openMessages(t *testing.T) *store.MessageStore {
	t.Helper()
	ms, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	return ms
}

func openMemory(t *testing.T) *store.MemoryStore {
	t.Helper()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close() })
	return mem
}

func queue(t *testing.T, ms *store.MessageStore, msgs ...store.Message) {
	t.Helper()
	for i, m := range msgs {
		if m.ToProject == "" {
			m.ToProject = "ops-kit"
		}
		if m.Subject == "" {
			m.Subject = "s"
		}
		if m.CreatedAt == "" {
			m.CreatedAt = time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC).Format(time.RFC3339)
		}
		if _, err := ms.Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
}

// K1: the machine id a bound token is checked against is the configured one, on
// every send and every redelivery; a row stored with a host name is delivered.
func TestBusSendsStampTheConfiguredMachineID(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	c := f.client("mac-1")
	ms := openMessages(t)
	queue(t, ms,
		store.Message{ID: "stored-with-host", MachineID: "dev-laptop-local"},
		store.Message{ID: "stored-with-none"},
		store.Message{ID: "stored-with-other", MachineID: "someone-else"},
	)

	res, err := c.RedeliverLocalOutbox(ctx, ms, 2*time.Second)
	if err != nil || res.Synced != 3 || len(res.Refused) != 0 {
		t.Fatalf("redeliver = (%+v, %v), want 3 synced: a bound token must accept the stamped machine id", res, err)
	}
	for _, r := range f.reqs() {
		for _, e := range r.Envs {
			if e.MachineID != "mac-1" {
				t.Fatalf("envelope %s sent machine_id %q, want the configured %q", e.ID, e.MachineID, "mac-1")
			}
		}
	}

	// The envelope builder is the one place: a row's own machine_id is ignored.
	if got := c.BusEnvelopeOf(store.Message{ID: "x", MachineID: "host-name"}).MachineID; got != "mac-1" {
		t.Fatalf("BusEnvelopeOf machine_id = %q, want the configured mac-1", got)
	}
}

// B1: with no machine id configured the Cockpit answers 400 "machine_id is
// required" to an admin or unbound token, which says nothing about the row. The
// kit decides this before sending: nothing is sent, nothing is refused, and the
// rows go out once an id is configured.
func TestMissingOrInvalidMachineIDStopsDeliveryWithoutRefusingRows(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, id, want string }{
		{"empty", "", "no machine id is configured"},
		{"blank", "   ", "no machine id is configured"},
		{"slash", "a/b", "machine id is not valid"},
		{"too long", strings.Repeat("a", 129), "machine id is not valid"},
		{"dot", "..", "machine id is not valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCockpit(t, "mac-1")
			c := f.client(tc.id)
			ms := openMessages(t)
			queue(t, ms, store.Message{ID: "a"}, store.Message{ID: "b"})
			mem := openMemory(t)
			if _, err := mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "t"}); err != nil {
				t.Fatal(err)
			}

			res, err := c.RedeliverLocalOutbox(ctx, ms, 2*time.Second)
			var fault *cockpit.ConfigFaultError
			if !errors.As(err, &fault) || !strings.Contains(err.Error(), tc.want) || fault.Hint == "" {
				t.Fatalf("outbox err = %v, want a config fault saying %q with a hint", err, tc.want)
			}
			if res.StopClass != cockpit.StopConfig || res.Synced != 0 || len(res.Refused) != 0 {
				t.Fatalf("outbox result = %+v, want a config stop with nothing marked", res)
			}
			mres, merr := c.PushUnsyncedMemory(ctx, mem, 2*time.Second)
			if !errors.As(merr, &fault) || mres.StopClass != cockpit.StopConfig || len(mres.Refused) != 0 {
				t.Fatalf("memory = (%+v, %v), want a config stop with nothing refused", mres, merr)
			}
			if n := len(f.reqs()); n != 0 {
				t.Fatalf("%d request(s) sent without a usable machine id, want none", n)
			}
			if left, _ := ms.UnsyncedOutbox(ctx, 10); len(left) != 2 {
				t.Fatalf("%d bus rows still queued, want both", len(left))
			}
			if _, total, _ := ms.Refused(ctx, 10); total != 0 {
				t.Fatalf("%d bus rows refused, want none", total)
			}
			if _, total, _ := mem.RefusedEntries(ctx, 10); total != 0 {
				t.Fatalf("%d memory entries refused, want none", total)
			}

			// The same queues deliver once an id is configured.
			good := f.client("mac-1")
			if res, err := good.RedeliverLocalOutbox(ctx, ms, 2*time.Second); err != nil || res.Synced != 2 {
				t.Fatalf("after configuring: (%+v, %v), want both rows delivered", res, err)
			}
			if mres, err := good.PushUnsyncedMemory(ctx, mem, 2*time.Second); err != nil || mres.Synced != 1 {
				t.Fatalf("after configuring, memory: (%+v, %v)", mres, err)
			}
		})
	}
}

// The one rule: what the kit accepts as a machine id is what the server accepts.
func TestValidMachineIDMatchesTheServerRule(t *testing.T) {
	for _, ok := range []string{"mac-1", "A.b_c:d@e+f~g-h", strings.Repeat("a", 128), "a", "..a", "a.."} {
		if err := cockpit.ValidMachineID(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a b", "a/b", `a\b`, "a\nb", "é", strings.Repeat("a", 129)} {
		if err := cockpit.ValidMachineID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// K2: a permanent refusal is the row's terminal state, so fifty refused rows do
// not starve the good row behind them.
func TestOutboxRefusedRowsLeaveTheQueueAndNeverStarveNewerRows(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	f.respond = func(e cockpitapi.BusEnvelope) (int, http.Header, string) {
		switch {
		case strings.HasPrefix(e.ID, "bad-"):
			return http.StatusBadRequest, nil, `{"error":"subject is not text","hint":"fix it"}`
		}
		return 0, nil, ""
	}
	c := f.client("mac-1")
	ms := openMessages(t)
	for i := 0; i < 50; i++ {
		queue(t, ms, store.Message{ID: fmt.Sprintf("bad-%02d", i), CreatedAt: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC).Format(time.RFC3339)})
	}
	queue(t, ms, store.Message{ID: "good", CreatedAt: "2026-01-02T00:00:00Z"})

	res, err := c.RedeliverLocalOutbox(ctx, ms, 3*time.Second)
	if err != nil {
		t.Fatalf("redeliver: %v (a refusal is not an error of the batch)", err)
	}
	if res.Synced != 1 || len(res.Refused) != 50 {
		t.Fatalf("result = synced %d refused %d, want 1 and 50", res.Synced, len(res.Refused))
	}
	if left, _ := ms.UnsyncedOutbox(ctx, 100); len(left) != 0 {
		t.Fatalf("%d rows still queued, want none", len(left))
	}
	refused, total, err := ms.Refused(ctx, 100)
	if err != nil || total != 50 || len(refused) != 50 {
		t.Fatalf("Refused = (%d listed, total %d, %v), want 50", len(refused), total, err)
	}
	if r := refused[0]; r.Status != 400 || !strings.Contains(r.Reason, "subject is not text") || r.RefusedAt == "" {
		t.Fatalf("refused row = %+v, want status 400 with the server's reason", r)
	}

	// A refused row is not retried: the next tick makes no request.
	before := len(f.reqs())
	if res, err := c.RedeliverLocalOutbox(ctx, ms, time.Second); err != nil || res.Synced != 0 || len(f.reqs()) != before {
		t.Fatalf("second redeliver = (%+v, %v) with %d new request(s), want nothing to do", res, err, len(f.reqs())-before)
	}
}

// Everything that is not about the row stops the batch and marks nothing; the
// rows are retried on a later tick.
func TestOutboxStopsWithoutMarkingAnyRow(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		retryAfter string
		want       time.Duration
	}{
		{"401", 401, "", 0},
		{"403", 403, "", 0},
		{"404", 404, "", 0},
		{"429", 429, "12", 12 * time.Second},
		{"500", 500, "", 0},
		{"503", 503, "30", 30 * time.Second},
		{"302", 302, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCockpit(t, "mac-1")
			f.respond = func(e cockpitapi.BusEnvelope) (int, http.Header, string) {
				h := http.Header{}
				if tc.retryAfter != "" {
					h.Set("Retry-After", tc.retryAfter)
				}
				if tc.status == 302 {
					h.Set("Location", "http://127.0.0.1:1/elsewhere")
				}
				return tc.status, h, `{"error":"no"}`
			}
			ms := openMessages(t)
			queue(t, ms, store.Message{ID: "a"}, store.Message{ID: "b"}, store.Message{ID: "c"})
			res, err := f.client("mac-1").RedeliverLocalOutbox(context.Background(), ms, 2*time.Second)
			if err == nil {
				t.Fatal("want an error that says why the batch stopped")
			}
			if res.Synced != 0 || len(res.Refused) != 0 {
				t.Fatalf("result = %+v, want nothing marked", res)
			}
			if got := f.sentIDs(); len(got) != 1 {
				t.Fatalf("requests = %v, want the batch to stop after the first", got)
			}
			if left, _ := ms.UnsyncedOutbox(context.Background(), 10); len(left) != 3 {
				t.Fatalf("%d rows queued, want all 3 kept", len(left))
			}
			if _, total, _ := ms.Refused(context.Background(), 10); total != 0 {
				t.Fatalf("%d rows refused, want none", total)
			}
			if res.RetryAfter != tc.want {
				t.Fatalf("RetryAfter = %v, want %v", res.RetryAfter, tc.want)
			}
		})
	}
}

// A refusal of the second leg (complete) is terminal and says which leg; except
// a 409, which means the Cockpit already holds the message in its own state, so
// its state wins (S2): the local row is stamped synced and the conflict reported.
func TestOutboxCompleteLegRefusalIsTerminalExceptAConflict(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		status int
	}{{"400", http.StatusBadRequest}, {"422", http.StatusUnprocessableEntity}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCockpit(t, "mac-1")
			f.complete = func(cockpitapi.BusCompleteRequest) (int, string) { return tc.status, `{"error":"no"}` }
			ms := openMessages(t)
			queue(t, ms, store.Message{ID: "fin"})
			if _, err := ms.Complete(ctx, "fin", "mac-claude", "done offline"); err != nil {
				t.Fatal(err)
			}
			res, err := f.client("mac-1").RedeliverLocalOutbox(ctx, ms, 2*time.Second)
			if err != nil || len(res.Refused) != 1 || res.Refused[0].Status != tc.status || !strings.HasPrefix(res.Refused[0].Reason, fmt.Sprintf("complete: HTTP %d", tc.status)) || len(res.Conflicts) != 0 {
				t.Fatalf("result = (%+v, %v), want one refusal, complete leg, %d", res, err, tc.status)
			}
		})
	}

	t.Run("409 is server state", func(t *testing.T) {
		f := newFakeCockpit(t, "mac-1")
		f.complete = func(cockpitapi.BusCompleteRequest) (int, string) {
			return http.StatusConflict, `{"error":"claimed by another agent"}`
		}
		ms := openMessages(t)
		queue(t, ms, store.Message{ID: "fin"})
		if _, err := ms.Complete(ctx, "fin", "mac-claude", "done offline"); err != nil {
			t.Fatal(err)
		}
		res, err := f.client("mac-1").RedeliverLocalOutbox(ctx, ms, 2*time.Second)
		if err != nil || res.Synced != 1 || len(res.Refused) != 0 || fmt.Sprint(res.Conflicts) != "[fin]" {
			t.Fatalf("result = (%+v, %v), want synced with the conflict reported once", res, err)
		}
		if left, _ := ms.UnsyncedOutbox(ctx, 10); len(left) != 0 {
			t.Fatalf("%d rows still queued, want the row stamped synced", len(left))
		}
		if _, total, _ := ms.Refused(ctx, 10); total != 0 {
			t.Fatal("a complete-leg 409 refused the row")
		}
		// A 409 on the send leg stays a refusal.
		g := newFakeCockpit(t, "mac-1")
		g.respond = func(cockpitapi.BusEnvelope) (int, http.Header, string) {
			return http.StatusConflict, nil, `{"error":"id exists with other content"}`
		}
		ms2 := openMessages(t)
		queue(t, ms2, store.Message{ID: "dup"})
		res, err = g.client("mac-1").RedeliverLocalOutbox(ctx, ms2, 2*time.Second)
		if err != nil || len(res.Refused) != 1 || res.Refused[0].Status != 409 || res.Synced != 0 || len(res.Conflicts) != 0 {
			t.Fatalf("send-leg 409 = (%+v, %v), want a refusal", res, err)
		}
		// S3: the refusal says requeue will not help.
		if r := res.Refused[0].Reason; !strings.Contains(r, "another machine id") || !strings.Contains(r, "requeue will not help") {
			t.Fatalf("409 reason = %q, want it to say the id is held elsewhere and requeue will not help", r)
		}
	})
}

// K4: limits are enforced where the kit creates or queues data.
func TestBusLimitsAreEnforcedByTheTransport(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	c := f.client("mac-1")
	env := func(mut func(*cockpitapi.BusEnvelope)) cockpitapi.BusEnvelope {
		e := cockpitapi.BusEnvelope{ID: "m", ToProject: "p", Subject: "s"}
		mut(&e)
		return e
	}
	cases := map[string]struct {
		e    cockpitapi.BusEnvelope
		name string
	}{
		"body":    {env(func(e *cockpitapi.BusEnvelope) { e.Body = strings.Repeat("x", cockpitapi.BusMaxBodyBytes+1) }), "BusMaxBodyBytes"},
		"subject": {env(func(e *cockpitapi.BusEnvelope) { e.Subject = strings.Repeat("x", cockpitapi.BusMaxSubjectBytes+1) }), "BusMaxSubjectBytes"},
		"kind":    {env(func(e *cockpitapi.BusEnvelope) { e.Kind = strings.Repeat("x", cockpitapi.BusMaxKindBytes+1) }), "BusMaxKindBytes"},
		"from_session": {env(func(e *cockpitapi.BusEnvelope) {
			e.FromSession = strings.Repeat("x", cockpitapi.BusMaxFromSessionBytes+1)
		}), "BusMaxFromSessionBytes"},
		"to_agent":     {env(func(e *cockpitapi.BusEnvelope) { e.ToAgent = strings.Repeat("x", cockpitapi.BusMaxAgentBytes+1) }), "BusMaxAgentBytes"},
		"from_agent":   {env(func(e *cockpitapi.BusEnvelope) { e.FromAgent = strings.Repeat("x", cockpitapi.BusMaxAgentBytes+1) }), "BusMaxAgentBytes"},
		"from_project": {env(func(e *cockpitapi.BusEnvelope) { e.FromProject = strings.Repeat("x", cockpitapi.BusMaxProjectBytes+1) }), "BusMaxProjectBytes"},
		"to_project":   {env(func(e *cockpitapi.BusEnvelope) { e.ToProject = strings.Repeat("x", cockpitapi.BusMaxProjectBytes+1) }), "BusMaxProjectBytes"},
	}
	for field, tc := range cases {
		err := c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{tc.e})
		if err == nil || !strings.Contains(err.Error(), field) || !strings.Contains(err.Error(), tc.name) {
			t.Errorf("%s: err = %v, want a message naming the field and %s", field, err, tc.name)
		}
	}
	if n := len(f.reqs()); n != 0 {
		t.Fatalf("%d request(s) sent for over-limit messages, want none", n)
	}
	// Exactly at the limit is accepted.
	at := env(func(e *cockpitapi.BusEnvelope) { e.Body = strings.Repeat("x", cockpitapi.BusMaxBodyBytes) })
	if err := c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{at}); err != nil {
		t.Fatalf("a body at the limit: %v", err)
	}
}

// A request is split by count and by encoded size. Go writes < > & as six bytes,
// so a batch of limit-sized bodies is several times its text.
func TestBusBatchesSplitByCountAndEncodedSize(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	c := f.client("mac-1")

	var many []cockpitapi.BusEnvelope
	for i := 0; i < 120; i++ {
		many = append(many, cockpitapi.BusEnvelope{ID: fmt.Sprintf("n-%03d", i), ToProject: "p", Subject: "s"})
	}
	if err := c.SendBusMessages(ctx, many); err != nil {
		t.Fatal(err)
	}
	var counts []int
	for _, r := range f.reqs() {
		counts = append(counts, len(r.Envs))
	}
	if fmt.Sprint(counts) != "[50 50 20]" {
		t.Fatalf("batch sizes = %v, want [50 50 20]", counts)
	}

	f2 := newFakeCockpit(t, "mac-1")
	c2 := f2.client("mac-1")
	var big []cockpitapi.BusEnvelope
	body := strings.Repeat("<", cockpitapi.BusMaxBodyBytes) // 64 KiB of text, 384 KiB encoded
	for i := 0; i < 10; i++ {
		big = append(big, cockpitapi.BusEnvelope{ID: fmt.Sprintf("b-%d", i), ToProject: "p", Subject: "s", Body: body})
	}
	if err := c2.SendBusMessages(ctx, big); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, r := range f2.reqs() {
		if r.Bytes > cockpitapi.MaxRequestBytes {
			t.Fatalf("a request was %d bytes, over MaxRequestBytes %d", r.Bytes, cockpitapi.MaxRequestBytes)
		}
		total += len(r.Envs)
	}
	if total != 10 || len(f2.reqs()) < 4 {
		t.Fatalf("10 messages of ~384 KiB went in %d request(s) (%d messages), want at least 4 requests", len(f2.reqs()), total)
	}
}

func TestMarkBusReadIsChunkedAndCompleteNotesAreBounded(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	c := f.client("mac-1")
	ids := make([]string, 250)
	for i := range ids {
		ids[i] = fmt.Sprintf("id-%d", i)
	}
	if err := c.MarkBusRead(ctx, ids); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for _, r := range f.reqs() {
		sizes = append(sizes, len(r.IDs))
	}
	if fmt.Sprint(sizes) != "[100 100 50]" {
		t.Fatalf("mark-read request sizes = %v, want [100 100 50]", sizes)
	}

	n := len(f.reqs())
	err := c.CompleteBusMessage(ctx, "m", "agent", "done", strings.Repeat("n", cockpitapi.BusMaxNoteBytes+1))
	if err == nil || !strings.Contains(err.Error(), "BusMaxNoteBytes") || len(f.reqs()) != n {
		t.Fatalf("over-limit note: err = %v, requests = %d, want a refusal naming BusMaxNoteBytes and no request", err, len(f.reqs())-n)
	}

	// The outbox clamps the local error text it sends as a note.
	ms := openMessages(t)
	queue(t, ms, store.Message{ID: "long-note"})
	if _, err := ms.Fail(ctx, "long-note", "mac-claude", strings.Repeat("e", 3*cockpitapi.BusMaxNoteBytes)); err != nil {
		t.Fatal(err)
	}
	res, err := c.RedeliverLocalOutbox(ctx, ms, 2*time.Second)
	if err != nil || res.Synced != 1 {
		t.Fatalf("redeliver = (%+v, %v), want the failed row delivered with a clamped note", res, err)
	}
	var note string
	for _, r := range f.reqs() {
		if r.Path == cockpitapi.RouteBusComplete {
			note = r.Note
		}
	}
	if len(note) == 0 || len(note) > cockpitapi.BusMaxNoteBytes || !strings.HasSuffix(note, "[truncated]") {
		t.Fatalf("complete note is %d bytes %q..., want clamped to the limit and marked", len(note), note[:min(20, len(note))])
	}
}

// K5: a machine pushes only entries that originated on it.
func TestMemoryPushOnlyOwnEntries(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	c := f.client("mac-1")

	for _, origin := range []string{"", "mac-1", "Dev-Laptop.local"} { // none, configured, this host's sanitized name
		if err := c.PushMemory(ctx, store.Entry{ID: "own-" + origin, Title: "t", OriginMachine: origin}); err != nil {
			t.Fatalf("origin %q: %v", origin, err)
		}
	}
	for _, r := range f.reqs() {
		if got := r.Mem[0].MachineID; got != "mac-1" {
			t.Fatalf("pushed machine_id %q, want the configured mac-1 for an entry of this machine", got)
		}
	}

	n := len(f.reqs())
	err := c.PushMemory(ctx, store.Entry{ID: "foreign", Title: "t", OriginMachine: "other-mac"})
	var ns *cockpit.NotSentError
	if !errors.As(err, &ns) || !strings.Contains(err.Error(), "other-mac") || len(f.reqs()) != n {
		t.Fatalf("foreign entry: err = %v, requests = %d, want a refusal and no request", err, len(f.reqs())-n)
	}
	if o := cockpit.ClassifyRow(err); o.Verdict != cockpit.RowRefused || o.Status != 0 {
		t.Fatalf("classified as %+v, want refused with no status", o)
	}

	// With no machine id configured nothing is sent (B1), whatever the origin.
	f2 := newFakeCockpit(t, "")
	err = f2.client("").PushMemory(ctx, store.Entry{ID: "legacy", Title: "t", OriginMachine: "whatever"})
	var fault *cockpit.ConfigFaultError
	if !errors.As(err, &fault) || len(f2.reqs()) != 0 {
		t.Fatalf("err = %v with %d request(s), want a config fault and no request", err, len(f2.reqs()))
	}
}

func TestMemoryPushLimits(t *testing.T) {
	ctx := context.Background()
	f := newFakeCockpit(t, "mac-1")
	c := f.client("mac-1")
	tags := make([]string, cockpitapi.MemoryMaxTags+1)
	for i := range tags {
		tags[i] = "t"
	}
	big := func(n int) string { return strings.Repeat("x", n) }
	cases := map[string]struct {
		e    store.Entry
		name string
	}{
		"title":   {store.Entry{ID: "e", Title: big(cockpitapi.MemoryMaxSummaryBytes + 1)}, "MemoryMaxSummaryBytes"},
		"summary": {store.Entry{ID: "e", Title: "t", Summary: big(cockpitapi.MemoryMaxNarrativeBytes + 1)}, "MemoryMaxNarrativeBytes"},
		"body":    {store.Entry{ID: "e", Title: "t", Body: big(cockpitapi.MemoryMaxBodyBytes + 1)}, "MemoryMaxBodyBytes"},
		"project": {store.Entry{ID: "e", Title: "t", Project: big(cockpitapi.MemoryMaxRepoBytes + 1)}, "MemoryMaxRepoBytes"},
		"scope":   {store.Entry{ID: "e", Title: "t", Scope: big(cockpitapi.MemoryMaxOtherBytes + 1)}, "MemoryMaxOtherBytes"},
		"tags":    {store.Entry{ID: "e", Title: "t", Tags: tags}, "MemoryMaxTags"},
		"tag":     {store.Entry{ID: "e", Title: "t", Tags: []string{big(cockpitapi.MemoryMaxTagBytes + 1)}}, "MemoryMaxTagBytes"},
	}
	for field, tc := range cases {
		err := c.PushMemory(ctx, tc.e)
		if err == nil || !strings.Contains(err.Error(), tc.name) {
			t.Errorf("%s: err = %v, want a refusal naming %s", field, err, tc.name)
		}
	}
	if n := len(f.reqs()); n != 0 {
		t.Fatalf("%d request(s) for over-limit entries, want none", n)
	}
	if err := c.PushMemory(ctx, store.Entry{ID: "ok", Title: "t", Body: big(cockpitapi.MemoryMaxBodyBytes)}); err != nil {
		t.Fatalf("a body at the limit: %v", err)
	}
}

func TestDeliveryStateIsReadOnlyForTheServerAndVersionItWasWrittenFor(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	want := cockpit.DeliveryState{ServerURL: "http://127.0.0.1:8091",
		Outbox: cockpit.QueueState{LastSuccessAt: at, StopClass: cockpit.StopCredential, StopSince: at.Add(time.Hour)},
		Memory: cockpit.QueueState{}}
	if err := cockpit.WriteDeliveryState(dir, want); err != nil {
		t.Fatal(err)
	}
	got, ok := cockpit.ReadDeliveryState(dir, "http://127.0.0.1:8091/")
	if !ok || got.Outbox.StopClass != cockpit.StopCredential || !got.Outbox.LastSuccessAt.Equal(at) || !got.Outbox.StopSince.Equal(at.Add(time.Hour)) {
		t.Fatalf("round trip = (%+v, %v)", got, ok)
	}
	// Another server's record is no record.
	if _, ok := cockpit.ReadDeliveryState(dir, "http://127.0.0.1:9999"); ok {
		t.Fatal("a record for another server URL was accepted")
	}
	// An unknown version is no record.
	raw, _ := os.ReadFile(filepath.Join(dir, cockpit.DeliveryStateFilename))
	future := strings.Replace(string(raw), `"version": 1`, `"version": 2`, 1)
	if future == string(raw) {
		future = strings.Replace(string(raw), `"version":1`, `"version":2`, 1)
	}
	if future == string(raw) {
		t.Fatalf("fixture has no version to change: %s", raw)
	}
	if err := os.WriteFile(filepath.Join(dir, cockpit.DeliveryStateFilename), []byte(future), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := cockpit.ReadDeliveryState(dir, "http://127.0.0.1:8091"); ok {
		t.Fatal("a record of an unknown version was accepted")
	}
}
