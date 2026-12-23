package doctor_test

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/store"
)

const sentinelToken = "sentinel-machine-token-value"

func TestPushSummaryCarriesOnlyIDStatusMechanism(t *testing.T) {
	const leak = `C:\Users\example\secret-work\repo`
	const leakUnix = "/home/example/secret-work/repo"
	rep := doctor.Report{
		SchemaVersion: 1, GeneratedAt: "2026-12-14T09:00:00Z",
		Summary: doctor.Summary{Total: 2, Pass: 1, Fail: 1},
		Checks: []doctor.CheckResult{
			{ID: "sync.drift", Name: "Sync Drift " + leak, Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert,
				Message: "drift at " + leak + " and " + leakUnix, Hint: "cd " + leakUnix, Details: map[string]any{"path": leak}},
			{ID: "budget.rules", Name: "Core Rule Budget", Status: doctor.StatusPass, Message: "ok"},
		},
	}
	// Negative control: the full report does contain the paths.
	full, _ := json.Marshal(rep)
	if !strings.Contains(string(full), "secret-work") {
		t.Fatal("fixture carries no path; the leak assertion would be vacuous")
	}

	sum := doctor.PushSummary(rep)
	raw, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"secret-work", "example", `"name"`, `"message"`, `"hint"`, `"details"`} {
		if strings.Contains(string(raw), n) {
			t.Errorf("summary leaks %q: %s", n, raw)
		}
	}
	var generic struct {
		Checks []map[string]any `json:"checks"`
	}
	_ = json.Unmarshal(raw, &generic)
	for _, c := range generic.Checks {
		for k := range c {
			if k != "id" && k != "status" && k != "mechanism" {
				t.Errorf("check carries field %q", k)
			}
		}
	}
	if sum.SchemaVersion != 1 || sum.GeneratedAt != rep.GeneratedAt || sum.Summary.Total != 2 || sum.Summary.Fail != 1 ||
		len(sum.Checks) != 2 || sum.Checks[0] != (cockpitapi.DoctorCheck{ID: "sync.drift", Status: "fail", Mechanism: "present-inert"}) ||
		sum.Checks[1].Mechanism != "" {
		t.Fatalf("summary = %+v", sum)
	}
}

type checkFixture struct {
	srv  *httptest.Server
	data string
	now  time.Time
	hits int
	// meta handler behaviour
	status int
	body   string
	hang   chan struct{}
	// rec, when set, is the transport the client reaches the fixture through.
	rec *deadlineTransport
}

// deadlineTransport sends each request on and records its context's deadline, when it was sent and what ended it.
// A request that has no deadline fails at once, so a probe without a deadline of its own fails the test instead of
// hanging it.
type deadlineTransport struct {
	mu        sync.Mutex
	deadlines []time.Time
	sent      []time.Time
	ended     []error
}

func (d *deadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := time.Now()
	dl, ok := r.Context().Deadline()
	var resp *http.Response
	err := errors.New("the request carried no deadline")
	if ok {
		resp, err = http.DefaultTransport.RoundTrip(r)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deadlines, d.sent, d.ended = append(d.deadlines, dl), append(d.sent, sent), append(d.ended, err)
	return resp, err
}

// wantOneProbe fails the test unless exactly one request went out, carried the deadline timeout after a moment
// between before (when the check began) and its send, and was ended by that deadline: the deadline the code set,
// not how long the machine took.
func (d *deadlineTransport) wantOneProbe(t *testing.T, before time.Time, timeout time.Duration) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.deadlines) != 1 {
		t.Fatalf("%d probe(s) went out, want one", len(d.deadlines))
	}
	if !errors.Is(d.ended[0], context.DeadlineExceeded) {
		t.Fatalf("the probe was ended by %v, want its deadline", d.ended[0])
	}
	if lo, hi := before.Add(timeout), d.sent[0].Add(timeout); d.deadlines[0].Before(lo) || d.deadlines[0].After(hi) {
		t.Fatalf("the probe had the deadline %v, want %s after a moment between the check's start and the send (between %v and %v)", d.deadlines[0], timeout, lo, hi)
	}
}

func newCheckFixture(t *testing.T) *checkFixture {
	t.Helper()
	f := &checkFixture{data: t.TempDir(), now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC), status: 200,
		body: `{"contract_version":"1.1","mode":"fleet"}`, hang: make(chan struct{})}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits++
		select {
		case <-f.hang:
		default:
			if f.status == -1 {
				select {
				case <-r.Context().Done():
				case <-f.hang:
				}
				return
			}
		}
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(func() { close(f.hang); f.srv.Close() })
	return f
}

func (f *checkFixture) opts(machineID string, env map[string]string) doctor.CockpitCheckOptions {
	return doctor.CockpitCheckOptions{
		DataDir: f.data, Now: func() time.Time { return f.now }, ProbeTimeout: 300 * time.Millisecond,
		Load: func() (*cockpit.Client, cockpit.Config, error) {
			cfg := cockpit.Config{APIURL: f.srv.URL, IngestURL: f.srv.URL, MachineID: machineID,
				EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }}
			if f.rec != nil {
				cfg.HTTPClient = &http.Client{Transport: f.rec}
			}
			return cockpit.NewClient(cfg), cfg, nil
		},
	}
}

func run(c doctor.Check) doctor.CheckResult { return c.Run(context.Background()) }

func assertState(t *testing.T, r doctor.CheckResult, status doctor.Status, mech doctor.MechanismState, msgHas ...string) {
	t.Helper()
	if r.Status != status || r.Mechanism != mech {
		t.Fatalf("%s = %s/%s %q, want %s/%s", r.ID, r.Status, r.Mechanism, r.Message, status, mech)
	}
	for _, s := range msgHas {
		if !strings.Contains(r.Message, s) {
			t.Fatalf("%s message %q lacks %q", r.ID, r.Message, s)
		}
	}
	if strings.Contains(r.Message+r.Hint, sentinelToken) {
		t.Fatalf("%s leaked a credential: %q", r.ID, r.Message)
	}
}

func TestCockpitChecksAbsentWhenNotConfigured(t *testing.T) {
	opts := doctor.CockpitCheckOptions{DataDir: t.TempDir(), Load: func() (*cockpit.Client, cockpit.Config, error) { return nil, cockpit.Config{}, nil }}
	for _, c := range doctor.NewCockpitChecks(opts) {
		assertState(t, run(c), doctor.StatusPass, doctor.MechAbsent)
	}
	entries, _ := os.ReadDir(opts.DataDir)
	if len(entries) != 0 {
		t.Fatalf("doctor wrote files: %v", entries)
	}
}

// `live` means verified now. A cached handshake is not evidence by itself: with
// the Cockpit answering, a probe verifies it; with the Cockpit not answering, the
// cache stays in force but is armed, with its age, never live.
func TestHandshakeCheckStates(t *testing.T) {
	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": sentinelToken}
	f := newCheckFixture(t)
	check := doctor.NewCockpitHandshakeCheck(f.opts("ws-example-01", env))
	write := func(meta *cockpitapi.Meta) {
		t.Helper()
		if err := cockpit.WriteMetaCache(f.data, f.srv.URL, meta, f.now.Add(-5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}

	// Reachable: the probe verifies, whatever the cache says.
	write(&cockpitapi.Meta{ContractVersion: "1.0", ServerVersion: "2.0.0", Mode: "fleet"})
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "compatible", "verified now by a probe")
	if f.hits != 1 {
		t.Fatalf("a cached handshake is verified by exactly one probe (hits=%d)", f.hits)
	}
	write(&cockpitapi.Meta{ContractVersion: "7.2", Mode: "fleet"})
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "verified now") // the server says 1.1 now

	// Unreachable (the probe fails): the cache is reported armed with its age,
	// never live, and says it was not re-verified.
	f.status = 500
	write(&cockpitapi.Meta{ContractVersion: "1.0", ServerVersion: "2.0.0", Mode: "fleet"})
	r := run(check)
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "compatible", "1.0", "cached 5m ago", "not re-verified")
	if r.Hint == "" {
		t.Fatal("an unverified handshake needs a hint")
	}
	write(&cockpitapi.Meta{ContractVersion: "7.2", Mode: "fleet"})
	assertState(t, run(check), doctor.StatusFail, doctor.MechPresentInert, "7.2", cockpitapi.ContractVersion, "cached 5m ago")
	write(nil)
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "legacy (unversioned)", "cached 5m ago")

	// A cache recorded for another server is no cache at all: nothing known.
	if err := cockpit.WriteMetaCache(f.data, "http://127.0.0.1:1", &cockpitapi.Meta{ContractVersion: "9.9", Mode: "fleet"}, f.now); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(check), doctor.StatusWarn, doctor.MechPresentInert, "unreachable", "unknown")
	f.status = 200
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "verified now")
}

// The daemon's connected stream is evidence that the Cockpit answers now, so the
// cached handshake is live without a probe; a stream that is not connected is not.
func TestHandshakeCheckLiveFromAConnectedDaemonStreamWithoutAProbe(t *testing.T) {
	f := newCheckFixture(t)
	f.status = 500 // a probe would fail
	env := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "tok-example"}
	check := doctor.NewCockpitHandshakeCheck(f.opts("ws-example-01", env))
	if err := cockpit.WriteMetaCache(f.data, f.srv.URL, &cockpitapi.Meta{ContractVersion: "1.4", ServerVersion: "2.0.0", Mode: "fleet"}, f.now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine, ConnectedAt: f.now.Add(-time.Minute), LastSeenAt: f.now.Add(-10 * time.Second), UpdatedAt: f.now})
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "stream is connected", "cached 30m ago")
	if f.hits != 0 {
		t.Fatalf("a connected stream must spare the probe (hits=%d)", f.hits)
	}
	// Not connected any more (last heard long ago): back to the probe, which fails.
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine, ConnectedAt: f.now.Add(-time.Hour), LastSeenAt: f.now.Add(-time.Hour), UpdatedAt: f.now})
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "not re-verified")
	if f.hits != 1 {
		t.Fatalf("hits=%d, want one probe", f.hits)
	}
}

func TestHandshakeCheckProbesWhenNoCacheAndNeverWrites(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewCockpitHandshakeCheck(f.opts("ws-example-01", nil))

	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "verified now")
	f.body = `{"contract_version":"3.0","mode":"fleet"}`
	assertState(t, run(check), doctor.StatusFail, doctor.MechPresentInert, "3.0", cockpitapi.ContractVersion)
	f.status = 404
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "legacy (unversioned)")
	f.status = 500
	assertState(t, run(check), doctor.StatusWarn, doctor.MechPresentInert, "unreachable")

	if entries, _ := os.ReadDir(f.data); len(entries) != 0 {
		t.Fatalf("doctor wrote files while probing: %v", entries)
	}
}

func TestHandshakeCheckUnreachableAndHangingNeverHang(t *testing.T) {
	f := newCheckFixture(t)
	opts := f.opts("ws-example-01", nil)
	f.srv.Close() // connection refused
	assertState(t, run(doctor.NewCockpitHandshakeCheck(opts)), doctor.StatusWarn, doctor.MechPresentInert, "unreachable")

	// A hanging server: the probe's deadline (300ms here) ends it.
	g := newCheckFixture(t)
	g.status = -1 // hang
	g.rec = &deadlineTransport{}
	before := time.Now()
	assertState(t, run(doctor.NewCockpitHandshakeCheck(g.opts("ws-example-01", nil))), doctor.StatusWarn, doctor.MechPresentInert, "unreachable")
	g.rec.wantOneProbe(t, before, 300*time.Millisecond)
}

func TestNodePushCheckStates(t *testing.T) {
	both := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1", "OPSKIT_COCKPIT_INGEST_TOKEN": sentinelToken}
	f := newCheckFixture(t)

	assertState(t, run(doctor.NewNodePushCheck(f.opts("", both))), doctor.StatusWarn, doctor.MechPresentInert, "machine id")
	assertState(t, run(doctor.NewNodePushCheck(f.opts("ws-example-01", map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1"}))),
		doctor.StatusWarn, doctor.MechPresentInert, "machine credential")

	check := doctor.NewNodePushCheck(f.opts("ws-example-01", both))
	// Configured, but the daemon has not attempted anything: the only "armed" case besides a stale ack.
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "has not attempted")

	ack := func(age time.Duration) {
		t.Helper()
		if err := cockpit.WritePushState(f.data, cockpit.PushState{ServerURL: f.srv.URL, Digest: "d", AcknowledgedAt: f.now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	attempt := func(outcome string, age time.Duration) {
		t.Helper()
		if err := cockpit.WritePushAttempt(f.data, f.srv.URL, outcome, f.now.Add(-age), cockpit.CredentialRefusal{}); err != nil {
			t.Fatal(err)
		}
	}

	ack(12 * time.Minute)
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "12m ago")
	ack(cockpitapi.InventoryMaxPushInterval - time.Minute)
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "59m ago")
	// Late but not yet stale (the server's staleness line is 2 x the interval).
	ack(90 * time.Minute)
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "1h30m ago")
	ack(2*cockpitapi.InventoryMaxPushInterval + time.Minute)
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "2h01m ago", "stale")

	// An acknowledgement dated in the future (the clock moved back) is not "live".
	ack(-time.Hour)
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "no node inventory push acknowledged")

	// Each failure class names its own cause, keeps the last success visible,
	// and is never "armed" or "live".
	ack(3 * time.Hour)
	for _, tc := range []struct {
		outcome string
		msg     []string
		hint    string
	}{
		{cockpit.PushNotServed, []string{"does not serve node inventory", "7m ago"}, "upgrade the Cockpit"},
		{cockpit.PushIncompatible, []string{"contract is incompatible", "7m ago"}, "MAJOR"},
		{cockpit.PushRefusedAuth, []string{"did not accept this machine's credential", "7m ago"}, "opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN"},
		{cockpit.PushRefused, []string{"refused the node inventory document", "7m ago"}, "daemon.log"},
		{cockpit.PushUnreachable, []string{"unreachable", "last attempt 7m ago", "last acknowledged 3h00m ago"}, "connectivity"},
	} {
		attempt(tc.outcome, 7*time.Minute)
		r := run(check)
		assertState(t, r, doctor.StatusWarn, doctor.MechPresentInert, tc.msg...)
		if !strings.Contains(r.Hint, tc.hint) {
			t.Errorf("%s hint %q lacks %q", tc.outcome, r.Hint, tc.hint)
		}
		if strings.Contains(r.Message, "daemon is running") || strings.Contains(r.Hint, "is running") {
			t.Errorf("%s still blames the daemon not running: %q / %q", tc.outcome, r.Message, r.Hint)
		}
	}
	// A recorded success after a failure reads live again.
	ack(2 * time.Minute)
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "2m ago")

	// An acknowledgement or attempt from another server does not count.
	if err := cockpit.WritePushAttempt(f.data, "http://127.0.0.1:1", cockpit.PushRefusedAuth, f.now, cockpit.CredentialRefusal{}); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "has not attempted")

	// Corrupt file reads as nothing attempted.
	if err := os.WriteFile(filepath.Join(f.data, cockpit.PushStateFilename), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "has not attempted")
}

// The node_push hints promise a retry only while a running daemon would be making
// it: a failure recorded longer ago than cockpit.PushRetryHorizon was not retried,
// and the check says so instead of "retries". The recovery step shows the record
// the daemon writes once a retry gets through reads live again.
func TestNodePushCheckPromisesRetriesOnlyWhileTheDaemonWouldMakeThem(t *testing.T) {
	both := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1", "OPSKIT_COCKPIT_INGEST_TOKEN": sentinelToken}
	f := newCheckFixture(t)
	check := doctor.NewNodePushCheck(f.opts("ws-example-01", both))
	ack := func(age time.Duration) {
		t.Helper()
		if err := cockpit.WritePushState(f.data, cockpit.PushState{ServerURL: f.srv.URL, Digest: "d", AcknowledgedAt: f.now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	attempt := func(outcome string, age time.Duration) {
		t.Helper()
		if err := cockpit.WritePushAttempt(f.data, f.srv.URL, outcome, f.now.Add(-age), cockpit.CredentialRefusal{}); err != nil {
			t.Fatal(err)
		}
	}
	promises := []string{"retries", "re-reads"}

	for _, outcome := range []string{cockpit.PushUnreachable, cockpit.PushRefused, cockpit.PushNotServed} {
		ack(10 * time.Minute)
		attempt(outcome, 30*time.Second)
		r := run(check)
		assertState(t, r, doctor.StatusWarn, doctor.MechPresentInert)
		if !containsAny(r.Hint, promises) || strings.Contains(r.Hint, "has not tried again") {
			t.Errorf("%s just failed: hint %q should promise the daemon's retry", outcome, r.Hint)
		}

		// Inside the horizon a retry is still due; past it none happened.
		attempt(outcome, cockpit.PushRetryHorizon)
		if r := run(check); strings.Contains(r.Hint, "has not tried again") {
			t.Errorf("%s at the horizon: hint %q claims the daemon idle too early", outcome, r.Hint)
		}
		attempt(outcome, cockpit.PushRetryHorizon+time.Minute)
		r = run(check)
		assertState(t, r, doctor.StatusWarn, doctor.MechPresentInert)
		if containsAny(r.Hint, []string{"retries with backoff", "retries on the next change", "re-reads it within the hour"}) ||
			!strings.Contains(r.Hint, "has not tried again since") || !strings.Contains(r.Hint, "opskit daemon") {
			t.Errorf("%s older than the horizon: hint %q promises a retry that did not happen", outcome, r.Hint)
		}
	}

	// The other failure classes never promised a retry and still do not.
	for _, outcome := range []string{cockpit.PushIncompatible, cockpit.PushRefusedAuth} {
		attempt(outcome, 3*cockpit.PushRetryHorizon)
		r := run(check)
		if strings.Contains(r.Hint, "has not tried again") || containsAny(r.Hint, []string{"retries with backoff"}) {
			t.Errorf("%s hint changed: %q", outcome, r.Hint)
		}
	}

	// Recovery: the retry's acknowledgement replaces the record.
	ack(time.Minute)
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "1m ago")
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestPushSummaryExcludesConnectionChecksAndRecountsStatuses(t *testing.T) {
	rep := doctor.Report{
		SchemaVersion: 1, GeneratedAt: "2026-12-14T09:00:00Z",
		Summary: doctor.Summary{Total: 4, Pass: 1, Warn: 2, Fail: 1},
		Checks: []doctor.CheckResult{
			{ID: "budget.rules", Status: doctor.StatusPass, Mechanism: doctor.MechLive},
			{ID: "cockpit.handshake", Status: doctor.StatusFail, Mechanism: doctor.MechPresentInert},
			{ID: "cockpit.node_push", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed},
			{ID: "cockpit.secrets", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed},
		},
	}
	sum := doctor.PushSummary(rep)
	if sum.Summary != (cockpitapi.DoctorCounts{Total: 2, Pass: 1, Warn: 1}) || len(sum.Checks) != 2 {
		t.Fatalf("summary = %+v", sum)
	}
	for _, c := range sum.Checks {
		if c.ID == "cockpit.handshake" || c.ID == "cockpit.node_push" {
			t.Fatalf("connection check %s was pushed", c.ID)
		}
	}
	// The checks the exclusion list names are exactly the ones this package registers.
	opts := doctor.CockpitCheckOptions{Load: func() (*cockpit.Client, cockpit.Config, error) { return nil, cockpit.Config{}, nil }}
	for _, c := range doctor.NewCockpitChecks(opts) {
		one := doctor.PushSummary(doctor.Report{Checks: []doctor.CheckResult{{ID: c.ID(), Status: doctor.StatusPass}}})
		if len(one.Checks) != 0 {
			t.Errorf("registered Cockpit check %s is not in the exclusion set", c.ID())
		}
	}
}

func TestHandshakeProbeDefaultTimeoutIsTwoSeconds(t *testing.T) {
	if doctor.DefaultHandshakeProbeTimeout != 2*time.Second {
		t.Fatalf("DefaultHandshakeProbeTimeout = %v, want 2s (ADR-0007 Decision 3.4)", doctor.DefaultHandshakeProbeTimeout)
	}
	// The default applies when ProbeTimeout is unset: a hanging server is cut off by a 2s deadline, not 20s.
	g := newCheckFixture(t)
	g.status = -1
	g.rec = &deadlineTransport{}
	opts := g.opts("ws-example-01", nil)
	opts.ProbeTimeout = 0
	start := time.Now()
	assertState(t, run(doctor.NewCockpitHandshakeCheck(opts)), doctor.StatusWarn, doctor.MechPresentInert, "unreachable")
	if el := time.Since(start); el < 1500*time.Millisecond {
		t.Fatalf("default probe took %v, want about 2s", el)
	}
	g.rec.wantOneProbe(t, start, 2*time.Second)
}

func deliveryOpts(f *checkFixture, machineID string, sum store.DeliverySummary) doctor.CockpitCheckOptions {
	o := f.opts(machineID, nil)
	o.Delivery = func(time.Time) store.DeliverySummary { return sum }
	return o
}

func TestDeliveryCheckStates(t *testing.T) {
	f := newCheckFixture(t)
	hr := func(h int) time.Time { return f.now.Add(-time.Duration(h) * time.Hour) }

	// Nothing waiting, nothing known: live.
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{}))), doctor.StatusPass, doctor.MechLive, "nothing is waiting")

	// Not configured: absent, whatever the databases hold.
	none := doctor.CockpitCheckOptions{Delivery: func(time.Time) store.DeliverySummary { return store.DeliverySummary{PendingMessages: 3} },
		Load: func() (*cockpit.Client, cockpit.Config, error) { return nil, cockpit.Config{}, nil }}
	assertState(t, run(doctor.NewDeliveryCheck(none)), doctor.StatusPass, doctor.MechAbsent)

	// B1: no machine id is a configuration fault that says what to set, not a verdict on the rows.
	r := run(doctor.NewDeliveryCheck(deliveryOpts(f, "", store.DeliverySummary{PendingMessages: 2, OldestMessage: hr(3)})))
	assertState(t, r, doctor.StatusWarn, doctor.MechPresentInert, "no machine id")
	if !strings.Contains(r.Hint, "cockpit.machine_id") {
		t.Fatalf("hint = %q, want it to name cockpit.machine_id", r.Hint)
	}
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "bad/id", store.DeliverySummary{}))), doctor.StatusWarn, doctor.MechPresentInert, "machine id")

	// S4: rows waiting, no delivery ever seen and older than the grace: armed, not live.
	r = run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMessages: 4, PendingMemory: 1, OldestMessage: hr(5), OldestMemory: hr(2)})))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "4 bus message(s)", "1 memory entr", "oldest 5h00m", "no delivery has been seen")

	// A fresh backlog is armed without a warning.
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMessages: 1, OldestMessage: f.now.Add(-time.Minute)}))), doctor.StatusPass, doctor.MechArmed, "waiting")

	// S4: a stopped queue with a backlog names the stop reason.
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL,
		Outbox: cockpit.QueueState{LastSuccessAt: hr(30), StopClass: cockpit.StopNotServed, StopSince: hr(2)}}); err != nil {
		t.Fatal(err)
	}
	r = run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMessages: 4, OldestMessage: hr(5)})))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "4 bus message(s)", "oldest 5h00m", "delivery is stopped", cockpit.StopNotServed, "bus")
	if !strings.Contains(r.Hint, "does not serve") {
		t.Fatalf("hint = %q", r.Hint)
	}

	// Only memory entries waiting, behind a stopped memory queue: still seen (S4 covers both queues).
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL,
		Memory: cockpit.QueueState{StopClass: cockpit.StopUnreachable, StopSince: hr(1)}}); err != nil {
		t.Fatal(err)
	}
	r = run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMemory: 2, OldestMemory: hr(4)})))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "2 memory entr", "oldest 4h00m", "memory "+cockpit.StopUnreachable)
	// ...and a memory backlog with no stop and no delivery ever seen warns too.
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL}); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMemory: 2, OldestMemory: hr(4)}))),
		doctor.StatusWarn, doctor.MechArmed, "2 memory entr", "no delivery has been seen")

	// Doctor reports what the record says (B1-r): a configuration stop recorded
	// before the machine id was set stays until a delivery pass completes without
	// one, and its hint ends with the restart the daemon needs to read the profile.
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL,
		Outbox: cockpit.QueueState{StopClass: cockpit.StopConfig, StopSince: hr(1)}}); err != nil {
		t.Fatal(err)
	}
	r = run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMessages: 2, OldestMessage: hr(1)})))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "2 bus message(s)", "delivery is stopped", "bus config since 1h00m ago")
	if !strings.Contains(r.Hint, "opskit daemon restart") || !strings.Contains(r.Hint, "cockpit.machine_id") {
		t.Fatalf("hint = %q, want the machine id and the restart", r.Hint)
	}

	// Both queues stopped for different reasons: both are named, with both hints.
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL,
		Outbox: cockpit.QueueState{StopClass: cockpit.StopCredential, StopSince: hr(3)},
		Memory: cockpit.QueueState{StopClass: cockpit.StopNotServed, StopSince: hr(2)}}); err != nil {
		t.Fatal(err)
	}
	r = run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{})))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "bus credential since 3h00m ago", "memory not_served since 2h00m ago")
	if !strings.Contains(r.Hint, "token") || !strings.Contains(r.Hint, "does not serve") {
		t.Fatalf("hint = %q, want the hint of each stopped queue", r.Hint)
	}

	// A delivery seen succeeding with nothing waiting and no stop is live.
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL, Outbox: cockpit.QueueState{LastSuccessAt: hr(1)}}); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{}))), doctor.StatusPass, doctor.MechLive, "last delivery 1h00m ago")
	// ...and with a backlog still draining and a delivery seen a moment ago, no warning.
	if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL, Outbox: cockpit.QueueState{LastSuccessAt: f.now.Add(-2 * time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMessages: 1, OldestMessage: hr(1)}))), doctor.StatusPass, doctor.MechArmed, "waiting")
}

func TestDeliveryCheckRefusedRowsWarnForSevenDays(t *testing.T) {
	f := newCheckFixture(t)
	var gotSince time.Time
	o := f.opts("ws-example-01", nil)
	sums := store.DeliverySummary{RefusedMessages: 50, RefusedMemory: 2, RefusedMessagesRecent: 50, RefusedMemoryRecent: 2,
		Sample: []string{"message bad-0000: HTTP 413: too large"}}
	o.Delivery = func(since time.Time) store.DeliverySummary { gotSince = since; return sums }
	r := run(doctor.NewDeliveryCheck(o))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "50 bus message(s)", "2 memory entr", "not retried")
	if want := f.now.Add(-7 * 24 * time.Hour); !gotSince.Equal(want) {
		t.Fatalf("recent window starts %v, want %v", gotSince, want)
	}
	for _, want := range []string{"opskit outbox list", "opskit outbox requeue", "requeue will not help"} {
		if !strings.Contains(r.Hint, want) {
			t.Fatalf("hint %q lacks %q", r.Hint, want)
		}
	}
	if r.Details["refused_messages"] != 50 || r.Details["refused_memory"] != 2 {
		t.Fatalf("details = %+v", r.Details)
	}

	// S3: rows refused longer ago than the window no longer warn; the detail line counts them.
	sums.RefusedMessagesRecent, sums.RefusedMemoryRecent = 0, 0
	r = run(doctor.NewDeliveryCheck(o))
	assertState(t, r, doctor.StatusPass, doctor.MechLive, "52 older refused row(s)")
}

// S-e: a backlog with no delivery inside the grace warns whether or not any
// delivery was ever seen; exactly at the grace it does not yet.
func TestDeliveryCheckBacklogGraceBoundary(t *testing.T) {
	f := newCheckFixture(t)
	oldRows := store.DeliverySummary{PendingMessages: 2, OldestMessage: f.now.Add(-14 * 24 * time.Hour)}
	write := func(last time.Time) {
		t.Helper()
		if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL, Outbox: cockpit.QueueState{LastSuccessAt: last}}); err != nil {
			t.Fatal(err)
		}
	}
	// The last delivery was long ago, the rows older still: the daemon is not delivering.
	write(f.now.Add(-3 * 24 * time.Hour))
	r := run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", oldRows)))
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "2 bus message(s)", "the last delivery was 72h00m ago")
	if !strings.Contains(r.Hint, "opskit daemon") {
		t.Fatalf("hint = %q", r.Hint)
	}
	// Exactly at the grace: not yet. One second over: yes.
	write(f.now.Add(-10 * time.Minute))
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", oldRows))), doctor.StatusPass, doctor.MechArmed, "2 bus message(s)")
	write(f.now.Add(-10*time.Minute - time.Second))
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", oldRows))), doctor.StatusWarn, doctor.MechArmed, "the last delivery was")
	// Rows younger than the grace never warn on this account.
	young := store.DeliverySummary{PendingMessages: 1, OldestMessage: f.now.Add(-10 * time.Minute)}
	write(f.now.Add(-48 * time.Hour))
	assertState(t, run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", young))), doctor.StatusPass, doctor.MechArmed, "waiting")
}

// The three connection checks say what to do about a refused credential from one
// builder: a 401 and a 403 get different, actionable hints that name the setting
// an operator actually sets.
func TestCredentialRefusalHintsDifferByStatusAcrossChecks(t *testing.T) {
	f := newCheckFixture(t)
	env := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "tok-example"}
	nodePush := func(ref cockpit.CredentialRefusal) doctor.CheckResult {
		if err := cockpit.WritePushAttempt(f.data, f.srv.URL, cockpit.PushRefusedAuth, f.now, ref); err != nil {
			t.Fatal(err)
		}
		return run(doctor.NewNodePushCheck(f.opts("ws-example-01", env)))
	}
	delivery := func(ref cockpit.CredentialRefusal) doctor.CheckResult {
		if err := cockpit.WriteDeliveryState(f.data, cockpit.DeliveryState{ServerURL: f.srv.URL,
			Outbox: cockpit.QueueState{StopClass: cockpit.StopCredential, StopSince: f.now.Add(-time.Hour), Refusal: ref}}); err != nil {
			t.Fatal(err)
		}
		return run(doctor.NewDeliveryCheck(deliveryOpts(f, "ws-example-01", store.DeliverySummary{PendingMessages: 1, OldestMessage: f.now.Add(-time.Hour)})))
	}
	stream := func(ref cockpit.CredentialRefusal) doctor.CheckResult {
		f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamRefusedAuth, Credential: cockpit.StreamCredentialMachine, UpdatedAt: f.now, Refusal: ref})
		return run(doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, false))))
	}
	for name, check := range map[string]func(cockpit.CredentialRefusal) doctor.CheckResult{"node_push": nodePush, "delivery": delivery, "stream": stream} {
		h401 := check(cockpit.CredentialRefusal{Status: 401}).Hint
		h403 := check(cockpit.CredentialRefusal{Status: 403, BoundMachine: "ws-example-02"}).Hint
		if h401 == h403 {
			t.Errorf("%s: 401 and 403 hints are identical: %q", name, h401)
		}
		if !strings.Contains(h401, "does not know this machine's token") {
			t.Errorf("%s: 401 hint = %q", name, h401)
		}
		if !strings.Contains(h403, "ws-example-01") || !strings.Contains(h403, "ws-example-02") {
			t.Errorf("%s: 403 hint must say both machine ids: %q", name, h403)
		}
		for _, h := range []string{h401, h403} {
			if !strings.Contains(h, "opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN") {
				t.Errorf("%s: hint does not name the equip.yaml setting: %q", name, h)
			}
		}
	}
}

// When the probe just read a different capability list than the cache holds, the
// check says the cache is out of date, names the differing capabilities and what
// refreshes it, and still writes nothing. When they agree it says nothing extra.
func TestHandshakeCheckWarnsWhenTheCacheDiffersFromTheProbe(t *testing.T) {
	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": sentinelToken}
	f := newCheckFixture(t)
	f.body = `{"contract_version":"1.4","server_version":"2.1.0","mode":"fleet","capabilities":["bus","memory","rooms"]}`
	check := doctor.NewCockpitHandshakeCheck(f.opts("ws-example-01", env))
	cache := func(caps ...string) {
		t.Helper()
		if err := cockpit.WriteMetaCache(f.data, f.srv.URL, &cockpitapi.Meta{ContractVersion: "1.4", ServerVersion: "2.0.0", Mode: "fleet", Capabilities: caps}, f.now.Add(-3*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	before := func() []byte {
		b, _ := os.ReadFile(filepath.Join(f.data, cockpit.MetaCacheFilename))
		return b
	}

	cache("bus", "memory")
	was := before()
	r := run(check)
	assertState(t, r, doctor.StatusWarn, doctor.MechLive, "handshake cache is out of date", "cached 3h", "now offers rooms")
	for _, want := range []string{"daemon", "once it is older than", "daemon run -once"} {
		if !strings.Contains(r.Hint, want) {
			t.Errorf("hint %q lacks %q", r.Hint, want)
		}
	}
	if string(before()) != string(was) {
		t.Fatal("doctor rewrote the handshake cache")
	}

	cache("bus", "memory", "rooms", "fleet.nodes") // the server dropped one
	assertState(t, run(check), doctor.StatusWarn, doctor.MechLive, "no longer offers fleet.nodes")

	cache("rooms", "memory", "bus") // same set, other order: no difference
	r = run(check)
	assertState(t, r, doctor.StatusPass, doctor.MechLive, "verified now by a probe")
	if strings.Contains(r.Message, "out of date") {
		t.Fatalf("an identical capability set was reported out of date: %q", r.Message)
	}
}
