package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

const (
	testMachineTok = "machine-tok-SECRET-1"
	testAdminTok   = "admin-tok-SECRET-1"
	envMachine     = "OPSKIT_COCKPIT_INGEST_TOKEN"
	envAdmin       = "OPSKIT_COCKPIT_ADMIN_TOKEN"
)

// streamRig is a daemon wired to an in-memory Cockpit: no sockets, no real clock.
type streamRig struct {
	t    *testing.T
	d    *Daemon
	data string

	envMu  sync.Mutex
	env    map[string]string
	looked map[string]int

	mu    sync.Mutex
	auths []string // Authorization header of every stream request, in order
	urls  []string // URL of every stream request, in order
	now   time.Time
}

type rigOpts struct {
	machine, admin string // token values; "" leaves the variable unset
	mutate         func(*cockpit.Config)
}

func newStreamRig(t *testing.T, o rigOpts, rt func(rig *streamRig, r *http.Request) (*http.Response, error)) *streamRig {
	t.Helper()
	rig := &streamRig{t: t, data: t.TempDir(), env: map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1"}, looked: map[string]int{},
		now: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}
	if o.machine != "" {
		rig.env[envMachine] = o.machine
	}
	if o.admin != "" {
		rig.env[envAdmin] = o.admin
	}
	cfg := cockpit.Config{
		APIURL: "http://127.0.0.1:18080", IngestURL: "http://127.0.0.1:18080", MachineID: "mac-test-1", TestMode: true,
		EnvLookup: func(k string) (string, bool) {
			rig.envMu.Lock()
			defer rig.envMu.Unlock()
			rig.looked[k]++
			v, ok := rig.env[k]
			return v, ok
		},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rig.mu.Lock()
			rig.auths = append(rig.auths, r.Header.Get("Authorization"))
			rig.urls = append(rig.urls, r.URL.String())
			rig.mu.Unlock()
			return rt(rig, r)
		})},
	}
	if o.mutate != nil {
		o.mutate(&cfg)
	}
	d, err := New(Options{
		DataDir: rig.data, HomeDir: t.TempDir(), MachineID: "mac-test-1", Cockpit: cockpit.NewClient(cfg), DisableWakeHub: true,
		Now: func() time.Time { rig.mu.Lock(); defer rig.mu.Unlock(); return rig.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	lg, err := NewRotatingLogger(StatePaths(rig.data).Log, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	d.logger = lg
	rig.d = d
	return rig
}

func (r *streamRig) setEnv(k, v string) {
	r.envMu.Lock()
	r.env[k] = v
	r.envMu.Unlock()
}

func (r *streamRig) lookedUp(k string) int {
	r.envMu.Lock()
	defer r.envMu.Unlock()
	return r.looked[k]
}

func (r *streamRig) setNow(t time.Time) {
	r.mu.Lock()
	r.now = t
	r.mu.Unlock()
}

func (r *streamRig) requests() (auths, urls []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auths...), append([]string(nil), r.urls...)
}

func (r *streamRig) log() string {
	raw, _ := os.ReadFile(StatePaths(r.data).Log)
	return string(raw)
}

func (r *streamRig) stateFile() string { return filepath.Join(r.data, cockpit.StreamStateFilename) }

func (r *streamRig) state() (cockpit.StreamState, bool) {
	u, _ := cockpit.StreamURL(r.d.cockpit.Config())
	st, err := cockpit.ReadStreamState(r.data, u)
	return st, err == nil
}

// assertNoSecrets fails if a token, or anything after "?" of a URL, reached the
// log or the state file.
func (r *streamRig) assertNoSecrets(extra ...string) {
	r.t.Helper()
	files := r.log()
	if raw, err := os.ReadFile(r.stateFile()); err == nil {
		files += string(raw)
	}
	for _, s := range append([]string{testMachineTok, testAdminTok, "machine-tok-SECRET-2"}, extra...) {
		if strings.Contains(files, s) {
			r.t.Fatalf("%q leaked into the daemon log or stream state:\n%s", s, files)
		}
	}
}

// sse answers 200 with payload, then holds the stream open until ctx ends.
func sse(ctx context.Context, payload string) *http.Response {
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		_, _ = io.WriteString(pw, payload)
		<-ctx.Done()
	}()
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: pr}
}

// sseThenEOF answers 200 with payload and ends the stream.
func sseThenEOF(payload string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(payload))}
}

func status(code int) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
}

// loopReturns runs the loop and fails, instead of hanging, if it is still going
// after ten minutes of fake time: the caller expects it to give up.
func (r *streamRig) loopReturns(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := r.runLoop(ctx)
	select {
	case <-done:
	case <-time.After(10 * time.Minute):
		cancel()
		<-done
		t.Fatal("the stream loop was still retrying after ten minutes; it must stop")
	}
}

// runLoop starts runStreamLoop and returns a stop that cancels and waits for it.
func (r *streamRig) runLoop(ctx context.Context) (done <-chan struct{}) {
	ch := make(chan struct{})
	go func() { defer close(ch); r.d.runStreamLoop(ctx) }()
	return ch
}

func drained(ch chan struct{}) int {
	n := 0
	for {
		select {
		case <-ch:
			n++
		default:
			return n
		}
	}
}

// ---------------------------------------------------------------------------
// Typed events

func TestClassifyStreamEventRouting(t *testing.T) {
	for _, tc := range []struct {
		name, typ string
		want      streamWake
	}{
		{"relay", "relay", streamWakeTick},
		{"relay any case and space", " Relay ", streamWakeTick},
		{"fleet-index", "fleet-index", streamWakeFleetIndex},
		{"legacy session_pause", "session_pause", streamWakeNone},
		{"legacy session_resume", "session_resume", streamWakeNone},
		{"legacy hum", "hum", streamWakeNone},
		{"legacy memory", "memory", streamWakeNone},
		{"untyped", "", streamWakeNone},
		{"default message type", "message", streamWakeNone},
		{"ping", "ping", streamWakeNone},
		{"heartbeat", "heartbeat", streamWakeNone},
		{"keepalive", "keepalive", streamWakeNone},
		{"fleet-nodes", cockpitapi.StreamEventFleetNodes, streamWakeNone},
		{"bus", cockpitapi.StreamEventBus, streamWakeNone},
		{"rooms", "rooms", streamWakeNone},
		{"approvals", "approvals", streamWakeApprovals},
		{"wake", "wake", streamWakeNone},
		{"unknown", "something-new", streamWakeNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyStreamEvent(tc.typ); got != tc.want {
				t.Fatalf("classifyStreamEvent(%q) = %v, want %v", tc.typ, got, tc.want)
			}
		})
	}
}

// feed runs events through the real parser and the real dispatch, synchronously.
func feed(t *testing.T, d *Daemon, sse string) (events int) {
	t.Helper()
	var id string
	if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader(sse), &id, nil, func(ev cockpit.SSEEvent) {
		events++
		d.handleStreamEvent(ev.Type)
	}); err != nil {
		t.Fatal(err)
	}
	return events
}

func TestStreamEventsWakeOnlyTheirOwnConsumer(t *testing.T) {
	rig := newStreamRig(t, rigOpts{machine: testMachineTok}, nil)
	d := rig.d
	for _, tc := range []struct {
		name, sse        string
		wantTick, wantFI int
	}{
		{"relay", "event: relay\ndata: {}\n\n", 1, 0},
		{"fleet-index", "event: fleet-index\ndata: {}\n\n", 0, 1},
		{"untyped event (never sent by any server)", "id: 3\ndata: {\"anything\":1}\n\n", 0, 0},
		{"message type", "event: message\ndata: x\n\n", 0, 0},
		{"legacy session_pause", "id: 7\nevent: session_pause\ndata: {\"session\":\"s1\"}\n\n", 0, 0},
		{"legacy session_resume", "id: 8\nevent: session_resume\ndata: {}\n\n", 0, 0},
		{"legacy hum", "id: 9\nevent: hum\ndata: {}\n\n", 0, 0},
		{"legacy memory", "id: 10\nevent: memory\ndata: {}\n\n", 0, 0},
		{"ping", "event: ping\ndata: {}\n\n", 0, 0},
		{"fleet-nodes", "id: 4\nevent: fleet-nodes\ndata: {\"id\":\"m1\"}\n\n", 0, 0},
		{"bus", "event: bus\ndata: {\"id\":\"b1\"}\n\n", 0, 0},
		{"rooms", "event: rooms\ndata: {\"id\":\"r1\"}\n\n", 0, 0},
		{"unknown", "event: wake\ndata: {}\n\n", 0, 0},
		{"unknown no data", "event: brand-new\n\n", 0, 0},
		{"only an id", "id: 9\n\n", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feed(t, d, tc.sse)
			if got := drained(d.wakeCh); got != tc.wantTick {
				t.Fatalf("tick wakes = %d, want %d", got, tc.wantTick)
			}
			if got := drained(d.fleetIndexCh); got != tc.wantFI {
				t.Fatalf("fleet-index wakes = %d, want %d", got, tc.wantFI)
			}
		})
	}
	if got := rig.log(); strings.Contains(got, "fleet-nodes") || strings.Contains(got, "rooms") {
		t.Fatalf("ignored events were logged:\n%s", got)
	}
}

func TestStreamMalformedDataStillWakesAndIsNeverLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const poison = "POISON-PAYLOAD-7"
		ctx, cancel := context.WithCancel(context.Background())
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			return sse(ctx, "event: relay\ndata: {not json "+poison+"\ndata: \xff\xfe"+poison+"\n\n"+
				"event: fleet-index\ndata: [1,2,\n\n"+
				"event: bus\ndata: "+poison+"\n\n"), nil
		})
		done := rig.runLoop(ctx)
		synctest.Wait()

		if got := drained(rig.d.wakeCh); got != 1 {
			t.Fatalf("a malformed relay event gave %d tick wakes, want 1", got)
		}
		if got := drained(rig.d.fleetIndexCh); got != 1 {
			t.Fatalf("a malformed fleet-index event gave %d wakes, want 1", got)
		}
		cancel()
		<-done
		rig.assertNoSecrets(poison)
	})
}

func TestStreamIgnoredEventsPullNothingOverTheWire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var conns atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			if conns.Add(1) == 1 {
				return sseThenEOF("id: 1\nevent: ping\ndata: {}\n\nid: 2\nevent: fleet-nodes\ndata: {\"id\":\"m\"}\n\n" +
					"id: 3\nevent: bus\ndata: {\"id\":\"b\"}\n\nid: 4\nevent: rooms\ndata: {}\n\nid: 5\nevent: nonsense\ndata: {}\n\n" +
					"id: 6\nevent: session_pause\ndata: {}\n\nid: 7\nevent: session_resume\ndata: {}\n\nid: 8\nevent: hum\ndata: {}\n\nid: 9\nevent: memory\ndata: {}\n\nid: 10\ndata: untyped\n\n: hb\n\n"), nil
			}
			return status(http.StatusNotFound), nil // the loop stops here, after consuming everything above
		})
		rig.loopReturns(t)
		if conns.Load() != 2 {
			t.Fatalf("connections = %d, want 2 (stream, reconnect)", conns.Load())
		}
		if n := drained(rig.d.wakeCh) + drained(rig.d.fleetIndexCh); n != 0 {
			t.Fatalf("%d wake(s) from events the daemon must ignore", n)
		}
	})
}

func TestStreamResumesFromTheLastEventIDOfAnIgnoredEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var conns atomic.Int32
		var second string
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			if conns.Add(1) == 1 {
				return sseThenEOF("id: 41\nevent: bus\ndata: {}\n\n"), nil
			}
			second = r.Header.Get("Last-Event-ID")
			return status(http.StatusNotFound), nil
		})
		rig.loopReturns(t)
		if second != "41" {
			t.Fatalf("reconnect Last-Event-ID = %q, want the cursor of the ignored event", second)
		}
	})
}

// ---------------------------------------------------------------------------
// fleet-index

func TestRefreshFleetIndexCacheForceBypassesTheSweepThrottle(t *testing.T) {
	var gets atomic.Int32
	rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
		if r.URL.Path == cockpitapi.RouteFleetIndex {
			gets.Add(1)
			return status(http.StatusNotFound), nil
		}
		t.Errorf("unexpected request %s", r.URL.Path)
		return status(http.StatusInternalServerError), nil
	})
	ctx := context.Background()
	rig.d.refreshFleetIndexCache(ctx, false)
	rig.d.refreshFleetIndexCache(ctx, false)
	if gets.Load() != 1 {
		t.Fatalf("throttled refreshes fetched %d times, want 1", gets.Load())
	}
	rig.d.refreshFleetIndexCache(ctx, true)
	if gets.Load() != 2 {
		t.Fatalf("a forced refresh fetched %d times in total, want 2", gets.Load())
	}
	rig.d.refreshFleetIndexCache(ctx, false)
	if gets.Load() != 2 {
		t.Fatalf("the forced refresh did not restart the throttle: %d fetches", gets.Load())
	}
}

// fleetIndexRun runs Daemon.Run in the current synctest bubble against an
// in-memory Cockpit whose stream the test drives through the returned writer.
type fleetIndexRun struct {
	rig                       *streamRig
	claims, indexGets         atomic.Int32
	indexTimes                []time.Time
	mu                        sync.Mutex
	stream                    *io.PipeWriter
	holdFirst, firstInRefresh chan struct{}
	holdClaim, firstInClaim   chan struct{}
	claimTimes                []time.Time
	cancel                    context.CancelFunc
	done                      chan error
}

func (f *fleetIndexRun) gets() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Time(nil), f.indexTimes...)
}

type runOpts struct {
	holdSecondIndexGet bool // the first forced refresh blocks until f.holdFirst is closed
	holdSecondClaim    bool // the first wake-driven tick blocks until f.holdClaim is closed
	pollSeconds        int  // zero: no poll tick can interleave with a wake
}

func startFleetIndexRun(t *testing.T, holdSecondIndexGet bool) *fleetIndexRun {
	return startRun(t, runOpts{holdSecondIndexGet: holdSecondIndexGet})
}

func startRun(t *testing.T, o runOpts) *fleetIndexRun {
	t.Helper()
	holdSecondIndexGet := o.holdSecondIndexGet
	ctx, cancel := context.WithCancel(context.Background())
	f := &fleetIndexRun{cancel: cancel, done: make(chan error, 1), holdFirst: make(chan struct{}), firstInRefresh: make(chan struct{}),
		holdClaim: make(chan struct{}), firstInClaim: make(chan struct{})}
	f.rig = newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case cockpitapi.RouteFleetEventsStream:
			pr, pw := io.Pipe()
			f.mu.Lock()
			f.stream = pw
			f.mu.Unlock()
			go func() { <-ctx.Done(); _ = pw.Close() }()
			return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
		case cockpitapi.RouteRoomsRelayClaim:
			n := f.claims.Add(1)
			f.mu.Lock()
			f.claimTimes = append(f.claimTimes, time.Now())
			f.mu.Unlock()
			if o.holdSecondClaim && n == 2 { // the first wake-driven tick
				close(f.firstInClaim)
				<-f.holdClaim
			}
			return jsonResponse(http.StatusOK, map[string]any{"turns": []any{}}), nil
		case cockpitapi.RouteFleetIndex:
			n := f.indexGets.Add(1)
			f.mu.Lock()
			f.indexTimes = append(f.indexTimes, time.Now())
			f.mu.Unlock()
			if holdSecondIndexGet && n == 2 { // the first forced refresh
				close(f.firstInRefresh)
				<-f.holdFirst
			}
			return status(http.StatusNotFound), nil
		}
		return jsonResponse(http.StatusOK, map[string]any{}), nil
	})
	f.rig.d.pollSeconds = 3600 // no poll tick can interleave with a wake
	if o.pollSeconds > 0 {
		f.rig.d.pollSeconds = o.pollSeconds
	}
	f.rig.d.updateCheckDisabled = true
	go func() { f.done <- f.rig.d.Run(ctx, false) }()
	synctest.Wait()
	return f
}

func (f *fleetIndexRun) claimsAt() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Time(nil), f.claimTimes...)
}

func (f *fleetIndexRun) send(t *testing.T, n int) { t.Helper(); f.sendType(t, "fleet-index", n) }

func (f *fleetIndexRun) sendType(t *testing.T, typ string, n int) {
	t.Helper()
	f.mu.Lock()
	pw := f.stream
	f.mu.Unlock()
	if _, err := io.WriteString(pw, strings.Repeat("event: "+typ+"\ndata: {}\n\n", n)); err != nil {
		t.Fatal(err)
	}
}

func (f *fleetIndexRun) stop(t *testing.T) {
	t.Helper()
	f.cancel()
	if err := <-f.done; err != nil {
		t.Fatal(err)
	}
}

func TestRunFleetIndexWakeRefetchesWithoutATick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startFleetIndexRun(t, false)
		if f.claims.Load() != 1 || f.indexGets.Load() != 1 {
			t.Fatalf("after start: claims=%d index gets=%d, want the initial tick's 1 and 1", f.claims.Load(), f.indexGets.Load())
		}
		f.send(t, 1)
		synctest.Wait() // everything the wake can set going has run and is blocked again
		if f.indexGets.Load() != 2 {
			t.Fatalf("index gets = %d; a single fleet-index wake must refetch at once", f.indexGets.Load())
		}
		if f.claims.Load() != 1 {
			t.Fatalf("relay/claim calls = %d; a fleet-index wake must not run a tick", f.claims.Load())
		}
		f.stop(t)
	})
}

func TestRunForcedFleetIndexRefreshesAreSpacedWithOneTrailingRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startFleetIndexRun(t, true)
		t0 := time.Now()
		f.send(t, 1) // the first forced refresh starts and blocks in the server
		<-f.firstInRefresh
		go func() { f.send(t, 1000) }() // a burst arrives while it runs
		synctest.Wait()
		close(f.holdFirst)
		synctest.Wait()
		if got := f.indexGets.Load(); got != 2 {
			t.Fatalf("index gets after the burst = %d; the burst must wait out the floor (initial + 1 forced)", got)
		}
		time.Sleep(wakeFloor - time.Millisecond)
		synctest.Wait()
		if got := f.indexGets.Load(); got != 2 {
			t.Fatalf("a second forced refresh ran %v into the floor", wakeFloor-time.Millisecond)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if got := f.indexGets.Load(); got != 3 {
			t.Fatalf("index gets = %d at the end of the floor, want the one trailing refresh (3)", got)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := f.indexGets.Load(); got != 3 {
			t.Fatalf("index gets = %d; the trailing refresh must be the only one for the burst", got)
		}
		if f.claims.Load() != 1 {
			t.Fatalf("relay/claim calls = %d; fleet-index wakes must not tick", f.claims.Load())
		}
		times := f.gets()
		if gap := times[2].Sub(times[1]); gap < wakeFloor {
			t.Fatalf("forced refreshes %v apart, want at least %v", gap, wakeFloor)
		}
		_ = t0
		f.stop(t)
	})
}

func TestRunStopsAnArmedTrailingRefreshOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startFleetIndexRun(t, false)
		f.send(t, 1)
		synctest.Wait()
		f.send(t, 1) // inside the floor: arms the trailing timer
		synctest.Wait()
		f.stop(t)
		if got := f.indexGets.Load(); got != 2 {
			t.Fatalf("index gets = %d; shutdown must not run the armed trailing refresh", got)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := f.indexGets.Load(); got != 2 {
			t.Fatalf("index gets = %d after shutdown; the trailing timer outlived Run", got)
		}
	})
}

// ---------------------------------------------------------------------------
// Credentials

func TestStreamUsesTheMachineTokenAndNeverResolvesTheAdminToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			return sse(ctx, "event: relay\ndata: {}\n\n"), nil
		})
		done := rig.runLoop(ctx)
		synctest.Wait()
		if drained(rig.d.wakeCh) != 1 {
			t.Fatal("the stream did not connect with the machine token alone")
		}
		cancel()
		<-done
		auths, _ := rig.requests()
		if len(auths) != 1 || auths[0] != "Bearer "+testMachineTok {
			t.Fatalf("Authorization = %q, want the machine token only", auths)
		}
		if n := rig.lookedUp(envAdmin); n != 0 {
			t.Fatalf("the admin token was resolved %d time(s) on a machine with a working machine token", n)
		}
		if st, ok := rig.state(); !ok || st.Credential != cockpit.StreamCredentialMachine {
			t.Fatalf("recorded credential = %+v, %v; want machine", st, ok)
		}
		rig.assertNoSecrets()
	})
}

func TestStreamWithoutAnAdminTokenWorksAndNeverMentionsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			return status(http.StatusUnauthorized), nil
		})
		rig.loopReturns(t)
		auths, _ := rig.requests()
		if len(auths) != 1 {
			t.Fatalf("requests = %q; with no admin token a refused machine token ends the stream after one request", auths)
		}
		if got := strings.ToLower(rig.log()); strings.Contains(got, "admin") {
			t.Fatalf("the log mentions the admin token on a machine that has none:\n%s", got)
		}
		if st, ok := rig.state(); !ok || st.Outcome != cockpit.StreamRefusedAuth {
			t.Fatalf("state = %+v, %v; want refused_auth", st, ok)
		}
		rig.assertNoSecrets()
	})
}

func TestStreamWithNoCredentialIsNotStarted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rig := newStreamRig(t, rigOpts{}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			t.Errorf("a stream request went out with no credential: %s", r.URL)
			return status(http.StatusInternalServerError), nil
		})
		rig.loopReturns(t)
		if got := rig.log(); !strings.Contains(got, "disabled") {
			t.Fatalf("log = %q, want a disabled line", got)
		}
	})
}

func TestStreamRefreshesTheMachineTokenOnceOn401(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer " + testMachineTok: // rotated while the daemon ran
				return status(http.StatusUnauthorized), nil
			case "Bearer machine-tok-SECRET-2":
				return sse(ctx, "event: relay\ndata: {}\n\n"), nil
			}
			t.Errorf("unexpected credential %q", r.Header.Get("Authorization"))
			return status(http.StatusInternalServerError), nil
		})
		// A long-running daemon holds the old token in its cache; the store then rotates.
		if _, err := rig.d.cockpit.MachineToken(ctx); err != nil {
			t.Fatal(err)
		}
		rig.setEnv(envMachine, "machine-tok-SECRET-2")

		done := rig.runLoop(ctx)
		synctest.Wait()
		if drained(rig.d.wakeCh) != 1 {
			t.Fatal("the stream did not recover after refreshing the machine token")
		}
		cancel()
		<-done
		auths, _ := rig.requests()
		want := "Bearer " + testMachineTok + "|Bearer machine-tok-SECRET-2"
		if got := strings.Join(auths, "|"); got != want {
			t.Fatalf("Authorization sequence = %q, want the stale machine token then the refreshed one (never the admin token)", auths)
		}
		if n := rig.lookedUp(envAdmin); n != 0 {
			t.Fatalf("the admin token was resolved %d time(s) although the refreshed machine token worked", n)
		}
		rig.assertNoSecrets()
	})
}

// ---------------------------------------------------------------------------
// URL derivation

func TestStreamURLIsDerivedFromTheCockpitURLAndAnExplicitStreamURLWins(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*cockpit.Config)
		want   string
	}{
		{"derived from api_url", func(c *cockpit.Config) { c.APIURL, c.IngestURL, c.StreamURL = "http://127.0.0.1:18080/", "", "" },
			"http://127.0.0.1:18080/v1/fleet-events/stream"},
		{"explicit base wins", func(c *cockpit.Config) { c.StreamURL = "http://127.0.0.1:19999" },
			"http://127.0.0.1:19999/v1/fleet-events/stream"},
		{"explicit full url wins as given", func(c *cockpit.Config) { c.StreamURL = "http://127.0.0.1:19999/custom/stream" },
			"http://127.0.0.1:19999/custom/stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newStreamRig(t, rigOpts{machine: testMachineTok, mutate: tc.mutate}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
					return status(http.StatusNotFound), nil
				})
				rig.loopReturns(t)
				if _, urls := rig.requests(); len(urls) != 1 || urls[0] != tc.want {
					t.Fatalf("stream requests = %q, want %q", urls, tc.want)
				}
			})
		})
	}
}

func TestStreamIsNotStartedWithoutAnyURL(t *testing.T) {
	var calls atomic.Int32
	rig := newStreamRig(t, rigOpts{machine: testMachineTok, mutate: func(c *cockpit.Config) {
		c.APIURL, c.IngestURL, c.StreamURL = "", "", ""
	}}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return status(http.StatusOK), nil
	})
	rig.d.runStreamLoop(context.Background())
	if calls.Load() != 0 {
		t.Fatal("a stream request went out with no URL configured")
	}
	if st, err := cockpit.ReadStreamState(rig.data, ""); err == nil {
		t.Fatalf("state recorded for no stream: %+v", st)
	}
}

// ---------------------------------------------------------------------------
// Liveness

func TestStreamDropsASilentConnectionAndReconnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var conns atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			conns.Add(1)
			return sse(ctx, "event: ping\ndata: {}\n\n"), nil // one ping, then silence
		})
		done := rig.runLoop(ctx)
		synctest.Wait()
		if conns.Load() != 1 {
			t.Fatalf("connections = %d, want 1", conns.Load())
		}
		time.Sleep(streamLivenessWindow - time.Second)
		synctest.Wait()
		if conns.Load() != 1 {
			t.Fatalf("the stream was dropped %v after its last event, inside the liveness window", streamLivenessWindow-time.Second)
		}
		st, _ := rig.state()
		if st.Outcome != cockpit.StreamConnected {
			t.Fatalf("outcome inside the window = %q, want connected", st.Outcome)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if conns.Load() != 2 {
			t.Fatalf("connections = %d after %v of silence, want a reconnect", conns.Load(), streamLivenessWindow+3*time.Second)
		}
		if !strings.Contains(rig.log(), "no event within") {
			t.Fatalf("the liveness drop was not logged:\n%s", rig.log())
		}
		cancel()
		<-done
	})
}

func TestStreamEventsKeepTheConnectionAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var conns atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			conns.Add(1)
			pr, pw := io.Pipe()
			go func() {
				defer func() { _ = pw.Close() }()
				for i := 0; i < 4; i++ {
					// 40s apart: each gap is inside the 50s window, the total is far beyond it.
					select {
					case <-time.After(cockpitapi.StreamPingInterval + 15*time.Second):
					case <-ctx.Done():
						return
					}
					if _, err := io.WriteString(pw, "event: ping\ndata: {}\n\n"); err != nil {
						return
					}
				}
				<-ctx.Done()
			}()
			return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
		})
		done := rig.runLoop(ctx)
		time.Sleep(4*(cockpitapi.StreamPingInterval+15*time.Second) - time.Second)
		synctest.Wait()
		if conns.Load() != 1 {
			t.Fatalf("connections = %d; pings inside the window must keep the stream open", conns.Load())
		}
		cancel()
		<-done
	})
}

func TestStreamDropsAConnectionThatNeverAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var conns atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			if conns.Add(1) == 1 {
				<-r.Context().Done() // a server that accepts and never writes a header
				return nil, r.Context().Err()
			}
			return sse(ctx, "event: ping\ndata: {}\n\n"), nil
		})
		done := rig.runLoop(ctx)
		time.Sleep(streamLivenessWindow + 4*time.Second)
		synctest.Wait()
		if conns.Load() != 2 {
			t.Fatalf("connections = %d; a connect that stays silent for the liveness window must be retried", conns.Load())
		}
		cancel()
		<-done
	})
}

// ---------------------------------------------------------------------------
// State file

func TestStreamStateRecordsCredentialConnectionAndLastEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		const secretQuery = "SECRETQUERY-9"
		var pw *io.PipeWriter
		rig := newStreamRig(t, rigOpts{machine: testMachineTok, mutate: func(c *cockpit.Config) {
			c.TestMode = false // test mode refuses a URL with userinfo
			c.StreamURL = "http://user:SECRETUSERINFO-3@127.0.0.1:18080/v1/fleet-events/stream?key=" + secretQuery
		}}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			var pr *io.PipeReader
			pr, pw = io.Pipe()
			go func(w *io.PipeWriter) { <-ctx.Done(); _ = w.Close() }(pw)
			return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
		})
		t0 := rig.now
		done := rig.runLoop(ctx)
		synctest.Wait()
		st, ok := rig.state()
		if !ok || st.Outcome != cockpit.StreamConnected || st.Credential != cockpit.StreamCredentialMachine || !st.ConnectedAt.Equal(t0) {
			t.Fatalf("state after connect = %+v, %v", st, ok)
		}
		if !st.LastSeenAt.IsZero() {
			t.Fatalf("last_seen_at = %v before any event", st.LastSeenAt)
		}
		rig.setNow(t0.Add(30 * time.Second))
		if _, err := io.WriteString(pw, "event: ping\ndata: {\"id\":\"PAYLOAD-ID\"}\n\n"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if st, _ = rig.state(); !st.LastSeenAt.Equal(t0.Add(30 * time.Second)) {
			t.Fatalf("last_seen_at = %v, want %v", st.LastSeenAt, t0.Add(30*time.Second))
		}
		cancel()
		<-done
		rig.assertNoSecrets(secretQuery, "SECRETUSERINFO-3", "PAYLOAD-ID")
		raw, _ := os.ReadFile(rig.stateFile())
		var generic map[string]any
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatal(err)
		}
		for k := range generic {
			switch k {
			case "version", "server_url", "outcome", "credential", "connected_at", "last_seen_at", "updated_at":
			default:
				t.Fatalf("state file carries unexpected field %q", k)
			}
		}
		if generic["server_url"] != "http://127.0.0.1:18080/v1/fleet-events/stream" {
			t.Fatalf("server_url = %v, want the address without userinfo or query", generic["server_url"])
		}
	})
}

func TestStreamRecorderWritesEventTimeOnlyPastTheThrottleAndKeepsItOnDisconnect(t *testing.T) {
	rig := newStreamRig(t, rigOpts{machine: testMachineTok}, nil)
	url, _ := cockpit.StreamURL(rig.d.cockpit.Config())
	rec := &streamRecorder{d: rig.d, url: url}
	t0 := rig.now
	rec.attempt(cockpit.StreamCredentialMachine)
	rec.connected()

	rig.setNow(t0.Add(streamStateWriteMin - time.Second))
	rec.seen()
	if st, _ := rig.state(); !st.LastSeenAt.IsZero() {
		t.Fatalf("an event inside the throttle rewrote the file: %+v", st)
	}
	rig.setNow(t0.Add(streamStateWriteMin))
	rec.seen()
	st, _ := rig.state()
	if !st.LastSeenAt.Equal(t0.Add(streamStateWriteMin)) {
		t.Fatalf("last_seen_at = %v, want %v", st.LastSeenAt, t0.Add(streamStateWriteMin))
	}
	rig.setNow(t0.Add(streamStateWriteMin + time.Second))
	rec.seen() // throttled, but the disconnect must still record it
	rec.ended(cockpit.StreamUnreachable)
	st, _ = rig.state()
	if st.Outcome != cockpit.StreamUnreachable || !st.LastSeenAt.Equal(t0.Add(streamStateWriteMin+time.Second)) || !st.ConnectedAt.IsZero() {
		t.Fatalf("state after disconnect = %+v", st)
	}
}

// ---------------------------------------------------------------------------
// Ownership

// streamGoroutines counts live goroutines running stream-watch or stream-loop code.
func streamGoroutines() int {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "startStreamWatch") || strings.Contains(g, "runStreamLoop") {
			n++
		}
	}
	return n
}

func TestStreamLeavesNoGoroutineOrWriteBehindOnceStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	connected := make(chan struct{})
	var once sync.Once
	rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
		once.Do(func() { close(connected) })
		return sse(ctx, "event: ping\ndata: {}\n\n"), nil
	})
	done := rig.runLoop(ctx)
	<-connected
	cancel()
	<-done
	if n := streamGoroutines(); n != 0 {
		t.Fatalf("%d stream goroutine(s) outlived the stopped loop", n)
	}
	before, _ := os.ReadFile(rig.stateFile())
	after, _ := os.ReadFile(rig.stateFile())
	if string(before) != string(after) {
		t.Fatal("the state file changed after the loop returned")
	}
}

func TestRunWaitsForTheStreamLoopBeforeReturning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	connected := make(chan struct{})
	var once sync.Once
	rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case cockpitapi.RouteFleetEventsStream:
			once.Do(func() { close(connected) })
			return sse(ctx, "event: ping\ndata: {}\n\n"), nil
		case cockpitapi.RouteRoomsRelayClaim:
			return jsonResponse(http.StatusOK, map[string]any{"turns": []any{}}), nil
		}
		return status(http.StatusNotFound), nil
	})
	rig.d.pollSeconds = 3600
	rig.d.updateCheckDisabled = true
	runDone := make(chan error, 1)
	go func() { runDone <- rig.d.Run(ctx, false) }()
	<-connected
	cancel()
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	if n := streamGoroutines(); n != 0 {
		t.Fatalf("%d stream goroutine(s) outlived Run", n)
	}
}

// A body that ignores the context keeps the loop in Read: Run must still wait for
// it, because the loop writes the state file and the log.
func TestRunDoesNotReturnBeforeTheStreamLoopHasStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	connected, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	releaseBody := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseBody()
	rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case cockpitapi.RouteFleetEventsStream:
			pr, pw := io.Pipe()
			go func() { <-release; _ = pw.Close() }()
			once.Do(func() { close(connected) })
			return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
		case cockpitapi.RouteRoomsRelayClaim:
			return jsonResponse(http.StatusOK, map[string]any{"turns": []any{}}), nil
		}
		return status(http.StatusNotFound), nil
	})
	rig.d.pollSeconds = 3600
	rig.d.updateCheckDisabled = true
	runDone := make(chan error, 1)
	go func() { runDone <- rig.d.Run(ctx, false) }()
	<-connected
	cancel()
	select {
	case <-runDone:
		t.Fatal("Run returned while the stream loop was still running")
	case <-time.After(300 * time.Millisecond): // an absence check: only a faulty Run is cut short by it
	}
	releaseBody()
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	if n := streamGoroutines(); n != 0 {
		t.Fatalf("%d stream goroutine(s) outlived Run", n)
	}
}

func TestStreamWatchClosesABodyAttachedAfterItFired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cctx, ccancel := context.WithCancel(ctx)
		w := startStreamWatch(cctx, time.Second, ccancel)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		pr, pw := io.Pipe()
		w.attach(pr)
		if _, err := pw.Write([]byte("x")); err == nil {
			t.Fatal("a body attached after the watch fired was left open")
		}
		if !w.end() {
			t.Fatal("end() did not report that the watch fired")
		}
	})
}

// ---------------------------------------------------------------------------
// Liveness by any line, redirects, backoff, last credential, logging, framing

// A legacy server's keep-alive is a comment, never an event.
func TestStreamStaysConnectedOnCommentKeepAlivesAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var conns atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			conns.Add(1)
			pr, pw := io.Pipe()
			go func() {
				defer func() { _ = pw.Close() }()
				for {
					select {
					case <-time.After(15 * time.Second):
					case <-ctx.Done():
						return
					}
					if _, err := io.WriteString(pw, ": hb\n"); err != nil {
						return
					}
				}
			}()
			return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
		})
		done := rig.runLoop(ctx)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if conns.Load() != 1 {
			t.Fatalf("connections = %d in ten minutes of comment keep-alives, want 1", conns.Load())
		}
		if log := rig.log(); strings.Contains(log, "warn") {
			t.Fatalf("a healthy quiet stream logged a warning:\n%s", log)
		}
		if drained(rig.d.wakeCh)+drained(rig.d.fleetIndexCh) != 0 {
			t.Fatal("comment keep-alives woke the daemon")
		}
		cancel()
		<-done
	})
}

func TestStreamDropsAConnectionThatSendsNothingAtAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var conns atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			conns.Add(1)
			return sse(ctx, ""), nil
		})
		done := rig.runLoop(ctx)
		time.Sleep(streamLivenessWindow - time.Second)
		synctest.Wait()
		if conns.Load() != 1 {
			t.Fatalf("connections = %d inside the window, want 1", conns.Load())
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if conns.Load() != 2 {
			t.Fatalf("connections = %d after the window of silence, want a reconnect", conns.Load())
		}
		cancel()
		<-done
	})
}

func TestStreamNeverFollowsARedirectOrResendsACredential(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusTemporaryRedirect, http.StatusFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
					if r.URL.Port() != "18080" {
						t.Errorf("a request reached the redirect target %s with Authorization %q", r.URL, r.Header.Get("Authorization"))
						return status(http.StatusNotFound), nil
					}
					resp := status(code)
					resp.Header.Set("Location", "http://127.0.0.1:18999"+r.URL.Path) // same host, another port
					return resp, nil
				})
				rig.loopReturns(t)
				auths, urls := rig.requests()
				if len(auths) != 1 || len(urls) != 1 {
					t.Fatalf("requests = %q; a redirect must end the stream after one request, with no fallback credential tried", urls)
				}
				if st, ok := rig.state(); !ok || st.Outcome != cockpit.StreamNotServed {
					t.Fatalf("state = %+v, %v; want not_served", st, ok)
				}
				rig.assertNoSecrets()
			})
		})
	}
}

func TestStreamLastCredentialRefusedEndsStreamingForTheRun(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
					return status(code), nil
				})
				rig.loopReturns(t)
				auths, _ := rig.requests()
				if len(auths) != 1 {
					t.Fatalf("requests = %q, want exactly one", auths)
				}
				if st, ok := rig.state(); !ok || st.Outcome != cockpit.StreamRefusedAuth || st.Credential != cockpit.StreamCredentialMachine {
					t.Fatalf("state = %+v, %v; want refused_auth on the machine credential", st, ok)
				}
			})
		})
	}
}

func TestStreamLogsNeverCarryTheStreamURLQueryOrUserinfo(t *testing.T) {
	t.Run("connect error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			rig := newStreamRig(t, rigOpts{machine: testMachineTok, mutate: func(c *cockpit.Config) {
				c.StreamURL = "http://127.0.0.1:18080/v1/fleet-events/stream?token=QUERYSECRET-4"
			}}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
				return nil, errors.New("dial refused")
			})
			done := rig.runLoop(ctx)
			time.Sleep(3 * time.Second)
			synctest.Wait()
			cancel()
			<-done
			log := rig.log()
			if !strings.Contains(log, "connect failed") || !strings.Contains(log, "dial refused") {
				t.Fatalf("the connect failure was not logged:\n%s", log)
			}
			rig.assertNoSecrets("QUERYSECRET-4")
		})
	})
	t.Run("invalid url", func(t *testing.T) {
		rig := newStreamRig(t, rigOpts{machine: testMachineTok, mutate: func(c *cockpit.Config) {
			c.StreamURL = "http://127.0.0.1:18080/%zz?token=QUERYSECRET-5"
		}}, nil)
		rig.d.runStreamLoop(context.Background())
		if log := rig.log(); !strings.Contains(log, "invalid stream url") {
			t.Fatalf("log = %q, want the invalid-url line", log)
		}
		rig.assertNoSecrets("QUERYSECRET-5")
	})
}

func TestStreamFramingReachesTheDaemon(t *testing.T) {
	d := newStreamRig(t, rigOpts{machine: testMachineTok}, nil).d
	t.Run("a leading byte-order mark does not hide the first field", func(t *testing.T) {
		feed(t, d, "\xEF\xBB\xBFevent: relay\ndata: {}\n\n")
		if drained(d.wakeCh) != 1 {
			t.Fatal("an event after a byte-order mark was not seen")
		}
	})
	t.Run("a mark later in the stream is not stripped", func(t *testing.T) {
		feed(t, d, "event: ping\ndata: {}\n\n\xEF\xBB\xBFevent: relay\ndata: {}\n\n")
		if drained(d.wakeCh) != 0 {
			t.Fatal("a byte-order mark inside the stream was treated as part of the framing")
		}
	})
}

func TestStreamResumeCursorIsResetByAnEmptyID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var conns atomic.Int32
		var second string
		rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			if conns.Add(1) == 1 {
				return sseThenEOF("id: 41\nevent: bus\ndata: {}\n\nid:\nevent: bus\ndata: {}\n\n"), nil
			}
			second = r.Header.Get("Last-Event-ID")
			return status(http.StatusNotFound), nil
		})
		rig.loopReturns(t)
		if second != "" {
			t.Fatalf("reconnect Last-Event-ID = %q; the server reset the cursor with an empty id", second)
		}
	})
}

func TestFleetIndexWakerFloorTrailingAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var w spacedWaker
		t0 := time.Now()
		if !w.wake(t0) {
			t.Fatal("the first wake must refresh at once")
		}
		if w.wake(t0.Add(time.Millisecond)) {
			t.Fatal("a wake inside the floor refreshed")
		}
		if w.C() == nil {
			t.Fatal("no trailing refresh was armed")
		}
		if w.wake(t0.Add(2 * time.Millisecond)) {
			t.Fatal("a second wake inside the floor refreshed or re-armed")
		}
		time.Sleep(wakeFloor)
		select {
		case <-w.C():
			w.fired(time.Now())
		default:
			t.Fatal("the trailing refresh did not fire at the end of the floor")
		}
		if w.C() != nil {
			t.Fatal("the timer is still armed after it fired")
		}
		// Shutdown: an armed timer is stopped, and the waker is usable and idle again.
		w.wake(time.Now())
		w.stop()
		if w.C() != nil {
			t.Fatal("stop left the trailing timer armed")
		}
		time.Sleep(10 * wakeFloor)
		if !w.wake(time.Now()) {
			t.Fatal("after stop, a wake past the floor must refresh at once (a stopped timer is not pending)")
		}
	})
}

// ---------------------------------------------------------------------------
// relay wakes share the waker: a floor, one trailing tick

func TestRunASingleRelayWakeTicksAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startRun(t, runOpts{})
		if f.claims.Load() != 1 {
			t.Fatalf("claims after start = %d, want the initial tick's 1", f.claims.Load())
		}
		f.sendType(t, "relay", 1)
		synctest.Wait()
		if f.claims.Load() != 2 {
			t.Fatalf("claims = %d; a single relay wake must tick at once", f.claims.Load())
		}
		f.stop(t)
	})
}

func TestRunARelayBurstTicksOnceAtOnceAndOnceTrailing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startRun(t, runOpts{holdSecondClaim: true})
		f.sendType(t, "relay", 1) // the first wake-driven tick starts and blocks in the server
		<-f.firstInClaim
		go func() { f.sendType(t, "relay", 1000) }() // the burst arrives while it runs
		synctest.Wait()
		close(f.holdClaim)
		synctest.Wait()
		if got := f.claims.Load(); got != 2 {
			t.Fatalf("claims after the burst = %d, want the initial tick and the first wake's tick only", got)
		}
		time.Sleep(wakeFloor - time.Millisecond)
		synctest.Wait()
		if got := f.claims.Load(); got != 2 {
			t.Fatalf("a second wake-driven tick ran %v into the floor", wakeFloor-time.Millisecond)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if got := f.claims.Load(); got != 3 {
			t.Fatalf("claims = %d at the end of the floor, want the one trailing tick (3)", got)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := f.claims.Load(); got != 3 {
			t.Fatalf("claims = %d; the trailing tick must be the only one for the burst", got)
		}
		if got := f.indexGets.Load(); got != 1 {
			t.Fatalf("index gets = %d; relay wakes must not force fleet-index refreshes", got)
		}
		ts := f.claimsAt()
		if gap := ts[2].Sub(ts[1]); gap < wakeFloor {
			t.Fatalf("wake-driven ticks %v apart, want at least %v", gap, wakeFloor)
		}
		f.stop(t)
	})
}

func TestRunPollTimerKeepsTickingAroundRelayBursts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startRun(t, runOpts{pollSeconds: 2})
		f.sendType(t, "relay", 1000) // one tick at once, one trailing tick a second later
		synctest.Wait()
		time.Sleep(wakeFloor + time.Millisecond)
		synctest.Wait()
		if got := f.claims.Load(); got != 3 {
			t.Fatalf("claims = %d after the burst, want initial + immediate + trailing = 3", got)
		}
		before := f.claims.Load()
		time.Sleep(10 * time.Second) // no events: only the poll timer runs
		synctest.Wait()
		if got := f.claims.Load() - before; got != 5 {
			t.Fatalf("%d poll ticks in 10s at a 2s interval, want 5", got)
		}
		f.stop(t)
	})
}

// ---------------------------------------------------------------------------
// backoff restarts only after a connection that lived for the liveness window

func TestStreamBackoffContinuesUnlessTheConnectionLivedForTheWindow(t *testing.T) {
	errReset := errors.New("connection reset by peer")
	shortLine := ": hi\n"
	for _, tc := range []struct {
		name string
		body func() *http.Response
	}{
		{"a line, then a reset", func() *http.Response {
			pr, pw := io.Pipe()
			go func() { _, _ = io.WriteString(pw, shortLine); _ = pw.CloseWithError(errReset) }()
			return &http.Response{StatusCode: http.StatusOK, Body: pr}
		}},
		{"a line, then an oversized line", func() *http.Response {
			return sseThenEOF(shortLine + strings.Repeat("a", 2<<20) + "\n")
		}},
		{"accepts and closes", func() *http.Response { return sseThenEOF("") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				var (
					mu    sync.Mutex
					times []time.Time
				)
				rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
					mu.Lock()
					times = append(times, time.Now())
					mu.Unlock()
					return tc.body(), nil
				})
				done := rig.runLoop(ctx)
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				cancel()
				<-done
				mu.Lock()
				defer mu.Unlock()
				if len(times) > 30 {
					t.Fatalf("%d connections in ten minutes, want at most 30", len(times))
				}
				if n := strings.Count(rig.log(), "warn"); n > 30 {
					t.Fatalf("%d warning lines in ten minutes, want at most 30", n)
				}
				want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}
				for i, w := range want {
					if i+1 >= len(times) || times[i+1].Sub(times[i]) != w {
						t.Fatalf("reconnect gaps wrong at step %d, want %v", i, want)
					}
				}
			})
		})
	}

	t.Run("a connection that lived past the window starts the backoff over", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var (
				mu      sync.Mutex
				times   []time.Time
				longEnd time.Time
			)
			rig := newStreamRig(t, rigOpts{machine: testMachineTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
				mu.Lock()
				times = append(times, time.Now())
				n := len(times)
				mu.Unlock()
				if n != 3 {
					return sseThenEOF(""), nil // two quick failures grow the backoff to 4s
				}
				pr, pw := io.Pipe()
				go func() {
					defer func() { _ = pw.Close() }()
					for i := 0; i < 5; i++ { // lines keep it live for 60s, longer than the 50s window
						_, _ = io.WriteString(pw, ": hb\n")
						select {
						case <-time.After(12 * time.Second):
						case <-ctx.Done():
							return
						}
					}
					mu.Lock()
					longEnd = time.Now()
					mu.Unlock()
				}()
				return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
			})
			done := rig.runLoop(ctx)
			time.Sleep(3 * time.Minute)
			synctest.Wait()
			cancel()
			<-done
			mu.Lock()
			defer mu.Unlock()
			if len(times) < 6 {
				t.Fatalf("only %d connections", len(times))
			}
			if gap := times[3].Sub(longEnd); gap != time.Second {
				t.Fatalf("reconnect %v after a connection that lived %v, want the first backoff step (1s)", gap, longEnd.Sub(times[2]))
			}
			if gap := times[4].Sub(times[3]); gap != 2*time.Second {
				t.Fatalf("next gap = %v, want 2s (the sequence continues from the reset)", gap)
			}
		})
	})
}
