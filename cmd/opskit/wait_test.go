package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// waitCockpit is a Cockpit's wait route: answer decides each reply from the call
// number (1-based); every call's timeout_seconds is recorded.
type waitCockpit struct {
	srv    *httptest.Server
	mu     sync.Mutex
	asked  []int
	answer func(n int, w http.ResponseWriter)
}

func newWaitCockpit(t *testing.T, answer func(n int, w http.ResponseWriter)) *waitCockpit {
	wc := &waitCockpit{answer: answer}
	wc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != cockpitapi.RouteRoomsWait {
			http.NotFound(w, r)
			return
		}
		var in cockpitapi.WaitRoomRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		wc.mu.Lock()
		wc.asked = append(wc.asked, in.TimeoutSeconds)
		n := len(wc.asked)
		wc.mu.Unlock()
		wc.answer(n, w)
	}))
	t.Cleanup(wc.srv.Close)
	return wc
}

func (wc *waitCockpit) calls() []int {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	return append([]int(nil), wc.asked...)
}

// client returns a client for the Cockpit with a cached handshake that advertises caps.
func (wc *waitCockpit) client(t *testing.T, dataDir string, caps ...string) *cockpit.Client {
	t.Helper()
	return wc.clientVia(t, dataDir, nil, caps...)
}

// clientVia is client whose calls go through rt (nil: the client's own HTTP client).
func (wc *waitCockpit) clientVia(t *testing.T, dataDir string, rt http.RoundTripper, caps ...string) *cockpit.Client {
	t.Helper()
	if err := cockpit.WriteMetaCache(dataDir, wc.srv.URL, fullMetaWith(caps...), time.Now()); err != nil {
		t.Fatal(err)
	}
	var hc *http.Client
	if rt != nil {
		hc = &http.Client{Transport: rt}
	}
	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok", "OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok"}
	return cockpit.NewClient(cockpit.Config{APIURL: wc.srv.URL, IngestURL: wc.srv.URL, DataDir: dataDir, TestMode: true, HTTPClient: hc,
		EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
}

func answerJSON(body string) func(int, http.ResponseWriter) {
	return func(_ int, w http.ResponseWriter) { _, _ = w.Write([]byte(body)) }
}

// runningDaemon records a running daemon in dataDir whose wake hub has woken the
// seat in room "daemon-room", and returns the transport to it and its call count.
func runningDaemon(t *testing.T, dataDir, seat string) (http.RoundTripper, *atomic.Int32) {
	t.Helper()
	tok, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{PID: os.Getpid(), Port: 9999, StartedAt: "2026-12-01T00:00:00Z",
		MachineID: "ws-example-01", BaseURL: "http://127.0.0.1:9999"})
	if err != nil {
		t.Fatal(err)
	}
	hub := daemon.NewWakeHub(tok, "ws-example-01")
	hub.NotifySeat(seat, "daemon-room", "mention")
	handler := hub.Handler("127.0.0.1:9999")
	var n atomic.Int32
	return cliRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		n.Add(1)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Result(), nil
	}), &n
}

func fastRounds(t *testing.T, d time.Duration) {
	old := waitMinRound
	waitMinRound = d
	t.Cleanup(func() { waitMinRound = old })
}

// ownWaitClock gives the wait a clock of its own (waitClock): it moves only by the pauses the wait asks for, and it
// starts an hour ahead of the wall clock, so no call's real deadline ends a call. It returns how far the clock has
// moved.
func ownWaitClock(t *testing.T) (moved func() time.Duration) {
	var mu sync.Mutex
	start := time.Now().Add(time.Hour)
	at := start
	waitClock.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return at
	}
	waitClock.after = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		at = at.Add(d)
		ch := make(chan time.Time, 1)
		ch <- at
		mu.Unlock()
		return ch
	}
	t.Cleanup(func() { waitClock.now, waitClock.after = time.Now, time.After })
	return func() time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return at.Sub(start)
	}
}

// hangGuard is how long a test in this package waits before it calls the code hung. It only catches a hang: no test
// asserts how fast the code is.
const hangGuard = time.Minute

// waitIn runs waitForSeat and returns what it answered. Its timer only catches a hang.
func waitIn(t *testing.T, what string, wait func() (waitOutcome, error)) (waitOutcome, error) {
	t.Helper()
	type answer struct {
		res waitOutcome
		err error
	}
	done := make(chan answer, 1)
	go func() {
		res, err := wait()
		done <- answer{res, err}
	}()
	select {
	case a := <-done:
		return a.res, a.err
	case <-time.After(hangGuard):
		t.Fatalf("the wait hung: %s", what)
		return waitOutcome{}, nil
	}
}

// The defect this fixes: with a daemon running, only the daemon was asked, and it
// is never told of a poll seat's turn. A Cockpit that offers rooms is asked first.
func TestWaitAsksTheCockpitFirstWhenItOffersRooms(t *testing.T) {
	dir := t.TempDir()
	rt, daemonCalls := runningDaemon(t, dir, "poll-seat")
	wc := newWaitCockpit(t, answerJSON(`{"waiting":["cockpit-room"]}`))
	res, err := waitForSeat(context.Background(), dir, wc.client(t, dir, cockpitapi.CapabilityRooms), "poll-seat", 0, 5, rt, nil)
	if err != nil || !res.Woken || res.Source != "cockpit" || len(res.Waiting) != 1 || res.Waiting[0] != "cockpit-room" {
		t.Fatalf("wait = %+v, %v; want woken by the Cockpit for cockpit-room", res, err)
	}
	if daemonCalls.Load() != 0 {
		t.Errorf("the daemon was asked %d time(s) although the Cockpit answered", daemonCalls.Load())
	}
}

// A Cockpit that has not said it serves rooms is not asked first: the daemon is.
func TestWaitAsksTheDaemonWhenTheCockpitDoesNotOfferRooms(t *testing.T) {
	dir := t.TempDir()
	rt, _ := runningDaemon(t, dir, "poll-seat")
	wc := newWaitCockpit(t, answerJSON(`{"waiting":["cockpit-room"]}`))
	res, err := waitForSeat(context.Background(), dir, wc.client(t, dir, cockpitapi.CapabilityBus), "poll-seat", 0, 5, rt, nil)
	if err != nil || res.Source != "daemon" || res.Room != "daemon-room" || len(wc.calls()) != 0 {
		t.Fatalf("wait = %+v, %v, Cockpit asked %d time(s); want the daemon's wake and no Cockpit wait", res, err, len(wc.calls()))
	}
}

// The server holds a call for at most RoomWaitMaxSeconds: the caller's longer
// timeout is several calls, each asking for what is left, capped.
func TestWaitKeepsTheCallersTimeoutAcrossHeldCalls(t *testing.T) {
	dir := t.TempDir()
	wc := newWaitCockpit(t, func(n int, w http.ResponseWriter) {
		if n < 3 {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_, _ = w.Write([]byte(`{"waiting":["r1"]}`))
	})
	fastRounds(t, 10*time.Millisecond)
	res, err := waitForSeat(context.Background(), dir, wc.client(t, dir, cockpitapi.CapabilityRooms), "poll-seat", 0, 40, nil, nil)
	if err != nil || !res.Woken || res.Source != "cockpit" {
		t.Fatalf("wait = %+v, %v", res, err)
	}
	got := wc.calls()
	if len(got) != 3 || got[0] != cockpitapi.RoomWaitMaxSeconds {
		t.Fatalf("timeout_seconds asked: %v; want three calls, the first capped at %d", got, cockpitapi.RoomWaitMaxSeconds)
	}
	for _, s := range got {
		if s < 1 || s > cockpitapi.RoomWaitMaxSeconds {
			t.Errorf("a call asked for %d s, outside 1..%d", s, cockpitapi.RoomWaitMaxSeconds)
		}
	}
}

// A server that answers at once with nothing (it does not hold) is not asked in a
// tight loop, and the wait ends at the caller's timeout, not before. The wait
// runs on a clock of its own (ownWaitClock), so the test reads the rounds and the
// end the code decides, not how long the machine took: with 300 ms rounds a call
// at 0, 300, 600 and 900 ms, the last pause cut to the 100 ms left, and the end at
// exactly 1 s.
func TestWaitNeverSpinsAndEndsAtTheTimeout(t *testing.T) {
	dir := t.TempDir()
	wc := newWaitCockpit(t, answerJSON(`{}`))
	fastRounds(t, 300*time.Millisecond)
	c := wc.client(t, dir, cockpitapi.CapabilityRooms)
	moved := ownWaitClock(t)
	res, err := waitIn(t, "a server that answers at once with nothing was asked past the caller's timeout", func() (waitOutcome, error) {
		return waitForSeat(context.Background(), dir, c, "poll-seat", 0, 1, nil, nil)
	})
	if err != nil || res.Woken || !res.TimedOut || res.Source != "cockpit" {
		t.Fatalf("wait = %+v, %v; want a timed-out Cockpit wait", res, err)
	}
	if got := moved(); got != time.Second {
		t.Errorf("a 1 s wait ended %s after it began, want 1s exactly", got)
	}
	if got := wc.calls(); len(got) != 4 {
		t.Errorf("timeout_seconds asked: %v; want four calls in a 1 s wait with 300 ms rounds, never a spin", got)
	}
}

// A Cockpit that does not answer: the daemon is asked for the time left, and
// stderr says so. With no daemon either, the error names both.
func TestWaitFallsBackToTheDaemonWhenTheCockpitDoesNotAnswer(t *testing.T) {
	dir := t.TempDir()
	rt, daemonCalls := runningDaemon(t, dir, "poll-seat")
	wc := newWaitCockpit(t, answerJSON(`{}`))
	c := wc.client(t, dir, cockpitapi.CapabilityRooms)
	wc.srv.Close()
	var note bytes.Buffer
	res, err := waitForSeat(context.Background(), dir, c, "poll-seat", 0, 2, rt, &note)
	if err != nil || res.Source != "daemon" || res.Room != "daemon-room" || daemonCalls.Load() == 0 {
		t.Fatalf("wait = %+v, %v; want the daemon's wake", res, err)
	}
	if !strings.Contains(note.String(), "the Cockpit did not answer") || !strings.Contains(note.String(), "asking the local daemon") {
		t.Errorf("stderr %q does not say the daemon answered in the Cockpit's place", note.String())
	}

	_ = daemon.RemoveDaemonState(dir)
	_, err = waitForSeat(context.Background(), dir, c, "poll-seat", 0, 1, nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "the Cockpit did not answer") || !strings.Contains(err.Error(), daemon.ErrDaemonNotRunning.Error()) {
		t.Fatalf("no Cockpit and no daemon: %v", err)
	}
}

// A refusal is an answer: it is reported, not hidden behind the daemon.
func TestWaitReportsACockpitRefusal(t *testing.T) {
	dir := t.TempDir()
	rt, daemonCalls := runningDaemon(t, dir, "poll-seat")
	wc := newWaitCockpit(t, func(_ int, w http.ResponseWriter) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"that seat belongs to another machine"}`))
	})
	_, err := waitForSeat(context.Background(), dir, wc.client(t, dir, cockpitapi.CapabilityRooms), "poll-seat", 0, 2, rt, nil)
	if err == nil || !strings.Contains(err.Error(), "another machine") || daemonCalls.Load() != 0 {
		t.Fatalf("wait = %v, daemon asked %d time(s); want the 403 reported", err, daemonCalls.Load())
	}
}

// A Cockpit that takes the connection and never answers: a 4 s wait still
// reaches the daemon within the 4 s, because the Cockpit's call is cut before
// the time kept for the daemon (1 s of 4). The test reads what the code decided,
// not how long the machine took, and what the code decides is a window, not a
// moment: a call asks for a hold in whole seconds (the time left before the
// daemon's second, less the half second of grace, rounded down) and is cut at
// that hold and its grace or at the daemon's second, whichever comes first.
// With T0 the wait's start and e the time the code takes before the call (it
// reads the cached handshake from disk), the hold is 2 s while e is under half a
// second and 1 s after, so the cut is at T0+e+2.5 s, then at the earlier of
// T0+e+1.5 s and T0+3 s: for every e under the 3 s before the daemon's second it
// lies from T0+2 s to T0+3 s. Without the daemon's second it would come later
// (T0+3.5 s with no delay), with two seconds earlier (T0+1.5 s). The call was
// ended by that deadline, the daemon was asked once for what was left (2 s at
// most, never less than nothing), and its wake ended the wait.
func TestWaitReachesTheDaemonWithinTheTimeoutWhenTheCockpitHangs(t *testing.T) {
	dir := t.TempDir()
	rt, daemonCalls := runningDaemon(t, dir, "poll-seat")
	var mu sync.Mutex
	var asked []string
	toDaemon := cliRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		asked = append(asked, req.URL.Query().Get("timeout"))
		mu.Unlock()
		return rt.RoundTrip(req)
	})
	hang := &deadlineTransport{}
	wc := newWaitCockpit(t, answerJSON(`{}`))
	c := wc.clientVia(t, dir, hang, cockpitapi.CapabilityRooms)
	var note bytes.Buffer
	before := time.Now()
	res, err := waitIn(t, "the Cockpit that never answers was waited for past the wait's deadline", func() (waitOutcome, error) {
		return waitForSeat(context.Background(), dir, c, "poll-seat", 0, 4, toDaemon, &note)
	})
	if err != nil || res.Source != "daemon" || res.Room != "daemon-room" || !res.Woken || res.TimedOut || daemonCalls.Load() == 0 {
		t.Fatalf("wait = %+v, %v; want the daemon's wake", res, err)
	}
	calls := hang.sentCalls()
	if len(calls) != 1 || !errors.Is(calls[0].ended, context.DeadlineExceeded) {
		t.Fatalf("Cockpit calls %+v; want one wait call, ended by its deadline", calls)
	}
	if c := calls[0]; c.deadline.Before(before.Add(2*time.Second)) || c.deadline.After(c.sent.Add(3*time.Second)) {
		t.Fatalf("the Cockpit's wait call was cut at %v, want 2 s to 3 s after the wait's start, inside the time the daemon's second leaves (between %v and %v)",
			c.deadline, before.Add(2*time.Second), c.sent.Add(3*time.Second))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 {
		t.Fatalf("the daemon was asked %d time(s), want once", len(asked))
	}
	if left, perr := strconv.ParseFloat(asked[0], 64); perr != nil || left < 0 || left > 2 {
		t.Errorf("the daemon was asked for %q s, want what was left of the wait after the Cockpit's call was cut: 0 to 2 s", asked[0])
	}
	if !strings.Contains(note.String(), "asking the local daemon") {
		t.Errorf("stderr %q does not say the daemon was asked", note.String())
	}
}

// A wait call asks for a hold that leaves half a second of grace (waitCallGrace)
// before the call is given up, so a server that answers at the very end of the
// hold it was asked for is still heard. A 10 s wait keeps 2 s for the daemon
// until the Cockpit has answered, so the first call must end by 8 s: it asks for
// 7 s (8 s less the grace, in whole seconds) and is given up at 7.5 s. Without
// the grace it would ask for the whole 8 s and be given up at the same moment
// the server may answer. The wait runs on a clock of its own (ownWaitClock), so
// the test reads the hold asked for and the deadline the call carried, both
// decided by the code, not how long the machine took.
func TestWaitCallLeavesTheGraceAfterTheHoldItAsksFor(t *testing.T) {
	dir := t.TempDir()
	wc := newWaitCockpit(t, answerJSON(`{"waiting":["r1"]}`))
	rec := &deadlineTransport{base: http.DefaultTransport}
	c := wc.clientVia(t, dir, rec, cockpitapi.CapabilityRooms)
	ownWaitClock(t)
	start := waitClock.now()
	res, err := waitIn(t, "a Cockpit that answers at once was waited for past its answer", func() (waitOutcome, error) {
		return waitForSeat(context.Background(), dir, c, "poll-seat", 0, 10, nil, nil)
	})
	if err != nil || !res.Woken || res.Source != "cockpit" {
		t.Fatalf("wait = %+v, %v; want woken by the Cockpit", res, err)
	}
	if got := wc.calls(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("timeout_seconds asked: %v; want one call that asks for 7 s, leaving the grace before the daemon's 2 s", got)
	}
	calls := rec.sentCalls()
	if len(calls) != 1 || calls[0].ended != nil {
		t.Fatalf("Cockpit calls %+v; want one wait call, answered", calls)
	}
	if want := start.Add(7*time.Second + 500*time.Millisecond); !calls[0].deadline.Equal(want) {
		t.Fatalf("the wait call was given up at %s after the wait's start, want 7.5s: the 7 s hold and its half second of grace",
			calls[0].deadline.Sub(start))
	}
}

// A 404 from the wait route means it is not served: the cached handshake is
// fetched again and the daemon is asked.
func TestWaitRefreshesTheHandshakeAndAsksTheDaemonOnNotFound(t *testing.T) {
	dir := t.TempDir()
	rt, daemonCalls := runningDaemon(t, dir, "poll-seat")
	var metaCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == cockpitapi.RouteMeta {
			metaCalls.Add(1)
			_ = json.NewEncoder(w).Encode(fullMetaWith(cockpitapi.CapabilityBus))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	wc := &waitCockpit{srv: srv}
	c := wc.client(t, dir, cockpitapi.CapabilityRooms)
	res, err := waitForSeat(context.Background(), dir, c, "poll-seat", 0, 3, rt, &bytes.Buffer{})
	if err != nil || res.Source != "daemon" || daemonCalls.Load() == 0 {
		t.Fatalf("wait = %+v, %v; want the daemon's wake", res, err)
	}
	if metaCalls.Load() != 1 {
		t.Fatalf("the handshake was fetched %d time(s); want once after the 404", metaCalls.Load())
	}
	hs := cockpit.ReadMetaCache(dir, srv.URL)
	if !hs.Capable(cockpitapi.CapabilityBus) || hs.Capable(cockpitapi.CapabilityRooms) {
		t.Errorf("the cached handshake was not refreshed: %+v", hs)
	}
}

// Server text reaches the terminal only through redact: escape sequences, bidi
// controls and newlines in ids and in error texts are not printed raw.
func TestWaitFiltersServerTextOnTheTerminal(t *testing.T) {
	base := t.TempDir()
	cfg, data := base+"/cfg", base+"/data"
	for _, d := range []string{cfg, data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	body := `{"waiting":["r1\u001b[2J","\u202eevil\nline"]}`
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OPSKIT_CONFIG_DIR", cfg)
	t.Setenv("OPSKIT_DATA_DIR", data)
	t.Setenv("OPSKIT_COCKPIT_API_URL", srv.URL)
	t.Setenv("OPSKIT_COCKPIT_INGEST_URL", srv.URL)
	t.Setenv("OPSKIT_COCKPIT_READ_TOKEN", "read-tok")
	t.Setenv("OPSKIT_COCKPIT_INGEST_TOKEN", "machine-tok")
	t.Setenv("OPSKIT_TEST_MODE", "1")
	if err := cockpit.WriteMetaCache(data, srv.URL, fullMetaWith(cockpitapi.CapabilityRooms), time.Now()); err != nil {
		t.Fatal(err)
	}
	raw := func(s string) bool { return strings.ContainsAny(s, "\x1b\u202e") }

	var out, errw bytes.Buffer
	if code := runWait([]string{"--seat", "poll-seat", "--timeout", "1"}, &out, &errw); code != 0 {
		t.Fatalf("wait: exit %d\n%s", code, errw.String())
	}
	if raw(out.String()) || strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "r1") {
		t.Errorf("stdout is not one filtered line: %q", out.String())
	}

	status, body = http.StatusForbidden, `{"error":"no\u001b[31m seat\n\u202ehere"}`
	out.Reset()
	errw.Reset()
	if code := runWait([]string{"--seat", "poll-seat", "--timeout", "1"}, &out, &errw); code != 1 {
		t.Fatalf("refused wait: exit %d", code)
	}
	if raw(errw.String()) || strings.Count(errw.String(), "\n") != 1 || !strings.Contains(errw.String(), "seat") {
		t.Errorf("stderr carries the server's text raw: %q", errw.String())
	}
}

// Every answer of a wait ends in the NEXT line an agent acts on: a wake names the
// room to read (only a safe id: it came from a server), and no wake says to wait
// again and where the owner's answer to a request is, since a denial wakes nobody.
func TestWaitTellsTheAgentWhatToDoNext(t *testing.T) {
	for _, c := range []struct {
		name string
		res  waitOutcome
		next string
	}{
		{"cockpit wake", waitOutcome{Source: "cockpit", Woken: true, Seat: "s", Waiting: []string{"r1", "r2"}}, `NEXT: room_read(room="r1")`},
		{"daemon wake", waitOutcome{Source: "daemon", Woken: true, Seat: "s", Seq: 4, Room: "r3", Reason: "mention"}, `NEXT: room_read(room="r3")`},
		{"unsafe room id", waitOutcome{Source: "cockpit", Woken: true, Seat: "s", Waiting: []string{"../r"}}, ""},
		{"daemon wake with no room", waitOutcome{Source: "daemon", Woken: true, Seat: "s", Seq: 4}, ""},
		{"no wake", waitOutcome{Source: "cockpit", Seat: "s", TimedOut: true}, waitAgainLine},
	} {
		var out bytes.Buffer
		writeWaitText(&out, c.res)
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		switch {
		case c.next == "" && (len(lines) != 1 || strings.Contains(out.String(), "NEXT")):
			t.Errorf("%s: %q, want one line and no NEXT", c.name, out.String())
		case c.next != "" && (len(lines) != 2 || lines[1] != c.next):
			t.Errorf("%s: %q, want its second and last line %q", c.name, out.String(), c.next)
		}
	}
	if !strings.Contains(waitAgainLine, rooms.KeepSeat) {
		t.Errorf("the no-wake line must tell the seat to keep waiting: %q", waitAgainLine)
	}
	if !strings.Contains(waitAgainLine, `room_manage(action="list_requests")`) || strings.Contains(waitAgainLine, "\n") {
		t.Errorf("the no-wake line must name list_requests on one line: %q", waitAgainLine)
	}
}
