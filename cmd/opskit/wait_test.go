package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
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
	if err := cockpit.WriteMetaCache(dataDir, wc.srv.URL, fullMetaWith(caps...), time.Now()); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok", "OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok"}
	return cockpit.NewClient(cockpit.Config{APIURL: wc.srv.URL, IngestURL: wc.srv.URL, DataDir: dataDir, TestMode: true,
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
// tight loop, and the wait ends at the caller's timeout, not before.
func TestWaitNeverSpinsAndEndsAtTheTimeout(t *testing.T) {
	dir := t.TempDir()
	wc := newWaitCockpit(t, answerJSON(`{}`))
	fastRounds(t, 250*time.Millisecond)
	start := time.Now()
	res, err := waitForSeat(context.Background(), dir, wc.client(t, dir, cockpitapi.CapabilityRooms), "poll-seat", 0, 1, nil, nil)
	took := time.Since(start)
	if err != nil || res.Woken || !res.TimedOut || res.Source != "cockpit" {
		t.Fatalf("wait = %+v, %v; want a timed-out Cockpit wait", res, err)
	}
	if took < 900*time.Millisecond || took > 3*time.Second {
		t.Errorf("a 1 s wait took %s", took)
	}
	if n := len(wc.calls()); n < 2 || n > 6 {
		t.Errorf("%d calls in a 1 s wait with 250 ms rounds; want about four, never a spin", n)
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
