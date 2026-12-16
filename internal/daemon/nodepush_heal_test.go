package daemon

import (
	"net/http"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// restart replaces the pusher with a fresh one over the same data directory, as
// a daemon restart does: it keeps nothing but what inventory-push.json holds.
func (f *pushFixture) restart() {
	f.t.Helper()
	f.p = newNodePusher(f.d)
	f.d.nodePush = f.p
}

func (f *pushFixture) wantState(outcome string, acked bool) cockpit.PushState {
	f.t.Helper()
	st, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL)
	if !ok || st.Outcome != outcome {
		f.t.Fatalf("push state = %+v ok=%v, want outcome %q\nlog:\n%s", st, ok, outcome, f.logText())
	}
	if _, has := st.AckAge(f.now); has != acked {
		f.t.Fatalf("push state %+v: acknowledgement present = %v, want %v", st, has, acked)
	}
	return st
}

// A daemon that restarts while Cockpit is down, holding an acknowledgement that
// is fresh for a document that has not changed, has no push due. Its failed
// handshake still records "unreachable"; the first retry after Cockpit is back
// must therefore push, so the record heals at the next backoff step and not at
// the next hourly heartbeat. Before the fix the retry reached the "nothing due"
// guard and returned, and the record stayed "unreachable" for up to an hour.
func TestNodePushOutageWithNothingDueHealsAtTheNextBackoffStep(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.wantPushes(1, "start")
	f.wantState(cockpit.PushAcknowledged, true)

	// Cockpit goes down; the daemon restarts 10 minutes into the outage.
	f.ns.set(func(ns *nodeServer) {
		ns.metaStatus, ns.pushStatus = http.StatusServiceUnavailable, http.StatusServiceUnavailable
	})
	f.restart()
	f.step(10 * time.Minute)
	f.wantState(cockpit.PushUnreachable, true)
	f.wantPushes(1, "the handshake failed, so nothing was posted")

	// The outage lasts a few backoff steps: requests follow the backoff, not the tick.
	for _, d := range []time.Duration{time.Second, 10 * time.Second, 20 * time.Second} { // 31s: first retry
		f.step(d)
	}
	_, metaAfterFirstRetry := f.ns.counts()
	f.step(time.Second)
	f.step(2 * time.Second)
	if _, m := f.ns.counts(); m != metaAfterFirstRetry {
		t.Fatalf("meta fetched %d times, want %d: a tick inside the backoff made a request", m, metaAfterFirstRetry)
	}
	f.wantState(cockpit.PushUnreachable, true)

	// Cockpit is back; the next retry step heals the record.
	f.ns.set(func(ns *nodeServer) { ns.metaStatus, ns.pushStatus = http.StatusOK, http.StatusOK })
	for i := 0; i < 8 && f.pushes() == 1; i++ {
		f.step(30 * time.Second)
	}
	f.wantPushes(2, "the retry after recovery re-acknowledges once")
	healedAt := f.now
	if time.Duration(healedAt.Sub(time.Date(2026, 12, 14, 9, 10, 0, 0, time.UTC))) > 5*time.Minute {
		t.Fatalf("healed %s after the outage began, want within the backoff", healedAt.Sub(time.Date(2026, 12, 14, 9, 10, 0, 0, time.UTC)))
	}
	st := f.wantState(cockpit.PushAcknowledged, true)
	if !st.AcknowledgedAt.Equal(healedAt) {
		t.Fatalf("acknowledged at %s, want %s", st.AcknowledgedAt, healedAt)
	}

	// No storm: the healthy path after the heal makes no further request.
	push, meta := f.ns.counts()
	for _, d := range []time.Duration{time.Second, time.Minute, 20 * time.Minute, 30 * time.Minute} {
		f.step(d)
	}
	if p, m := f.ns.counts(); p != push || m != meta {
		t.Fatalf("requests after the heal: push %d->%d meta %d->%d, want none inside the interval", push, p, meta, m)
	}
}

// The same repair after a restart that finds a failed attempt recorded over a
// fresh acknowledgement of the unchanged document: the failure the file holds is
// not silently skipped because the acknowledgement looks current.
func TestNodePushRestartAfterRecordedFailureReacknowledges(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.wantPushes(1, "start")

	if err := cockpit.WritePushAttempt(f.data, f.ns.srv.URL, cockpit.PushUnreachable, f.now.Add(time.Minute), cockpit.CredentialRefusal{}); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.step(2 * time.Minute)
	f.wantPushes(2, "a recorded failure is not skipped on start")
	f.wantState(cockpit.PushAcknowledged, true)

	// An acknowledged record is skipped on the next start, as before.
	f.restart()
	f.step(time.Minute)
	f.wantPushes(2, "an acknowledged, unchanged, fresh document is not pushed again")
}

// A failure of a push that was due (the document changed) is retried by the same
// rule: the document still differs from the acknowledged one, so the retry pushes.
func TestNodePushFailedDuePushHealsOnRetry(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusBadGateway })
	f.writeRepo("alpha")
	f.step(time.Minute)
	f.wantPushes(2, "the change attempt")
	f.wantState(cockpit.PushUnreachable, true)

	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusOK })
	f.step(time.Second)
	f.wantPushes(2, "inside the backoff")
	f.step(30 * time.Second)
	f.wantState(cockpit.PushAcknowledged, true)
}

// A long outage with nothing due makes requests only at backoff steps, none of
// them a push, and the other outcomes keep their own retry schedules.
func TestNodePushLongOutageWithNothingDueDoesNotStorm(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.ns.set(func(ns *nodeServer) { ns.metaStatus = http.StatusServiceUnavailable })
	f.restart()
	f.step(5 * time.Minute)
	_, before := f.ns.counts()
	for i := 0; i < 30*60; i++ { // 30 minutes, one tick a second
		f.step(time.Second)
	}
	push, meta := f.ns.counts()
	if push != 1 {
		t.Fatalf("%d pushes during an outage the handshake failed in, want only the first", push)
	}
	// 30s, 60s, 120s, 240s, 480s, then 600s steps: at most 9 within 30 minutes.
	if got := meta - before; got > 9 {
		t.Fatalf("%d handshake requests in 30 minutes of outage, want at most 9 backoff steps", got)
	}
	f.wantState(cockpit.PushUnreachable, true)
}
