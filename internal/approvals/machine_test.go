package approvals

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var allStates = []string{"", StatePending, StateApproved, StateDenied, StateApplied, StateConsumed, StateExpired, StateRejected}

// The table of moves is exactly the one of the state machine: nothing returns to pending, nothing leaves a final
// state, and approved is reached only from pending.
func TestMoveTableIsTheStateMachine(t *testing.T) {
	want := map[string][]string{
		"":            {StatePending, StateDenied},
		StatePending:  {StateApproved, StateDenied, StateExpired, StateRejected},
		StateApproved: {StateApplied, StateRejected},
		StateApplied:  {StateConsumed, StateExpired},
	}
	for _, from := range allStates {
		for _, to := range allStates {
			allowed := false
			for _, w := range want[from] {
				allowed = allowed || w == to
			}
			if got := MoveAllowed(from, to); got != allowed {
				t.Errorf("MoveAllowed(%q, %q) = %v, want %v", from, to, got, allowed)
			}
		}
	}
}

// recordFixture writes a pending record through Transition.
func recordFixture(t *testing.T, dir string) Record {
	t.Helper()
	r := newRequestFor(t, armedInput())
	rec, err := Transition(dir, r.RequestID, "", StatePending, testNow, func(x *Request) error { *x = r; return nil })
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func newRequestFor(t *testing.T, in Input) Request {
	t.Helper()
	covers := []Covered{{RuleID: in.Findings[0].RuleID, ActionKey: in.Findings[0].ActionKey, ActionDigest: strings.Repeat("a", 64)}}
	r, err := newRequest(in, covers, DefaultRequestTTL)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTransitionMovesOnceAndRefusesTheRest(t *testing.T) {
	dir := t.TempDir()
	rec := recordFixture(t, dir)
	id := rec.RequestID
	if rec.State != StatePending {
		t.Fatalf("state %q", rec.State)
	}
	if _, err := Transition(dir, id, "", StatePending, testNow, func(x *Request) error { *x = rec.Request; return nil }); !errors.Is(err, ErrMoved) {
		t.Fatalf("a second create: %v", err)
	}
	if _, err := Transition(dir, id, StatePending, StateConsumed, testNow, nil); !errors.Is(err, ErrMoveRefused) {
		t.Fatalf("pending to consumed: %v", err)
	}
	if _, err := Transition(dir, id, StateApproved, StateApplied, testNow, nil); !errors.Is(err, ErrMoved) {
		t.Fatalf("from a state it is not in: %v", err)
	}
	// A grant at or after the expiry is refused by the machine's clock.
	if _, err := Transition(dir, id, StatePending, StateApproved, rec.Expiry(), nil); !errors.Is(err, ErrMoveExpired) {
		t.Fatalf("approved at the expiry: %v", err)
	}
	if _, err := Transition(dir, id, StatePending, StateApproved, testNow, nil); err != nil {
		t.Fatal(err)
	}
	tokenEnd := testNow.Add(30 * time.Second)
	if _, err := Transition(dir, id, StateApproved, StateApplied, testNow, func(x *Request) error {
		x.TokenExpiresAt = tokenEnd.Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Transition(dir, id, StateApplied, StateConsumed, tokenEnd, nil); !errors.Is(err, ErrMoveExpired) {
		t.Fatalf("consumed at the token's expiry: %v", err)
	}
	// Bookkeeping keeps only Reported and UploadedAt.
	if _, err := Transition(dir, id, StateApplied, StateApplied, testNow, func(x *Request) error {
		x.Reported, x.UploadedAt, x.Command, x.Assertion = []string{StateApplied}, "2026-12-20T12:00:01Z", "rm -rf /", nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := LoadRequest(dir, id)
	if got.Command != rec.Command || len(got.Reported) != 1 || got.UploadedAt == "" {
		t.Fatalf("bookkeeping changed more than it may: %+v", got.Request)
	}
	if _, err := Transition(dir, id, StateApplied, StateConsumed, testNow, nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range allStates {
		if _, err := Transition(dir, id, StateConsumed, to, testNow, nil); err == nil && to != StateConsumed {
			t.Fatalf("consumed moved to %q", to)
		}
	}
}

// Many writers at once: each move happens exactly once.
func TestTransitionOneWinner(t *testing.T) {
	dir := t.TempDir()
	rec := recordFixture(t, dir)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Transition(dir, rec.RequestID, StatePending, StateDenied, testNow, nil); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d writers moved the record", wins.Load())
	}
}

// `opskit approvals deny` refuses only a request still waiting; a decided one is left as it is.
func TestDenyLocalOnlyWhileWaiting(t *testing.T) {
	dir := t.TempDir()
	rec := recordFixture(t, dir)
	if _, err := Transition(dir, rec.RequestID, StatePending, StateApproved, testNow, nil); err != nil {
		t.Fatal(err)
	}
	got, changed, err := DenyLocal(dir, rec.RequestID, testNow)
	if err != nil || changed || got.State != StateApproved {
		t.Fatalf("deny of an approved request: %v %v %+v", changed, err, got.Request)
	}
}

func TestStatusChain(t *testing.T) {
	for _, c := range []struct {
		r    Request
		want string
	}{
		{Request{State: StateApplied, UploadedAt: "x", TokenExpiresAt: "y"}, "applied"},
		{Request{State: StateConsumed, UploadedAt: "x", TokenExpiresAt: "y"}, "applied,consumed"},
		{Request{State: StateExpired, UploadedAt: "x", TokenExpiresAt: "y"}, "applied,expired"},
		{Request{State: StateExpired, UploadedAt: "x"}, "expired"},
		{Request{State: StateRejected, UploadedAt: "x", Check: CheckV3}, "rejected"},
		{Request{State: StateDenied, UploadedAt: "x", Source: "cli"}, "denied"},
		{Request{State: StateDenied, UploadedAt: "x", Source: "phone"}, ""},
		{Request{State: StateExpired, UploadedAt: "x", NoReport: true}, ""},
		{Request{State: StateDenied, Source: "cli"}, ""},
		{Request{State: StatePending, UploadedAt: "x"}, ""},
	} {
		if got := strings.Join(StatusChain(c.r), ","); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}

func TestStateOfMachine(t *testing.T) {
	armed := func(Trust, error) (State, string) { return StateArmed, "" }
	tr := Trust{Present: true}
	// No limits file while phone approval is on: nothing is offered, and the reason says how a person clears it.
	if st, why := StateOfMachine(t.TempDir(), tr, nil, testNow, armed); st != StatePresentInert || !strings.Contains(why, LimitsFileName+" is missing") || !strings.Contains(why, "opskit approvals trust") {
		t.Fatalf("no limits file: %s %s", st, why)
	}
	dir := armedDir(t)
	if st, why := StateOfMachine(dir, tr, nil, testNow, armed); st != StatePresentInert || !strings.Contains(why, "has not reached the Cockpit") {
		t.Fatalf("no report: %s %s", st, why)
	}
	write := func(ms MachineState) {
		if err := UpdateMachineState(dir, testNow, func(x *MachineState) { *x = ms }); err != nil {
			t.Fatal(err)
		}
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30})
	if st, _ := StateOfMachine(dir, tr, nil, testNow.Add(59*time.Second), armed); st != StateArmed {
		t.Fatalf("fresh: %s", st)
	}
	if st, why := StateOfMachine(dir, tr, nil, testNow.Add(61*time.Second), armed); st != StatePresentInert || !strings.Contains(why, "since") {
		t.Fatalf("stale: %s %s", st, why)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, VerifiedAt: testNow.Format(time.RFC3339)})
	if st, _ := StateOfMachine(dir, tr, nil, testNow, armed); st != StateLive {
		t.Fatalf("verified: %s", st)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, Inert: "the Cockpit dropped the hints"})
	if st, why := StateOfMachine(dir, tr, nil, testNow, armed); st != StatePresentInert || why != "the Cockpit dropped the hints" {
		t.Fatalf("inert: %s %s", st, why)
	}
	// The shipped state function never gets this far: the switch is off.
	if st, why := StateOfMachine(dir, Trust{Present: true, Enabled: true, Rules: []string{"git-force-push"}, Credentials: nil}, nil, testNow, nil); st != StatePresentInert || strings.Contains(why, "Cockpit") {
		t.Fatalf("shipped: %s %s", st, why)
	}
	if err := os.WriteFile(MachineStatePath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := StateOfMachine(dir, tr, nil, testNow, armed); st != StatePresentInert {
		t.Fatalf("a broken report: %s", st)
	}
}

// Ruling 9: the hook's read of the records is bounded, before any file is read.
func TestRecordsReadIsBounded(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(InboxDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range MaxRecordFiles + 1 {
		if err := os.WriteFile(filepath.Join(InboxDir(dir), fmt.Sprintf("%032x.json", i)), []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := listRecordsBounded(dir); !errors.Is(err, ErrTooManyRecords) {
		t.Fatalf("over the bound: %v", err)
	}
	in := armedInput()
	if out := Offer(dir, in); out.Offered || !strings.Contains(out.Reason, "approval files are waiting") {
		t.Fatalf("a flooded inbox: %+v", out)
	}
	// The daemon's sweep reads requests/ only, so a flooded inbox costs it nothing.
	if recs, err := ListRequests(dir); err != nil || len(recs) != 0 {
		t.Fatalf("requests: %v %v", recs, err)
	}
}

// Prune removes decided records older than an hour once the Cockpit heard of them, stale inbox files, and the
// token of a record no longer applied; it keeps everything else.
func TestPrune(t *testing.T) {
	dir, over := t.TempDir(), t.TempDir()
	old := recordFixture(t, dir)
	if _, err := Transition(dir, old.RequestID, StatePending, StateDenied, testNow, func(x *Request) error { x.Source = "phone"; return nil }); err != nil {
		t.Fatal(err)
	}
	waiting := recordFixture(t, dir)
	stale := filepath.Join(InboxDir(dir), strings.Repeat("9", 32)+".json")
	if err := os.MkdirAll(InboxDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := testNow.Add(2*time.Hour - 2*MaxRequestTTL)
	if err := os.Chtimes(stale, past, past); err != nil {
		t.Fatal(err)
	}
	if err := WriteRemoteToken(over, old.Request, testNow.Add(time.Minute), testNow); err != nil {
		t.Fatal(err)
	}
	n, err := Prune(dir, over, testNow.Add(2*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d (%v), want 2", n, err)
	}
	if _, err := LoadRequest(dir, old.RequestID); err == nil {
		t.Fatal("the old decided record is still there")
	}
	if _, err := LoadRequest(dir, waiting.RequestID); err != nil {
		t.Fatal("a record still in time was pruned")
	}
	if _, err := os.Stat(RemoteTokenPath(over, old.RequestID)); !os.IsNotExist(err) {
		t.Fatal("the token of a decided record is still there")
	}
}

// The hook reads a token's expiry itself: past the record's token expiry the record reads expired and the token
// allows nothing, before any daemon pass has ended it (N4, the token part).
func TestRemoteTokenExpiresInTheHook(t *testing.T) {
	dir, over := t.TempDir(), t.TempDir()
	rec := recordFixture(t, dir)
	exp := testNow.Add(2 * time.Minute)
	if _, err := Transition(dir, rec.RequestID, StatePending, StateApproved, testNow, nil); err != nil {
		t.Fatal(err)
	}
	applied, err := Transition(dir, rec.RequestID, StateApproved, StateApplied, testNow, func(x *Request) error {
		x.TokenExpiresAt = exp.UTC().Format(time.RFC3339)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteRemoteToken(over, applied.Request, exp, testNow); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(RemoteTokenPath(over, rec.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	c := RemoteChecker{DataDir: dir, MachineID: rec.MachineID, Call: applied.call()}
	const notUsable = "the request is not approved and unused"
	if _, err := c.Check(raw, nil, exp.Add(-time.Minute)); err == nil || strings.Contains(err.Error(), notUsable) {
		t.Fatalf("before the expiry the record must still read applied: %v", err)
	}
	if _, err := c.Check(raw, nil, exp); err == nil || !strings.Contains(err.Error(), notUsable) {
		t.Fatalf("at the token's expiry: %v", err)
	}
}

// EnsureRemoteToken writes a token only for an applied record within its token's expiry, and never for a record
// that is consumed, expired, rejected, denied, still pending or approved, or a test: a spent or expired approval
// can never get a token again. A token that matches the record is left as it is.
func TestEnsureRemoteTokenOnlyForAnAppliedRecordInTime(t *testing.T) {
	exp := testNow.Add(2 * time.Minute)
	applied := func(t *testing.T, dir string) Record {
		t.Helper()
		rec := recordFixture(t, dir)
		if _, err := Transition(dir, rec.RequestID, StatePending, StateApproved, testNow, nil); err != nil {
			t.Fatal(err)
		}
		out, err := Transition(dir, rec.RequestID, StateApproved, StateApplied, testNow, func(x *Request) error {
			x.TokenExpiresAt = exp.UTC().Format(time.RFC3339)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	t.Run("applied in time", func(t *testing.T) {
		dir, over := t.TempDir(), t.TempDir()
		rec := applied(t, dir)
		if wrote, err := EnsureRemoteToken(over, rec, testNow.Add(time.Minute)); err != nil || !wrote {
			t.Fatalf("wrote %v, %v", wrote, err)
		}
		before, _ := os.ReadFile(RemoteTokenPath(over, rec.RequestID))
		if wrote, err := EnsureRemoteToken(over, rec, testNow.Add(90*time.Second)); err != nil || wrote {
			t.Fatalf("a matching token was written again: %v, %v", wrote, err)
		}
		if after, _ := os.ReadFile(RemoteTokenPath(over, rec.RequestID)); string(after) != string(before) {
			t.Fatal("a matching token changed")
		}
	})
	for _, c := range []struct {
		name string
		make func(t *testing.T, dir string) (Record, time.Time)
	}{
		{"consumed", func(t *testing.T, dir string) (Record, time.Time) {
			rec := applied(t, dir)
			out, err := Transition(dir, rec.RequestID, StateApplied, StateConsumed, testNow, nil)
			if err != nil {
				t.Fatal(err)
			}
			return out, testNow.Add(time.Minute)
		}},
		{"expired after applied", func(t *testing.T, dir string) (Record, time.Time) {
			rec := applied(t, dir)
			out, err := Transition(dir, rec.RequestID, StateApplied, StateExpired, testNow, nil)
			if err != nil {
				t.Fatal(err)
			}
			return out, testNow.Add(time.Minute)
		}},
		{"applied past the token's expiry", func(t *testing.T, dir string) (Record, time.Time) {
			return applied(t, dir), exp
		}},
		{"rejected", func(t *testing.T, dir string) (Record, time.Time) {
			rec := recordFixture(t, dir)
			out, err := Transition(dir, rec.RequestID, StatePending, StateRejected, testNow, nil)
			if err != nil {
				t.Fatal(err)
			}
			return out, testNow.Add(time.Minute)
		}},
		{"denied", func(t *testing.T, dir string) (Record, time.Time) {
			rec := recordFixture(t, dir)
			out, err := Transition(dir, rec.RequestID, StatePending, StateDenied, testNow, nil)
			if err != nil {
				t.Fatal(err)
			}
			return out, testNow.Add(time.Minute)
		}},
		{"pending", func(t *testing.T, dir string) (Record, time.Time) {
			return recordFixture(t, dir), testNow.Add(time.Minute)
		}},
		{"approved", func(t *testing.T, dir string) (Record, time.Time) {
			rec := recordFixture(t, dir)
			out, err := Transition(dir, rec.RequestID, StatePending, StateApproved, testNow, nil)
			if err != nil {
				t.Fatal(err)
			}
			return out, testNow.Add(time.Minute)
		}},
		{"a test", func(t *testing.T, dir string) (Record, time.Time) {
			rec := applied(t, dir)
			rec.Test = true
			return rec, testNow.Add(time.Minute)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, over := t.TempDir(), t.TempDir()
			rec, at := c.make(t, dir)
			if wrote, err := EnsureRemoteToken(over, rec, at); wrote || err != nil {
				t.Fatalf("wrote %v, %v", wrote, err)
			}
			if _, err := os.Lstat(RemoteTokenPath(over, rec.RequestID)); !os.IsNotExist(err) {
				t.Fatalf("a token exists for a %s record (%v)", c.name, err)
			}
		})
	}
}
