package approvals

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/shells"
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

// armedTrust is a trust file's reading that StateOf, the one state function, gives armed: on, the force-push rule
// listed and one usable passkey.
func armedTrust(t *testing.T) Trust {
	t.Helper()
	raw, err := json.Marshal(credentialFor(pk.New(cockpitapi.ApprovalAlgES256), "phone"))
	if err != nil {
		t.Fatal(err)
	}
	tr := Trust{Present: true, Version: 1, Enabled: true, Rules: []string{"git-force-push"}, Credentials: []json.RawMessage{raw},
		RequestTTL: DefaultRequestTTL, MaxPerHour: DefaultMaxPerHour}
	if st, why := StateOf(tr, nil); st != StateArmed {
		t.Fatalf("the armed trust is %s (%s)", st, why)
	}
	return tr
}

// The machine's state on top of an armed trust file: the limits file, the daemon's report and its age, the
// Cockpit's hints, a verified answer. Each row has its own reason, and live needs a verified answer in the report.
func TestStateOfMachine(t *testing.T) {
	tr := armedTrust(t)
	// No limits file while phone approval is on: nothing is offered, and the reason says how a person clears it.
	if st, why := StateOfMachine(t.TempDir(), tr, nil, "windows", testNow); st != StatePresentInert || !strings.Contains(why, LimitsFileName+" is missing") || !strings.Contains(why, "opskit approvals trust") {
		t.Fatalf("no limits file: %s %s", st, why)
	}
	dir := armedDir(t)
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StatePresentInert || !strings.Contains(why, "has not reached the Cockpit") {
		t.Fatalf("no report: %s %s", st, why)
	}
	write := func(ms MachineState) {
		if err := UpdateMachineState(dir, testNow, func(x *MachineState) { *x = ms }); err != nil {
			t.Fatal(err)
		}
	}
	write(MachineState{PollSeconds: 30})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StatePresentInert || !strings.Contains(why, "has not reached the Cockpit") {
		t.Fatalf("a report without a pull: %s %s", st, why)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow.Add(59*time.Second)); st != StateArmed || why != "" {
		t.Fatalf("fresh: %s (%s)", st, why)
	}
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow.Add(61*time.Second)); st != StatePresentInert || !strings.Contains(why, "since") {
		t.Fatalf("stale: %s %s", st, why)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, VerifiedAt: testNow.Add(-LiveWindow + time.Second).Format(time.RFC3339)})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StateLive || why != "" {
		t.Fatalf("verified: %s (%s)", st, why)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, VerifiedAt: testNow.Add(-LiveWindow - time.Second).Format(time.RFC3339)})
	if st, _ := StateOfMachine(dir, tr, nil, "windows", testNow); st != StateArmed {
		t.Fatalf("verified longer ago than the live window: %s", st)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, Inert: "the Cockpit dropped the hints"})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StatePresentInert || why != "the Cockpit dropped the hints" {
		t.Fatalf("inert: %s %s", st, why)
	}
	// A fresh report does not arm a trust file that StateOf does not arm: the trust file's reason stands.
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, VerifiedAt: testNow.Format(time.RFC3339)})
	noPhone := tr
	noPhone.Credentials = nil
	if st, why := StateOfMachine(dir, noPhone, nil, "windows", testNow); st != StatePresentInert || !strings.Contains(why, "no phone is enrolled") {
		t.Fatalf("no phone, a fresh report: %s %s", st, why)
	}
	noRule := tr
	noRule.Rules = nil
	if st, why := StateOfMachine(dir, noRule, nil, "windows", testNow); st != StatePresentInert || !strings.Contains(why, "no rule is listed") {
		t.Fatalf("no rule, a fresh report: %s %s", st, why)
	}
	// The host (review M1): on an OS where no harness's shell is measured nothing can ever be offered, so a machine
	// with every other part in place is present-inert there, with the shell line's own words; on Windows, where
	// Antigravity's run_command is measured, the same files are live. Every row runs on every runner.
	for _, c := range []struct {
		goos string
		want State
	}{{"linux", StatePresentInert}, {"darwin", StatePresentInert}, {"windows", StateLive}} {
		st, why := StateOfMachine(dir, tr, nil, c.goos, testNow)
		if st != c.want {
			t.Errorf("%s, every part in place: %s (%s), want %s", c.goos, st, why, c.want)
		}
		if c.want == StatePresentInert && (why != shells.PhoneApprovalShellLine(c.goos) || !strings.Contains(why, "no harness's shell is measured on "+c.goos)) {
			t.Errorf("%s: the reason %q is not the shell line", c.goos, why)
		}
	}
	// A report dated later than this machine's clock (review M4): a clock that stepped back, or a written file. It
	// keeps nothing armed, and a verified answer from the future never makes the state live.
	write(MachineState{PulledAt: testNow.Add(time.Hour).Format(time.RFC3339), PollSeconds: 30})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StatePresentInert || why != "the daemon's report is dated later than this machine's clock" {
		t.Errorf("a pull dated an hour ahead: %s (%s)", st, why)
	}
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 30, VerifiedAt: testNow.Add(365 * 24 * time.Hour).Format(time.RFC3339)})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StateArmed || why != "" {
		t.Errorf("an answer verified a year ahead: %s (%s), want armed", st, why)
	}
	// A poll interval longer than the daemon can be configured to is judged by the longest one it can.
	write(MachineState{PulledAt: testNow.Format(time.RFC3339), PollSeconds: 1 << 30})
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow.Add(2*MaxReportPollSeconds*time.Second+time.Second)); st != StatePresentInert || !strings.Contains(why, "since") {
		t.Errorf("a report naming a poll of 2^30 s, read just past twice the longest poll: %s (%s)", st, why)
	}
	if err := os.WriteFile(MachineStatePath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, why := StateOfMachine(dir, tr, nil, "windows", testNow); st != StatePresentInert || !strings.Contains(why, "cannot be read") {
		t.Fatalf("a broken report: %s %s", st, why)
	}
}

// MaxReportPollSeconds is the profile's own bound on daemon.poll_seconds, read from the schema that holds it.
func TestMaxReportPollSecondsIsTheProfileBound(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "profile.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Properties map[string]struct {
				Maximum int `json:"maximum"`
			} `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if got := schema.Properties["daemon"].Properties["poll_seconds"].Maximum; got != MaxReportPollSeconds {
		t.Fatalf("profile.schema.json daemon.poll_seconds maximum is %d, MaxReportPollSeconds is %d", got, MaxReportPollSeconds)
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

// Check compares the call's own digest with the record's, not only Lookup: a token read for one call never covers
// another call, whatever names the token file. Each changed part of the call is refused at that comparison.
func TestRemoteCheckComparesTheCallItself(t *testing.T) {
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
	const notTheCall = "the call is not the call approved"
	for name, change := range map[string]func(*CommandInput){
		"command": func(c *CommandInput) { c.Command += " --force" },
		"folder":  func(c *CommandInput) { c.Cwd += "/sub" },
		"session": func(c *CommandInput) { c.SessionID += "-other" },
		"harness": func(c *CommandInput) { c.Harness = "another" },
	} {
		call := applied.call()
		change(&call)
		c := RemoteChecker{DataDir: dir, MachineID: rec.MachineID, Call: call}
		if _, err := c.Check(raw, nil, testNow); err == nil || !strings.Contains(err.Error(), notTheCall) {
			t.Errorf("%s changed: %v, want %q", name, err, notTheCall)
		}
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
