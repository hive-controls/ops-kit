package daemon

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// fakeStarter is a T3 adapter that records the sessions it is asked to start.
type fakeStarter struct {
	mu        sync.Mutex
	available bool
	reqs      []harness.StartRequest
	block     chan struct{} // when set, a start waits for it to close
	err       error         // when set, every start fails with it
}

func (f *fakeStarter) Kind() string                                    { return "t3" }
func (f *fakeStarter) Available(context.Context) bool                  { return f.available }
func (f *fakeStarter) Wake(context.Context, harness.WakePayload) error { return nil }
func (f *fakeStarter) StartSession(ctx context.Context, req harness.StartRequest) (string, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	n, block := len(f.reqs), f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if f.err != nil {
		return "", f.err
	}
	return fmt.Sprintf("thr-%d", n), nil
}

func (f *fakeStarter) started() []harness.StartRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]harness.StartRequest(nil), f.reqs...)
}

// startsFixture is a daemon whose Cockpit hands out starts in its claim reply
// and records what relay/started is sent.
type startsFixture struct {
	t        *testing.T
	d        *Daemon
	data     string
	repo     string
	starter  *fakeStarter
	mu       sync.Mutex
	starts   []cockpitapi.RelayStart
	claims   []cockpitapi.RelayClaimRequest
	results  []cockpitapi.RelayStartResult
	answerOf func(n int) int // status of the n-th relay/started (from 1)
}

func newStartsFixture(t *testing.T, optIn bool, starter *fakeStarter) *startsFixture {
	t.Helper()
	tmp := t.TempDir()
	f := &startsFixture{t: t, data: filepath.Join(tmp, "data"), repo: filepath.Join(tmp, "repo"), starter: starter}
	for _, dir := range []string{f.data, f.repo, filepath.Join(tmp, "home"), filepath.Join(tmp, "cfg")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch req.URL.Path {
		case cockpitapi.RouteRoomsRelayClaim:
			var c cockpitapi.RelayClaimRequest
			_ = json.Unmarshal(body, &c)
			f.claims = append(f.claims, c)
			return jsonResponse(http.StatusOK, cockpitapi.RelayClaimResponse{Turns: []cockpitapi.RelayTurn{}, Starts: f.starts}), nil
		case cockpitapi.RouteRoomsRelayStarted:
			var r cockpitapi.RelayStartResult
			_ = json.Unmarshal(body, &r)
			f.results = append(f.results, r)
			status := http.StatusOK
			if f.answerOf != nil {
				status = f.answerOf(len(f.results))
			}
			return jsonResponse(status, map[string]any{}), nil
		}
		return jsonResponse(http.StatusOK, map[string]any{}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "", f.data)
	f.serve(cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsInvites)
	adapters := map[string]harness.WakeAdapter{}
	if starter != nil {
		adapters["t3"] = starter
	}
	d, err := New(Options{DataDir: f.data, HomeDir: filepath.Join(tmp, "home"), ConfigDir: filepath.Join(tmp, "cfg"), MachineID: "mac-test-1",
		Cockpit: cp, DisableWakeHub: true, Repos: map[string]string{"ops-kit": f.repo}, Adapters: adapters, StartSessions: optIn})
	if err != nil {
		t.Fatal(err)
	}
	f.d = d
	return f
}

// serve caches a handshake that advertises caps, as the daemon's prime does.
func (f *startsFixture) serve(caps ...string) {
	f.t.Helper()
	meta := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: cockpitapi.MetaModeFleet, Capabilities: caps}
	if err := cockpit.WriteMetaCache(f.data, "http://127.0.0.1:18080", &meta, time.Now()); err != nil {
		f.t.Fatal(err)
	}
}

// restart is a new daemon over the same data directory and Cockpit.
func (f *startsFixture) restart() {
	f.t.Helper()
	d, err := New(Options{DataDir: f.data, HomeDir: f.d.homeDir, ConfigDir: f.d.configDir, MachineID: "mac-test-1",
		Cockpit: f.d.cockpit, DisableWakeHub: true, Repos: map[string]string{"ops-kit": f.repo}, Adapters: f.d.adapters, StartSessions: true})
	if err != nil {
		f.t.Fatal(err)
	}
	f.d = d
}

func (f *startsFixture) handOut(starts ...cockpitapi.RelayStart) {
	f.mu.Lock()
	f.starts = starts
	f.mu.Unlock()
}

// tick is one claim and everything it started, finished.
func (f *startsFixture) tick() {
	f.t.Helper()
	var wg sync.WaitGroup
	if err := f.d.pollAndDispatch(context.Background(), make(chan struct{}, 2), &wg); err != nil {
		f.t.Fatal(err)
	}
	wg.Wait()
}

func (f *startsFixture) reported() []cockpitapi.RelayStartResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]cockpitapi.RelayStartResult(nil), f.results...)
}

func start(invite string) cockpitapi.RelayStart {
	return cockpitapi.RelayStart{Invite: invite, Room: "auth", Seat: "impl-" + invite, Code: "code-" + invite, Repo: "ops-kit", Provider: "codex", Model: "gpt-5"}
}

// The claim says start_sessions only when the profile opted in and T3 Code is
// on this machine; otherwise the field is left out, as a 1.6 daemon sends it.
func TestClaimSaysStartSessionsOnlyWhenThisMachineAllowsStarts(t *testing.T) {
	for _, c := range []struct {
		name    string
		optIn   bool
		starter *fakeStarter
		want    bool
	}{
		{"off by default", false, &fakeStarter{available: true}, false},
		{"opted in, no T3 adapter", true, nil, false},
		{"opted in, T3 not installed", true, &fakeStarter{available: false}, false},
		{"opted in with T3", true, &fakeStarter{available: true}, true},
		{"opted in with T3, Cockpit without rooms.invites", true, &fakeStarter{available: true}, false},
	} {
		f := newStartsFixture(t, c.optIn, c.starter)
		if strings.Contains(c.name, "without rooms.invites") {
			f.serve(cockpitapi.CapabilityRooms)
		}
		p, err := f.d.buildClaimPayload()
		if err != nil {
			t.Fatal(err)
		}
		if p.StartSessions != c.want || len(p.Repos) != 1 || p.Repos[0] != "ops-kit" {
			t.Errorf("%s: start_sessions=%v repos=%v, want %v and the daemon's own repos", c.name, p.StartSessions, p.Repos, c.want)
		}
	}
}

// A start runs once, in the repo's folder from this daemon's own map, with the
// start line as the message and "<room>: @<seat>" as the title, and its
// thread id is reported; handed out again, it is not run again.
func TestDaemonStartRunsOnceAndReportsItsThread(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true})
	f.handOut(start("i1"))
	f.tick()
	got := f.starter.started()
	want := harness.StartRequest{WorkingDir: f.repo, Repo: "ops-kit", Title: "auth: @impl-i1", Provider: "codex", Model: "gpt-5",
		Message: `Join room auth as @impl-i1: call room_manage(action="accept", code="code-i1") and follow its NEXT line.`}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("started %+v\nwant %+v", got, want)
	}
	if r := f.reported(); len(r) != 1 || r[0] != (cockpitapi.RelayStartResult{Invite: "i1", MachineID: "mac-test-1", OK: true, ThreadID: "thr-1"}) {
		t.Fatalf("reported %+v", r)
	}
	f.tick() // a claim whose answer was lost hands the same start out again
	if n := len(f.starter.started()); n != 1 {
		t.Fatalf("the same invite was started %d times", n)
	}
	if n := len(f.reported()); n != 1 {
		t.Fatalf("a reported result was sent again (%d reports)", n)
	}
}

// After a restart no invite is started again: one that had finished is skipped,
// and one cut off while starting is reported failed, never run again.
func TestDaemonStartIsNeverRunTwiceAcrossARestart(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true})
	f.handOut(start("i1"))
	f.tick()
	// A start that was running when the daemon stopped: it is in the ledger as
	// launched and not done.
	raw, _ := os.ReadFile(filepath.Join(f.data, StartsFilename))
	var recs []startRecord
	_ = json.Unmarshal(raw, &recs)
	recs = append(recs, startRecord{Invite: "i2", Room: "auth", Seat: "impl-i2", At: time.Now().UTC().Format(time.RFC3339), Launched: true})
	raw, _ = json.Marshal(recs)
	if err := os.WriteFile(filepath.Join(f.data, StartsFilename), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.handOut(start("i1"), start("i2"))
	f.tick()
	if n := len(f.starter.started()); n != 1 {
		t.Fatalf("after a restart %d sessions were started, want only the first run's one", n)
	}
	r := f.reported()
	if len(r) != 2 || r[1].Invite != "i2" || r[1].OK || r[1].Reason != restartedReason {
		t.Fatalf("reported %+v; want i2 failed because the daemon restarted", r)
	}
}

// A start this machine cannot run is reported failed with why, and nothing runs.
func TestDaemonStartRefusals(t *testing.T) {
	cases := []struct {
		name    string
		optIn   bool
		starter *fakeStarter
		st      cockpitapi.RelayStart
		want    string
	}{
		{"unknown repo", true, &fakeStarter{available: true}, cockpitapi.RelayStart{Invite: "i1", Room: "auth", Seat: "a", Code: "c", Repo: "elsewhere"}, "repo elsewhere is not a folder in this machine's cockpit.repos"},
		{"no T3", true, &fakeStarter{available: false}, start("i1"), "T3 Code is not installed"},
		{"not opted in", false, &fakeStarter{available: true}, start("i1"), "daemon.start_sessions is off"},
		{"provider alone", true, &fakeStarter{available: true}, cockpitapi.RelayStart{Invite: "i1", Room: "auth", Seat: "a", Code: "c", Repo: "ops-kit", Provider: "codex"}, rooms.ProviderModelRule},
		{"model alone", true, &fakeStarter{available: true}, cockpitapi.RelayStart{Invite: "i1", Room: "auth", Seat: "a", Code: "c", Repo: "ops-kit", Model: "gpt-5"}, rooms.ProviderModelRule},
		{"bad code", true, &fakeStarter{available: true}, cockpitapi.RelayStart{Invite: "i1", Room: "auth", Seat: "a", Code: `x" ; rm`, Repo: "ops-kit"}, "cannot be put in a start line"},
	}
	for _, c := range cases {
		f := newStartsFixture(t, c.optIn, c.starter)
		f.handOut(c.st)
		f.tick()
		if n := len(c.starter.started()); n != 0 {
			t.Errorf("%s: %d session(s) started", c.name, n)
		}
		r := f.reported()
		if len(r) != 1 || r[0].OK || !strings.Contains(r[0].Reason, c.want) {
			t.Errorf("%s: reported %+v, want failed with %q", c.name, r, c.want)
		}
	}
}

// At most MaxStartsPerHour sessions start in an hour; the next is reported
// failed with that reason.
func TestDaemonStartsAreCappedPerHour(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true})
	var starts []cockpitapi.RelayStart
	for i := 1; i <= MaxStartsPerHour+1; i++ {
		starts = append(starts, start(fmt.Sprintf("i%d", i)))
	}
	f.handOut(starts...)
	f.tick()
	if n := len(f.starter.started()); n != MaxStartsPerHour {
		t.Fatalf("%d sessions started, want %d", n, MaxStartsPerHour)
	}
	var refused []cockpitapi.RelayStartResult
	for _, r := range f.reported() {
		if !r.OK {
			refused = append(refused, r)
		}
	}
	if len(refused) != 1 || !strings.Contains(refused[0].Reason, "already started 10 sessions in the last hour") || len(refused[0].Reason) > maxStartReasonBytes {
		t.Fatalf("refused %+v", refused)
	}
}

// A result whose answer was lost (5xx) is sent again on the next tick; one the
// Cockpit refuses for good (404) is not.
func TestDaemonStartResultIsRetriedUntilTheCockpitHasIt(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true})
	f.answerOf = func(n int) int {
		if n == 1 {
			return http.StatusBadGateway
		}
		return http.StatusOK
	}
	f.handOut(start("i1"))
	f.tick()
	f.handOut()
	f.tick()
	f.tick()
	if r := f.reported(); len(r) != 2 || !r[1].OK || r[1].ThreadID != "thr-1" {
		t.Fatalf("reported %+v; want the result sent again once, then not", r)
	}

	g := newStartsFixture(t, true, &fakeStarter{available: true})
	g.answerOf = func(int) int { return http.StatusNotFound }
	g.handOut(start("i1"))
	g.tick()
	g.handOut()
	g.tick()
	if n := len(g.reported()); n != 1 {
		t.Fatalf("a result the Cockpit refused with 404 was sent %d times", n)
	}
}

// A start does not hold up the claim loop: the claim returns while the start
// is still running, and the start is not cut by the turn timeout.
func TestDaemonStartDoesNotBlockTheClaimLoop(t *testing.T) {
	st := &fakeStarter{available: true, block: make(chan struct{})}
	f := newStartsFixture(t, true, st)
	f.d.turnTimeout = 10 * time.Millisecond
	f.handOut(start("i1"))
	var wg sync.WaitGroup
	done := make(chan error, 1)
	go func() { done <- f.d.pollAndDispatch(context.Background(), make(chan struct{}, 2), &wg) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(hangGuard):
		t.Fatal("the claim loop hung: it waited for a start that does not end until the test lets it")
	}
	time.Sleep(50 * time.Millisecond) // longer than the turn timeout
	close(st.block)
	wg.Wait()
	if r := f.reported(); len(r) != 1 || !r[0].OK {
		t.Fatalf("reported %+v; want the start to finish after the turn timeout", r)
	}
}

// `opskit daemon status` says honestly whether this machine allows starts.
func TestStartSessionsLine(t *testing.T) {
	dir, data := t.TempDir(), t.TempDir()
	if got := StartSessionsLine(dir, data, true, true); !strings.HasPrefix(got, "Session starts: off") {
		t.Errorf("no profile: %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "profile.yaml"), []byte("version: 1\ndaemon:\n  start_sessions: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := StartSessionsLine(dir, data, false, true); !strings.HasPrefix(got, "Session starts: none") || !strings.Contains(got, "T3 Code is not installed") {
		t.Errorf("opted in, no T3: %q", got)
	}
	if got := StartSessionsLine(dir, data, true, false); !strings.HasPrefix(got, "Session starts: none") || !strings.Contains(got, "rooms.invites") {
		t.Errorf("opted in, Cockpit without rooms.invites: %q", got)
	}
	if got := StartSessionsLine(dir, data, true, true); !strings.HasPrefix(got, "Session starts: allowed") {
		t.Errorf("opted in with T3: %q", got)
	}
	if err := os.WriteFile(filepath.Join(data, StartsFilename), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := StartSessionsLine(dir, data, true, true); !strings.HasPrefix(got, "Session starts: none") || !strings.Contains(got, StartsFilename) {
		t.Errorf("an unreadable ledger: %q, want none, naming the file", got)
	}
}

// A start whose outcome is unknown (cut off, or an answer without a thread id)
// is reported failed with a reason that says a thread may exist, so no one
// starts a second session blindly.
func TestDaemonStartWithAnUnknownOutcomeSaysLookInT3(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true, err: fmt.Errorf("t3 start: %w: no id", harness.ErrStartUnknown)})
	f.handOut(start("i1"))
	f.tick()
	r := f.reported()
	if len(r) != 1 || r[0].OK || r[0].Reason != unknownReason || !strings.Contains(r[0].Reason, "look in T3") {
		t.Fatalf("reported %+v; want failed with %q", r, unknownReason)
	}
	if !strings.Contains(restartedReason, "look in T3") {
		t.Fatalf("a start cut off by a restart does not say to look in T3: %q", restartedReason)
	}
}

// A start that failed for a definite reason is reported with that reason, not
// as unknown: only an error StartSession marks unknown (it marks every context
// error so) says a thread may exist.
func TestDaemonStartWithADefiniteErrorKeepsItsReason(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true, err: errors.New("t3 start: parse .cmd launcher: missing invocation")})
	f.handOut(start("i1"))
	f.tick()
	r := f.reported()
	if len(r) != 1 || r[0].OK || !strings.Contains(r[0].Reason, "parse .cmd launcher") || strings.Contains(r[0].Reason, "look in T3") {
		t.Fatalf("reported %+v; want failed with the launcher's reason", r)
	}
}

// A ledger that cannot be read fails closed, as an unwritable one does: the
// claim allows no starts, a start handed out anyway is refused with a reason
// that leaves its line to be used by hand, and the file is not overwritten.
func TestDaemonStartsStopOnAnUnreadableLedger(t *testing.T) {
	f := newStartsFixture(t, true, &fakeStarter{available: true})
	path := filepath.Join(f.data, StartsFilename)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := f.d.buildClaimPayload(); err != nil || p.StartSessions {
		t.Fatalf("with an unreadable ledger the claim says start_sessions=%v (%v)", p.StartSessions, err)
	}
	f.handOut(start("i1"))
	f.tick()
	if n := len(f.starter.started()); n != 0 {
		t.Fatalf("%d session(s) started with an unreadable ledger", n)
	}
	if r := f.reported(); len(r) != 1 || r[0].OK || r[0].Reason != brokenReason {
		t.Fatalf("reported %+v; want failed with %q", r, brokenReason)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "{not json" {
		t.Fatalf("the unreadable ledger was overwritten: %q", raw)
	}
}

// An error text that holds the start line or its code is cleaned before it is
// logged or reported: the code goes only to the session it starts.
func TestDaemonStartErrorsHideTheStartLineAndCode(t *testing.T) {
	line := `Join room auth as @impl-i1: call room_manage(action="accept", code="code-i1") and follow its NEXT line.`
	f := newStartsFixture(t, true, &fakeStarter{available: true, err: errors.New("t3 start: exit status 1: bad input: " + line + " (code-i1)")})
	logPath := filepath.Join(t.TempDir(), "daemon.log")
	lg, err := NewRotatingLogger(logPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.d.logger = lg
	f.handOut(start("i1"))
	f.tick()
	_ = lg.Close()
	raw, _ := os.ReadFile(logPath)
	logged := string(raw)
	r := f.reported()
	if len(r) != 1 || r[0].OK || !strings.Contains(r[0].Reason, "bad input: <start line> (<code>)") {
		t.Fatalf("reported %+v; want the error with the line and code replaced", r)
	}
	if strings.Contains(logged, "code-i1") || !strings.Contains(logged, "<start line>") {
		t.Fatalf("the log holds the code:\n%s", logged)
	}
}
