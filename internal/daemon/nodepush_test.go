package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const (
	winRepoRoot  = `C:\Users\example\secret-work\alpha-repo`
	unixRepoRoot = "/home/example/secret-work/beta-repo"
	winOverlay   = `D:\private\example-overlay-path`
	unixOverlay  = "/home/example/private/overlay-path"
)

func leakFixtureInventory() NodeInventory {
	return NodeInventory{
		Version:       1,
		MachineID:     "ws-example-01",
		OpskitVersion: "v0.1.0",
		Commit:        "abc1234",
		OS:            "linux",
		Arch:          "amd64",
		CollectedAt:   "2026-12-14T09:00:00Z",
		UpdateCheck: &UpdateCheckState{
			Version:         7,
			CheckedAt:       "2026-12-14T08:00:00Z",
			CurrentVersion:  "v0.1.0",
			LatestVersion:   "v0.2.0",
			ReleaseURL:      "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
			UpdateAvailable: true,
		},
		Overlays: []OverlayInventory{
			{Name: "my-fleet", Path: winOverlay, Enabled: true, TrustedAdoptRules: true, Exists: true, HeadCommit: "1a2b3c4"},
			{Name: "other", Path: unixOverlay, Enabled: false},
		},
		Repos: []RepoInventory{
			{Root: winRepoRoot, Slug: "alpha-repo", Projection: "local", PublicRepo: true, Exists: true, UpdatedAt: "2026-12-14T07:00:00Z"},
			{Root: unixRepoRoot, Slug: "beta-repo", Exists: false},
		},
	}
}

var leakNeedles = []string{
	`C:\\Users\\example`, "C:/Users/example", "/home/example", `D:\\private`, "secret-work",
	"overlay-path", `"root"`, `"path"`,
}

// An errored or refused update check is not pushed at all (see
// TestPushedUpdateCheckIsOnlyASuccessfulResult), so no error text can leak.
func TestPushedInventoryDropsPathsAndFreeText(t *testing.T) {
	inv := leakFixtureInventory()

	// Negative control: the fixture really contains every needle in its local
	// (loopback) form, so a clean pushed form proves the converter removed them.
	local, _ := json.Marshal(inv)
	for _, n := range leakNeedles {
		if !bytes.Contains(local, []byte(n)) && n != "C:/Users/example" {
			t.Fatalf("fixture does not contain %q in the local form; the test would be vacuous", n)
		}
	}

	pushed, _ := inv.PushedInventory()
	body, err := json.Marshal(cockpitapi.NodePushRequest{Label: "studio", Inventory: pushed})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range leakNeedles {
		if bytes.Contains(body, []byte(n)) {
			t.Errorf("pushed body leaks %q:\n%s", n, body)
		}
	}
	if bytes.Contains(body, []byte(`"version":7`)) {
		t.Errorf("update check's local state-file version leaked:\n%s", body)
	}
	for _, keep := range []string{`"slug":"alpha-repo"`, `"slug":"beta-repo"`, `"name":"my-fleet"`, `"head_commit":"1a2b3c4"`, `"update_available":true`, `"trusted_adopt_rules":true`} {
		if !bytes.Contains(body, []byte(keep)) {
			t.Errorf("pushed body lost %s:\n%s", keep, body)
		}
	}
}

// TestPushedInventoryPinnedBody pins the exact wire JSON of one push.
func TestPushedInventoryPinnedBody(t *testing.T) {
	doc := &cockpitapi.DoctorSummary{
		SchemaVersion: 1, GeneratedAt: "2026-12-14T09:00:05Z",
		Summary: cockpitapi.DoctorCounts{Total: 2, Pass: 1, Warn: 1},
		Checks: []cockpitapi.DoctorCheck{
			{ID: "cockpit.handshake", Status: "pass", Mechanism: "live"},
			{ID: "daemon.service", Status: "warn", Mechanism: "armed"},
		},
	}
	pushed, _ := leakFixtureInventory().PushedInventory()
	got, _ := json.Marshal(cockpitapi.NodePushRequest{Label: "studio", Inventory: pushed, Doctor: doc})
	const want = `{"label":"studio","inventory":{"version":1,"machine_id":"ws-example-01","opskit_version":"v0.1.0","commit":"abc1234","os":"linux","arch":"amd64",` +
		`"update_check":{"checked_at":"2026-12-14T08:00:00Z","current_version":"v0.1.0","latest_version":"v0.2.0","release_url":"https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0","update_available":true},` +
		`"overlays":[{"name":"my-fleet","enabled":true,"trusted_adopt_rules":true,"exists":true,"head_commit":"1a2b3c4"},{"name":"other","enabled":false,"exists":false}],` +
		`"repos":[{"slug":"alpha-repo","projection":"local","public_repo":true,"exists":true,"updated_at":"2026-12-14T07:00:00Z"},{"slug":"beta-repo","exists":false}],` +
		`"collected_at":"2026-12-14T09:00:00Z"},` +
		`"doctor":{"schema_version":1,"generated_at":"2026-12-14T09:00:05Z","summary":{"total":2,"pass":1,"warn":1,"fail":0,"skip":0},` +
		`"checks":[{"id":"cockpit.handshake","status":"pass","mechanism":"live"},{"id":"daemon.service","status":"warn","mechanism":"armed"}]}}`
	if string(got) != want {
		t.Fatalf("push body drifted:\n got %s\nwant %s", got, want)
	}
}

func TestNodePushDigestIgnoresCollectionTimeOnly(t *testing.T) {
	basePushed, _ := leakFixtureInventory().PushedInventory()
	base := cockpitapi.NodePushRequest{Label: "a", Inventory: basePushed,
		Doctor: &cockpitapi.DoctorSummary{SchemaVersion: 1, GeneratedAt: "t1", Checks: []cockpitapi.DoctorCheck{{ID: "x", Status: "pass"}}}}
	later := base
	later.Inventory.CollectedAt = "2030-01-01T00:00:00Z"
	doc := *base.Doctor
	doc.GeneratedAt = "t2"
	later.Doctor = &doc
	if nodePushDigest(base) != nodePushDigest(later) {
		t.Fatal("digest changed with only collected_at / generated_at")
	}
	changed := base
	changed.Inventory.Repos = append([]cockpitapi.RepoInventory(nil), base.Inventory.Repos...)
	changed.Inventory.Repos[0].Exists = !changed.Inventory.Repos[0].Exists
	if nodePushDigest(base) == nodePushDigest(changed) {
		t.Fatal("digest ignored a real inventory change")
	}
	flip := base
	flip.Doctor = &cockpitapi.DoctorSummary{SchemaVersion: 1, GeneratedAt: "t1", Checks: []cockpitapi.DoctorCheck{{ID: "x", Status: "fail"}}}
	if nodePushDigest(base) == nodePushDigest(flip) {
		t.Fatal("digest ignored a doctor status change")
	}
}

// ---------------------------------------------------------------------------
// Trigger tests against an httptest Cockpit.

type nodeServer struct {
	srv        *httptest.Server
	release    chan struct{}
	mu         sync.Mutex
	pushes     []cockpitapi.NodePushRequest
	bodies     [][]byte
	pushHits   int
	metaHits   int
	pushStatus int
	metaStatus int
	meta       cockpitapi.Meta
	hangPush   bool
	retryAfter string
	delay      time.Duration // held before answering meta or a push
	lenient    bool          // answer other routes 404 instead of failing the test
}

func newNodeServer(t *testing.T) *nodeServer {
	t.Helper()
	ns := &nodeServer{
		release:    make(chan struct{}),
		pushStatus: http.StatusOK,
		metaStatus: http.StatusOK,
		meta:       cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityFleetNodes}},
	}
	ns.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns.mu.Lock()
		if d := ns.delay; d > 0 && (r.URL.Path == cockpitapi.RouteMeta || r.URL.Path == cockpitapi.RouteFleetNodes) {
			ns.mu.Unlock()
			time.Sleep(d)
			ns.mu.Lock()
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == cockpitapi.RouteMeta:
			ns.metaHits++
			status, meta := ns.metaStatus, ns.meta
			ns.mu.Unlock()
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			_ = json.NewEncoder(w).Encode(meta)
		case r.Method == http.MethodPost && r.URL.Path == cockpitapi.RouteFleetNodes:
			ns.pushHits++
			hang, status, retryAfter := ns.hangPush, ns.pushStatus, ns.retryAfter
			ns.mu.Unlock()
			if hang {
				select {
				case <-r.Context().Done():
				case <-ns.release:
				}
				return
			}
			var raw bytes.Buffer
			_, _ = raw.ReadFrom(r.Body)
			var req cockpitapi.NodePushRequest
			_ = json.Unmarshal(raw.Bytes(), &req)
			if status >= 200 && status < 300 {
				ns.mu.Lock()
				ns.pushes = append(ns.pushes, req)
				ns.bodies = append(ns.bodies, raw.Bytes())
				ns.mu.Unlock()
			}
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(status)
		default:
			lenient := ns.lenient
			ns.mu.Unlock()
			if !lenient {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(func() { close(ns.release); ns.srv.Close() })
	return ns
}

func (ns *nodeServer) counts() (push, meta int) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	return ns.pushHits, ns.metaHits
}

func (ns *nodeServer) set(f func(*nodeServer)) {
	ns.mu.Lock()
	f(ns)
	ns.mu.Unlock()
}

type pushFixture struct {
	t       *testing.T
	ns      *nodeServer
	d       *Daemon
	p       *nodePusher
	data    string
	cfg     string
	logPath string
	now     time.Time
	doctors int
}

func newPushFixture(t *testing.T, label string, mutate func(*cockpit.Config)) *pushFixture {
	t.Helper()
	f := &pushFixture{t: t, ns: newNodeServer(t), now: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}
	root := t.TempDir()
	f.data, f.cfg = filepath.Join(root, "data"), filepath.Join(root, "cfg")
	for _, d := range []string{f.data, f.cfg} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.writeProfile("")
	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1", "OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}
	cfg := cockpit.Config{
		APIURL: f.ns.srv.URL, IngestURL: f.ns.srv.URL, MachineID: "ws-example-01", Label: label, TestMode: true,
		EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	d, err := New(Options{
		DataDir: f.data, ConfigDir: f.cfg, HomeDir: root, MachineID: cfg.MachineID, Label: cfg.Label,
		BuildVersion: "v0.1.0", BuildCommit: "abc1234", Cockpit: cockpit.NewClient(cfg), UpdateCheckDisabled: true,
		DisableWakeHub: true, Now: func() time.Time { return f.now },
		DoctorSummary: func(context.Context) (cockpitapi.DoctorSummary, error) {
			f.doctors++
			return cockpitapi.DoctorSummary{SchemaVersion: 1, GeneratedAt: f.now.Format(time.RFC3339), Summary: cockpitapi.DoctorCounts{Total: 1, Pass: 1},
				Checks: []cockpitapi.DoctorCheck{{ID: "budget.rules", Status: "pass", Mechanism: "live"}}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.logPath = filepath.Join(root, "daemon.log")
	lg, err := NewRotatingLogger(f.logPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	d.logger = lg
	f.d, f.p = d, d.nodePush
	return f
}

func (f *pushFixture) writeProfile(extraOverlay string) {
	f.t.Helper()
	body := "version: 1\ncockpit:\n  machine_id: ws-example-01\n" + extraOverlay
	if err := os.WriteFile(filepath.Join(f.cfg, "profile.yaml"), []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pushFixture) writeRepo(slug string) {
	f.t.Helper()
	root := filepath.Join(f.t.TempDir(), slug)
	_ = os.MkdirAll(root, 0o755)
	if _, err := repos.Upsert(context.Background(), f.data, repos.Entry{Root: root, Slug: slug, Projection: "local", UpdatedAt: "2026-12-14T08:00:00Z"}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pushFixture) step(after time.Duration) {
	f.t.Helper()
	f.now = f.now.Add(after)
	f.p.stepSync(context.Background(), f.now)
}

func (f *pushFixture) pushes() int { p, _ := f.ns.counts(); return p }

func (f *pushFixture) logText() string {
	b, _ := os.ReadFile(f.logPath)
	return string(b)
}

// wantNoAckOutcome asserts the attempt was recorded with the given outcome class
// and that no acknowledgement exists.
func (f *pushFixture) wantNoAckOutcome(outcome string) {
	f.t.Helper()
	st, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL)
	if !ok || st.Outcome != outcome || st.LastAttemptAt.IsZero() {
		f.t.Fatalf("push state = %+v ok=%v, want outcome %q", st, ok, outcome)
	}
	if _, has := st.AckAge(f.now); has {
		f.t.Fatalf("a %s attempt recorded an acknowledgement: %+v", outcome, st)
	}
}

func (f *pushFixture) wantPushes(want int, why string) {
	f.t.Helper()
	if got := f.pushes(); got != want {
		f.t.Fatalf("%s: server saw %d pushes, want %d\nlog:\n%s", why, got, want, f.logText())
	}
}

func TestNodePushOnStartThenQuietThenHeartbeat(t *testing.T) {
	f := newPushFixture(t, "Studio Mac", nil)
	f.step(0)
	f.wantPushes(1, "start")
	if p, m := f.ns.counts(); m != 1 || p != 1 {
		t.Fatalf("meta=%d push=%d, want one handshake and one push", m, p)
	}
	req := f.ns.pushes[0]
	if req.Label != "Studio-Mac" || req.Inventory.MachineID != "ws-example-01" || req.Inventory.OpskitVersion != "v0.1.0" || req.Inventory.Commit != "abc1234" || req.Doctor == nil {
		t.Fatalf("first push = %+v", req)
	}
	st, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL)
	if !ok || st.Digest != nodePushDigest(req) || !st.AcknowledgedAt.Equal(f.now) {
		t.Fatalf("push state = %+v ok=%v", st, ok)
	}

	// Negative control for the heartbeat: nothing due inside the interval.
	for _, d := range []time.Duration{2 * time.Second, time.Minute, 30 * time.Minute, 28 * time.Minute} {
		f.step(d)
	}
	f.wantPushes(1, "unchanged, within the interval")

	f.step(3 * time.Minute) // now 61m after the ack
	f.wantPushes(2, "interval elapsed with no change")
	if f.doctors != 2 {
		t.Fatalf("doctor ran %d times, want 2 (start + interval)", f.doctors)
	}
}

func TestNodePushOnProfileOrReposChange(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.wantPushes(1, "start")
	f.step(5 * time.Second)
	f.wantPushes(1, "no change")

	overlay := filepath.Join(t.TempDir(), "ov")
	_ = os.MkdirAll(overlay, 0o755)
	f.writeProfile("overlays:\n  - name: my-fleet\n    path: " + filepath.ToSlash(overlay) + "\n    enabled: true\n")
	f.step(5 * time.Second)
	f.wantPushes(2, "profile.yaml changed")
	if ov := f.ns.pushes[1].Inventory.Overlays; len(ov) != 1 || ov[0].Name != "my-fleet" || !ov[0].Exists {
		t.Fatalf("overlay not in the changed push: %+v", ov)
	}
	f.step(5 * time.Second)
	f.wantPushes(2, "changed file already handled")

	f.writeRepo("alpha-repo")
	f.step(5 * time.Second)
	f.wantPushes(3, "repos.json changed")
	if r := f.ns.pushes[2].Inventory.Repos; len(r) != 1 || r[0].Slug != "alpha-repo" {
		t.Fatalf("repo not in the changed push: %+v", r)
	}
	if f.doctors != 1 {
		t.Fatalf("doctor ran %d times; it must not run on every change", f.doctors)
	}

	// A touch that does not change the document is collected but not pushed.
	f.writeProfile("overlays:\n  - name: my-fleet\n    path: " + filepath.ToSlash(overlay) + "\n    enabled: true\n# comment\n")
	f.step(5 * time.Second)
	f.wantPushes(3, "profile rewritten without a semantic change")
}

func TestNodePushNoLabelIsOmitted(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.wantPushes(1, "start")
	if bytes.Contains(f.ns.bodies[0], []byte(`"label"`)) {
		t.Fatalf("empty label must be omitted from the body: %s", f.ns.bodies[0])
	}
	// Negative control: a configured label does appear.
	g := newPushFixture(t, "studio", nil)
	g.step(0)
	if !bytes.Contains(g.ns.bodies[0], []byte(`"label":"studio"`)) {
		t.Fatalf("configured label missing: %s", g.ns.bodies[0])
	}
}

func TestNodePush5xxRecordsNoAckAndRetries(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusInternalServerError })
	f.step(0)
	f.wantPushes(1, "first attempt")
	f.wantNoAckOutcome(cockpit.PushUnreachable)
	f.step(2 * time.Second)
	f.step(10 * time.Second)
	f.wantPushes(1, "inside the backoff")

	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusOK })
	f.step(30 * time.Second)
	f.wantPushes(2, "after the backoff")
	if _, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL); !ok {
		t.Fatal("successful retry recorded no acknowledgement")
	}
	if _, m := f.ns.counts(); m != 2 {
		t.Fatalf("meta fetched %d times, want 2 (start + after the failed push re-establishes the connection)", m)
	}
}

// stepOrHang is step, failing the test instead of hanging it when the tick never returns: its timer only catches a
// hang.
func (f *pushFixture) stepOrHang(after time.Duration, what string) {
	f.t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f.step(after) }()
	select {
	case <-done:
	case <-time.After(hangGuard):
		f.t.Fatalf("%s hung: the tick never returned", what)
	}
}

// A Cockpit that never answers the push: the push runs under the client's push
// deadline, NodePushTimeout from the moment the push began, which ends it; the
// attempt is recorded without an acknowledgement and backed off, not retried on
// every tick. The test reads the deadline the code set, not how long the machine
// took. The held push never reaches the server, which counts only the later one.
func TestNodePushTimeoutRecordsNoAckAndDoesNotTightLoop(t *testing.T) {
	const pushTimeout = 100 * time.Millisecond
	var hung deadlineLog
	var hanging atomic.Bool
	hanging.Store(true)
	f := newPushFixture(t, "", func(c *cockpit.Config) {
		c.NodePushTimeout = pushTimeout
		c.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if hanging.Load() && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, cockpitapi.RouteFleetNodes) {
				return hung.hang(r)
			}
			return http.DefaultTransport.RoundTrip(r)
		})}
	})
	before := time.Now()
	f.stepOrHang(0, "a push to a Cockpit that never answers")
	hung.wantDeadline(t, "the hanging push", before, pushTimeout)
	f.wantNoAckOutcome(cockpit.PushUnreachable)
	f.step(2 * time.Second)
	if n := hung.count(); n != 1 {
		t.Fatalf("%d push attempts inside the backoff, want the first one only", n)
	}
	hanging.Store(false)
	f.step(time.Minute)
	f.wantPushes(1, "later trigger pushes again")
	if _, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL); !ok {
		t.Fatal("recovered push not acknowledged")
	}
}

func TestNodePush404IsToleratedAndLoggedOnce(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusNotFound; ns.metaStatus = http.StatusNotFound })
	f.step(0)
	f.wantPushes(1, "start against a legacy server")
	// Two more attempts: a detected change and the elapsed interval.
	f.writeRepo("alpha-repo")
	f.step(time.Second)
	f.step(2 * time.Hour)
	if got := f.pushes(); got < 3 {
		t.Fatalf("expected the change and the interval to retry, pushes=%d", got)
	}
	if n := strings.Count(f.logText(), "does not serve"); n != 1 {
		t.Fatalf("legacy push 404 logged %d times, want once per run:\n%s", n, f.logText())
	}
	if n := strings.Count(f.logText(), "legacy, unversioned"); n != 1 {
		t.Fatalf("legacy meta 404 logged %d times, want once per run", n)
	}
	if hs := cockpit.ReadMetaCache(f.data, f.ns.srv.URL); hs.Status != cockpit.HandshakeLegacy {
		t.Fatalf("meta cache = %s, want legacy", hs.Status)
	}
	f.wantNoAckOutcome(cockpit.PushNotServed)
}

func TestNodePushAuthFailuresAreNotRetriedEveryTick(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		f := newPushFixture(t, "", nil)
		f.ns.set(func(ns *nodeServer) { ns.pushStatus = status })
		f.step(0)
		first := f.pushes()
		if first < 1 {
			t.Fatalf("%d: no first attempt", status)
		}
		for i := 0; i < 20; i++ {
			f.step(2 * time.Second)
		}
		f.wantPushes(first, "auth failure, 40s of ticks")
		f.step(5 * time.Minute)
		if f.pushes() <= first {
			t.Fatalf("%d: never retried after the auth backoff", status)
		}
		if n := strings.Count(f.logText(), "rejected (credential)"); n != 1 {
			t.Fatalf("%d: rejection logged %d times, want 1:\n%s", status, n, f.logText())
		}
	}
}

func TestNodePushIncompatibleContractDoesNotPush(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) { ns.meta = cockpitapi.Meta{ContractVersion: "9.0", Mode: "fleet"} })
	f.step(0)
	f.step(time.Minute)
	f.wantPushes(0, "incompatible server")
	if hs := cockpit.ReadMetaCache(f.data, f.ns.srv.URL); hs.Status != cockpit.HandshakeIncompatible {
		t.Fatalf("meta cache = %s, want incompatible", hs.Status)
	}
	// Negative control: the same server with a compatible MAJOR is pushed to.
	g := newPushFixture(t, "", nil)
	g.ns.set(func(ns *nodeServer) { ns.meta = cockpitapi.Meta{ContractVersion: "1.0", Mode: "fleet"} })
	g.step(0)
	g.wantPushes(1, "compatible minor")
}

// A doctor run that never returns, and ignores its context: the run is given the
// doctor deadline, doctorTimeout from the moment the push began, and the push goes
// on without a summary once that deadline ends. The test reads the deadline the
// code set, not how long the machine took; its timers only catch a hang.
func TestNodePushDeadlines(t *testing.T) {
	f := newPushFixture(t, "", nil)
	const doctorTimeout = 50 * time.Millisecond
	f.p.doctorTimeout = doctorTimeout
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	var (
		called      = make(chan struct{})
		calledAt    time.Time
		deadline    time.Time
		hasDeadline bool
	)
	f.d.doctorSummary = func(ctx context.Context) (cockpitapi.DoctorSummary, error) {
		calledAt = time.Now()
		deadline, hasDeadline = ctx.Deadline()
		close(called)
		<-hang
		return cockpitapi.DoctorSummary{}, nil
	}
	before := time.Now()
	f.stepOrHang(0, "a push whose doctor run never returns")
	select {
	case <-called:
	case <-time.After(hangGuard):
		t.Fatal("the doctor run never started")
	}
	if !hasDeadline {
		t.Fatal("the doctor run was given no deadline")
	}
	// The deadline was set once the push began and before the run started: doctorTimeout after a moment in between.
	if lo, hi := before.Add(doctorTimeout), calledAt.Add(doctorTimeout); deadline.Before(lo) || deadline.After(hi) {
		t.Fatalf("the doctor run's deadline %v is not %s after the push began (between %v and %v)", deadline, doctorTimeout, lo, hi)
	}
	f.wantPushes(1, "push proceeds without a summary")
	if f.ns.pushes[0].Doctor != nil {
		t.Fatalf("a timed-out doctor run must be omitted, got %+v", f.ns.pushes[0].Doctor)
	}
	// Negative control: a prompt doctor run is included.
	g := newPushFixture(t, "", nil)
	g.step(0)
	if g.ns.pushes[0].Doctor == nil {
		t.Fatal("a prompt doctor summary was not sent")
	}
}

func TestNodePushStateFileCorruptTreatedAbsentAnd0600(t *testing.T) {
	f := newPushFixture(t, "", nil)
	path := filepath.Join(f.data, cockpit.PushStateFilename)
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.step(0)
	f.wantPushes(1, "corrupt state file")
	if _, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL); !ok {
		t.Fatal("corrupt file was not replaced by a valid acknowledgement")
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{cockpit.PushStateFilename, cockpit.MetaCacheFilename} {
			info, err := os.Stat(filepath.Join(f.data, name))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v mode=%v, want 0600", name, err, info)
			}
		}
	}
	// A daemon restart with an unchanged document inside the interval does not push again.
	again := newPushFixture(t, "", nil)
	again.d.dataDir = f.data
	again.d.cockpit = f.d.cockpit
	again.p.d = again.d
	again.now = f.now.Add(time.Minute)
	again.d.configDir = f.cfg
	again.p.stepSync(context.Background(), again.now)
	if p, _ := f.ns.counts(); p != 1 {
		t.Fatalf("restart re-pushed an acknowledged, unchanged document: %d pushes", p)
	}
}

type deadTransport struct{ calls int }

func (d *deadTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.calls++
	return nil, errors.New("network forbidden")
}

func TestNodePushNoCockpitDoesNothing(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	dt := &deadTransport{}
	unconfigured := cockpit.NewClient(cockpit.Config{HTTPClient: &http.Client{Transport: dt}})
	for name, cp := range map[string]*cockpit.Client{"nil client": nil, "unconfigured client": unconfigured} {
		d, err := New(Options{DataDir: data, ConfigDir: t.TempDir(), MachineID: "ws-example-01", Cockpit: cp, DisableWakeHub: true,
			DoctorSummary: func(context.Context) (cockpitapi.DoctorSummary, error) {
				t.Error("doctor summary ran without a Cockpit")
				return cockpitapi.DoctorSummary{}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		d.nodePush.tick(context.Background(), time.Now())
		d.nodePush.stepSync(context.Background(), time.Now())
		d.nodePush.wait()
		if dt.calls != 0 {
			t.Fatalf("%s: %d network attempts without a Cockpit", name, dt.calls)
		}
		if _, err := os.Stat(data); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: data dir created (stat err=%v)", name, err)
		}
	}
}

func TestNodePushWithoutMachineIDOrCredentialDoesNoNetworkPush(t *testing.T) {
	// No machine id.
	f := newPushFixture(t, "", func(c *cockpit.Config) { c.MachineID = "" })
	f.d.machineID = ""
	f.step(0)
	f.wantPushes(0, "no machine id")
	// No machine credential: only a read token resolves.
	g := newPushFixture(t, "", func(c *cockpit.Config) {
		c.EnvLookup = func(k string) (string, bool) { return "read-tok-1", k == "OPSKIT_COCKPIT_READ_TOKEN" }
	})
	g.step(0)
	g.wantPushes(0, "no machine credential")
}

// Under an owner a tick hands the push to a goroutine and returns while the push
// is in flight, and a tick while it is in flight starts no second one. The push is
// held, whatever its context says, until the test lets it go, so a tick that
// waited for it would never return: the timers only catch that hang.
func TestNodePushTickReturnsWithoutBlocking(t *testing.T) {
	gate := newGateTransport()
	var letGoOnce sync.Once
	letGo := func() { letGoOnce.Do(func() { close(gate.release) }) }
	f := newPushFixture(t, "", func(c *cockpit.Config) { c.HTTPClient = &http.Client{Transport: gate} })
	release := f.p.own() // a tick returns at once only under an owner
	defer release()
	defer letGo() // before release, which waits for the push
	ticked := make(chan struct{})
	go func() { f.p.tick(context.Background(), f.now); close(ticked) }()
	select {
	case <-ticked:
	case <-time.After(hangGuard):
		t.Fatal("the janitor tick hung on a push the Cockpit does not answer: under an owner it must hand the push to a goroutine")
	}
	select {
	case <-gate.started:
	case <-time.After(hangGuard):
		t.Fatal("the push the tick handed off never started")
	}
	// While the push is in flight another tick does not start a second one.
	f.p.tick(context.Background(), f.now.Add(time.Second))
	letGo()
	f.p.wait()
	if n := gate.pushes.Load(); n != 1 {
		t.Fatalf("%d pushes, want a single in-flight push", n)
	}
}

// ---------------------------------------------------------------------------
// Fix round: outcomes, capability gating, clock, boundary, cadence, hardening.

func TestNodePushRecordsAnOutcomeClassPerAttempt(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(*nodeServer)
		want    string
	}{
		{"5xx", func(ns *nodeServer) { ns.pushStatus = 500 }, cockpit.PushUnreachable},
		{"meta down", func(ns *nodeServer) { ns.metaStatus = 500 }, cockpit.PushUnreachable},
		{"404", func(ns *nodeServer) { ns.pushStatus = 404 }, cockpit.PushNotServed},
		{"401", func(ns *nodeServer) { ns.pushStatus = 401 }, cockpit.PushRefusedAuth},
		{"403", func(ns *nodeServer) { ns.pushStatus = 403 }, cockpit.PushRefusedAuth},
		{"400", func(ns *nodeServer) { ns.pushStatus = 400 }, cockpit.PushRefused},
		{"incompatible", func(ns *nodeServer) { ns.meta = cockpitapi.Meta{ContractVersion: "9.0", Mode: "fleet"} }, cockpit.PushIncompatible},
		{"capability missing", func(ns *nodeServer) {
			ns.meta = cockpitapi.Meta{ContractVersion: "1.1", ServerVersion: "2.0.0", Mode: "fleet"}
		}, cockpit.PushNotServed},
	}
	for _, tc := range cases {
		f := newPushFixture(t, "", nil)
		f.ns.set(tc.prepare)
		f.step(0)
		f.wantNoAckOutcome(tc.want)
		if raw, _ := os.ReadFile(filepath.Join(f.data, cockpit.PushStateFilename)); !bytes.Contains(raw, []byte(`"outcome": "`+tc.want+`"`)) {
			t.Errorf("%s: state file lacks outcome %q: %s", tc.name, tc.want, raw)
		}
	}
}

func TestNodePushFailureKeepsLastAcknowledgement(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.wantPushes(1, "start")
	ackedAt := f.now
	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusForbidden })
	f.step(61 * time.Minute) // interval heartbeat now fails
	st, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL)
	if !ok || st.Outcome != cockpit.PushRefusedAuth || st.Digest == "" || !st.AcknowledgedAt.Equal(ackedAt) || !st.LastAttemptAt.Equal(f.now) {
		t.Fatalf("failed attempt disturbed the acknowledgement: %+v ok=%v", st, ok)
	}
}

func TestNodePushGatesOnAdvertisedCapability(t *testing.T) {
	// Full form without the capability (the real server skeleton): no POST at all.
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) {
		ns.meta = cockpitapi.Meta{ContractVersion: "1.1", ServerVersion: "2.0.0", Mode: "fleet"}
	})
	f.step(0)
	f.step(30 * time.Minute)
	f.wantPushes(0, "full meta without fleet.nodes")
	if n := strings.Count(f.logText(), "does not advertise"); n != 1 {
		t.Fatalf("not-served logged %d times, want once:\n%s", n, f.logText())
	}
	// The normal meta refresh notices an upgraded server and then pushes.
	f.ns.set(func(ns *nodeServer) { ns.meta.Capabilities = []string{cockpitapi.CapabilityFleetNodes} })
	f.step(31 * time.Minute) // 61m after the hold began
	f.wantPushes(1, "server now advertises the capability")
	if _, m := f.ns.counts(); m != 2 {
		t.Fatalf("meta fetched %d times, want 2 (start + re-check)", m)
	}

	// Negative controls: the short form and a legacy server are attempted, not gated.
	g := newPushFixture(t, "", nil)
	g.ns.set(func(ns *nodeServer) { ns.meta = cockpitapi.Meta{ContractVersion: "1.1", Mode: "fleet"} })
	g.step(0)
	g.wantPushes(1, "short meta form")
	h := newPushFixture(t, "", nil)
	h.ns.set(func(ns *nodeServer) { ns.metaStatus = http.StatusNotFound })
	h.step(0)
	h.wantPushes(1, "legacy meta 404")
}

func TestNodePushFutureAcknowledgementIsAbsent(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	f.wantPushes(1, "first push")
	digest := f.ns.pushes[0]

	// Same document, acknowledged "in the future" by a clock that has since gone back.
	st, _ := cockpit.ReadPushState(f.data, f.ns.srv.URL)
	if err := cockpit.WritePushState(f.data, cockpit.PushState{ServerURL: f.ns.srv.URL, Digest: st.Digest, AcknowledgedAt: f.now.Add(6 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	g := newPushFixture(t, "", nil)
	g.d.dataDir, g.d.cockpit, g.d.configDir, g.p.d = f.data, f.d.cockpit, f.cfg, g.d
	g.now = f.now
	g.p.stepSync(context.Background(), g.now)
	if p, _ := f.ns.counts(); p != 2 {
		t.Fatalf("a future-dated acknowledgement suppressed the push (pushes=%d)", p)
	}
	_ = digest

	// Negative control: the same acknowledgement in the recent past does suppress it.
	if err := cockpit.WritePushState(f.data, cockpit.PushState{ServerURL: f.ns.srv.URL, Digest: nodePushDigest(f.ns.pushes[1]), AcknowledgedAt: f.now.Add(-2 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	k := newPushFixture(t, "", nil)
	k.d.dataDir, k.d.cockpit, k.d.configDir, k.p.d = f.data, f.d.cockpit, f.cfg, k.d
	k.now = f.now
	k.p.stepSync(context.Background(), k.now)
	if p, _ := f.ns.counts(); p != 2 {
		t.Fatalf("a recent acknowledgement of the same document did not suppress the push (pushes=%d)", p)
	}
}

func TestNodePushFutureAcknowledgementDoesNotDelayHeartbeat(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	// Move the daemon's recorded ack far into the future: the interval trigger must still fire.
	f.p.mu.Lock()
	f.p.ack.AcknowledgedAt = f.now.Add(10 * time.Hour)
	f.p.mu.Unlock()
	f.step(time.Minute)
	f.wantPushes(2, "future ack must read as absent, so the next tick pushes")
}

func TestPushedInventoryBoundaryValidation(t *testing.T) {
	inv := leakFixtureInventory()
	withUserinfo := url.URL{Scheme: "https", User: url.UserPassword("example", "not-a-real-credential"), Host: "github.com", Path: "/hive-controls/ops-kit/releases/tag/v0.2.0"}
	inv.UpdateCheck.ReleaseURL = withUserinfo.String()
	pushed, skipped := inv.PushedInventory()
	if skipped != 0 {
		t.Fatalf("skipped = %d for safe names", skipped)
	}
	if pushed.UpdateCheck.ReleaseURL != "" {
		t.Fatalf("credential-bearing release URL pushed: %q", pushed.UpdateCheck.ReleaseURL)
	}
	inv.UpdateCheck.ReleaseURL = "https://evil.example.com/ops-kit/releases/tag/v9"
	if pushed, _ = inv.PushedInventory(); pushed.UpdateCheck.ReleaseURL != "" {
		t.Fatalf("release URL on an unpinned host pushed: %q", pushed.UpdateCheck.ReleaseURL)
	}
	inv.UpdateCheck.ReleaseURL = "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0"
	if pushed, _ = inv.PushedInventory(); pushed.UpdateCheck.ReleaseURL != inv.UpdateCheck.ReleaseURL {
		t.Fatalf("a legitimate release URL was dropped: %q", pushed.UpdateCheck.ReleaseURL)
	}

	bad := []string{"a/b", `a\b`, "C:repo", "ctl\x01name", "tab\tname", strings.Repeat("x", 129), "", "bad\xffutf8"}
	good := []string{"プロジェクト", "répertoire", "repo-1.x_y", strings.Repeat("é", 128)}
	for _, name := range bad {
		if safeInventoryName(name) {
			t.Errorf("safeInventoryName(%q) = true", name)
		}
	}
	for _, name := range good {
		if !safeInventoryName(name) {
			t.Errorf("safeInventoryName(%q) = false; non-ASCII names are legitimate", name)
		}
	}

	inv = NodeInventory{Version: 1, OS: "linux", Arch: "amd64"}
	for _, n := range append(append([]string{}, bad...), good...) {
		inv.Repos = append(inv.Repos, RepoInventory{Slug: n, Exists: true})
		inv.Overlays = append(inv.Overlays, OverlayInventory{Name: n, Enabled: true})
	}
	pushed, skipped = inv.PushedInventory()
	if skipped != 2*len(bad) || len(pushed.Repos) != len(good) || len(pushed.Overlays) != len(good) {
		t.Fatalf("skipped=%d repos=%d overlays=%d, want %d skipped and %d kept of each", skipped, len(pushed.Repos), len(pushed.Overlays), 2*len(bad), len(good))
	}
}

// The kit applies exactly the Cockpit's name rule (cockpitapi.OverlayInventory):
// one name that breaks it would make the server refuse the whole push, so that
// item is skipped and the rest is still pushed.
func TestPushedInventoryAppliesTheServersNameRule(t *testing.T) {
	pushedNames := map[string]string{
		"Persian with ZWNJ":       "می\u200cخواهم",
		"ZWNJ in a name":          "a\u200cb",
		"emoji sequence with ZWJ": "family\u200d\U0001F468\u200d\U0001F469",
		"128 characters":          strings.Repeat("é", 128),
		"space and case":          "a b CamelCase",
		"dot inside":              "a.b",
	}
	skippedNames := map[string]string{
		"bidi override":      "a\u202eb",
		"bidi isolate":       "a\u2066b",
		"zero width space":   "a\u200bb",
		"soft hyphen":        "a\u00adb",
		"word joiner":        "a\u2060b",
		"byte order mark":    "a\ufeffb",
		"tag character":      "a\U000E0041b",
		"ZWNJ beside a bidi": "a\u200c\u202eb",
		"replacement char":   "re\ufffdpo",
		"invalid UTF-8":      "bad\xffutf8",
		"control":            "a\x01b",
		"C1 control":         "a\u0085b",
		"dot":                ".",
		"dot dot":            "..",
		"slash":              "a/b",
		"backslash":          `a\b`,
		"colon":              "a:b",
		"129 characters":     strings.Repeat("é", 129),
		"empty":              "",
	}
	inv := NodeInventory{Version: 1, MachineID: "ws-example-01", OS: "linux", Arch: "amd64"}
	for _, n := range pushedNames {
		inv.Repos = append(inv.Repos, RepoInventory{Slug: n, Exists: true})
		inv.Overlays = append(inv.Overlays, OverlayInventory{Name: n, Enabled: true})
	}
	for _, n := range skippedNames {
		inv.Repos = append(inv.Repos, RepoInventory{Slug: n, Exists: true})
		inv.Overlays = append(inv.Overlays, OverlayInventory{Name: n, Enabled: true})
	}
	// Items beside the bad ones are untouched: the push is not lost.
	inv.Repos = append(inv.Repos, RepoInventory{Slug: "fine-repo", Exists: true})
	pushed, skipped := inv.PushedInventory()
	if skipped != 2*len(skippedNames) {
		t.Fatalf("skipped = %d, want %d", skipped, 2*len(skippedNames))
	}
	if len(pushed.Repos) != len(pushedNames)+1 || len(pushed.Overlays) != len(pushedNames) {
		t.Fatalf("pushed %d repos and %d overlays, want %d and %d", len(pushed.Repos), len(pushed.Overlays), len(pushedNames)+1, len(pushedNames))
	}
	for label, n := range pushedNames {
		if !safeInventoryName(n) {
			t.Errorf("%s: %q must be pushed", label, n)
		}
	}
	for label, n := range skippedNames {
		if safeInventoryName(n) {
			t.Errorf("%s: %q must be skipped", label, n)
		}
	}
}

func TestNodePushLogsSkippedNamesOncePerRun(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.writeRepo("fine-repo")
	// Hand-edit repos.json to add an entry whose slug is a path.
	raw, err := os.ReadFile(filepath.Join(f.data, repos.RegistryFilename))
	if err != nil {
		t.Fatal(err)
	}
	var reg repos.Registry
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatal(err)
	}
	reg.Repos = append(reg.Repos, repos.Entry{Root: f.data, Slug: `C:\Users\example\leak`, UpdatedAt: "2026-12-14T08:00:00Z"})
	raw, _ = json.Marshal(reg)
	if err := os.WriteFile(filepath.Join(f.data, repos.RegistryFilename), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	f.step(0)
	f.writeRepo("another-repo")
	f.step(time.Second)
	f.wantPushes(2, "two pushes")
	for _, b := range f.ns.bodies {
		if bytes.Contains(b, []byte("leak")) || bytes.Contains(b, []byte(`C:\\`)) {
			t.Fatalf("unsafe slug pushed: %s", b)
		}
	}
	if n := strings.Count(f.logText(), "unsafe names"); n != 1 {
		t.Fatalf("skipped names logged %d times, want once per run:\n%s", n, f.logText())
	}
}

func TestNodePushAuthFailuresBackOffToTheInterval(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) { ns.pushStatus = http.StatusForbidden })
	f.step(0)                                                                                 // fail 1, retry +5m
	for _, step := range []time.Duration{5 * time.Minute, 5 * time.Minute, 5 * time.Minute} { // fails 2, 3, 4
		f.step(step)
	}
	f.wantPushes(4, "three fast retries then the fourth failure")
	// The next retry is an interval away, not 5 minutes.
	f.step(6 * time.Minute)
	f.step(30 * time.Minute)
	f.wantPushes(4, "after the fast retries are used up")
	f.step(30 * time.Minute) // 66m after the fourth failure
	f.wantPushes(5, "retry at the interval")

	// A detected change still retries at once.
	f.writeRepo("alpha-repo")
	f.step(time.Second)
	f.wantPushes(6, "config change")
}

func TestNodePushHonoursRetryAfterWithinBounds(t *testing.T) {
	for _, tc := range []struct {
		header        string
		status        int
		retryAfter    time.Duration // earliest second push
		notBefore     time.Duration
		pushesBefore  int
		pushesAtRetry int
	}{
		{"120", 503, 121 * time.Second, 100 * time.Second, 1, 2},
		{"1", 429, 31 * time.Second, 20 * time.Second, 1, 2},      // floored at the base backoff
		{"999999", 503, 61 * time.Minute, 59 * time.Minute, 1, 2}, // capped at the interval
		{"120", 500, 31 * time.Second, 25 * time.Second, 1, 2},    // only 429/503 carry it
	} {
		f := newPushFixture(t, "", nil)
		f.ns.set(func(ns *nodeServer) { ns.pushStatus, ns.retryAfter = tc.status, tc.header })
		f.step(0)
		f.step(tc.notBefore)
		f.wantPushes(tc.pushesBefore, "status "+tc.header+" before the Retry-After")
		f.step(tc.retryAfter - tc.notBefore)
		f.wantPushes(tc.pushesAtRetry, "status "+tc.header+" at the Retry-After")
	}
}

func TestNodePushCancelledContextRecordsNothing(t *testing.T) {
	f := newPushFixture(t, "", func(c *cockpit.Config) { c.NodePushTimeout = 5 * time.Second })
	f.ns.set(func(ns *nodeServer) { ns.hangPush = true })
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			if p, _ := f.ns.counts(); p > 0 {
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	f.p.stepSync(ctx, f.now)
	if _, err := os.Stat(filepath.Join(f.data, cockpit.PushStateFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a push cancelled by shutdown was recorded as an attempt (stat err=%v)", err)
	}
}

func TestNodePusherEnabledRequiresAConfiguredClient(t *testing.T) {
	data := t.TempDir()
	mk := func(cp *cockpit.Client) *nodePusher {
		d, err := New(Options{DataDir: data, Cockpit: cp, DisableWakeHub: true})
		if err != nil {
			t.Fatal(err)
		}
		return d.nodePush
	}
	if mk(nil).enabled() {
		t.Fatal("enabled without a client")
	}
	if mk(cockpit.NewClient(cockpit.Config{MachineID: "ws-example-01", StreamURL: "http://127.0.0.1:1"})).enabled() {
		t.Fatal("enabled for a client with no API or Ingest URL")
	}
	if !mk(cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1"})).enabled() {
		t.Fatal("not enabled for a configured client")
	}
	p := mk(cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1"}))
	p.d.dataDir = ""
	if p.enabled() {
		t.Fatal("enabled without a data dir to keep state in")
	}
}

func TestNodePushDoctorRunThatIgnoresItsContextDoesNotPileUp(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.p.doctorTimeout = 20 * time.Millisecond
	hang := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	f.d.doctorSummary = func(context.Context) (cockpitapi.DoctorSummary, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		<-hang // ignores its context
		return cockpitapi.DoctorSummary{SchemaVersion: 1}, nil
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return calls }

	f.step(0)
	f.writeRepo("alpha-repo")
	f.step(time.Second) // doctor is due again (no summary yet) but the first run is still going
	f.writeRepo("beta-repo")
	f.step(time.Second)
	if n := count(); n != 1 {
		t.Fatalf("doctor started %d times while the first run was still going, want 1", n)
	}
	if n := strings.Count(f.logText(), "skipped: the previous run has not returned"); n != 1 {
		t.Fatalf("busy state logged %d times, want once:\n%s", n, f.logText())
	}

	close(hang)
	for i := 0; i < 200; i++ {
		f.p.mu.Lock()
		busy := f.p.doctorBusy
		f.p.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.writeRepo("gamma-repo")
	f.step(time.Second)
	if n := count(); n != 2 {
		t.Fatalf("doctor did not run again after the stuck run finished (calls=%d)", n)
	}
}

// ---------------------------------------------------------------------------
// Lifetime: nothing of the pusher may outlive its owner.

// pusherGoroutines counts live goroutines that are running pusher code: a
// nodePusher function on their call stack. Two things are not that and are not
// counted. The "created by" line names the function that started a goroutine, so
// a goroutine that has returned from everything and is only being torn down by
// the runtime (its stack is just goexit) still carries it. And the tick wrapper
// closure is on the stack while its deferred WaitGroup.Done runs, which is the
// moment the owner is released: the goroutine has finished the pusher's work and
// is returning. Counting either made the lifetime tests below fail about once in
// several hundred runs on a loaded two-CPU machine, on main as well.
func pusherGoroutines() int {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		frames, _, _ := strings.Cut(g, "\ncreated by ")
		for _, ln := range strings.Split(frames, "\n") {
			if strings.HasPrefix(ln, "\t") || !strings.Contains(ln, "(*nodePusher)") || strings.Contains(ln, "(*nodePusher).tick.func1(") {
				continue
			}
			n++
			break
		}
	}
	return n
}

// gateTransport sends everything to the real server except the node push, which
// it holds, ignoring the request's context, until release is closed: a push that
// cannot be interrupted, so the test controls when it ends. pushes counts the
// pushes it held.
type gateTransport struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	pushes  atomic.Int32
}

func newGateTransport() *gateTransport {
	return &gateTransport{started: make(chan struct{}), release: make(chan struct{})}
}

func (g *gateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, cockpitapi.RouteFleetNodes) {
		g.pushes.Add(1)
		g.once.Do(func() { close(g.started) })
		<-g.release
		return nil, r.Context().Err()
	}
	return http.DefaultTransport.RoundTrip(r)
}

// TestJanitorTickWithoutRunLeavesNoPushBehind drives the janitor the way the
// direct-tick tests do (no Daemon.Run). The server answers slowly, so a push
// started in the background would still be in flight when the tick returns and
// would write into the data directory after its caller moved on.
func TestJanitorTickWithoutRunLeavesNoPushBehind(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) { ns.delay = 80 * time.Millisecond; ns.lenient = true })

	f.d.runJanitor(context.Background())

	if n := pusherGoroutines(); n != 0 {
		t.Fatalf("%d node push goroutine(s) outlived the tick that started them", n)
	}
	if hs := cockpit.ReadMetaCache(f.data, f.ns.srv.URL); hs.Status != cockpit.HandshakeCompatible {
		t.Fatalf("handshake cache = %s at return: the tick did not wait for its own push", hs.Status)
	}
	if _, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL); !ok {
		t.Fatal("push state not recorded by the time the tick returned")
	}
	f.wantPushes(1, "one push, finished inside the tick")

	// An owner that has released the pusher hands it back to the synchronous mode.
	release := f.p.own()
	release()
	f.writeRepo("alpha-repo")
	f.now = f.now.Add(time.Second)
	f.p.tick(context.Background(), f.now)
	if n := pusherGoroutines(); n != 0 {
		t.Fatalf("%d goroutine(s) after a released owner's tick", n)
	}
	f.wantPushes(2, "tick after release pushes synchronously")
}

// TestRunOwnsThePusherAndLeavesNothingBehind: whichever way Run returns, no push
// goroutine remains and nothing is written afterwards.
func TestRunOwnsThePusherAndLeavesNothingBehind(t *testing.T) {
	t.Run("once", func(t *testing.T) {
		f := newPushFixture(t, "", nil)
		f.ns.set(func(ns *nodeServer) { ns.delay = 80 * time.Millisecond; ns.lenient = true })
		_ = f.d.Run(context.Background(), true)
		if n := pusherGoroutines(); n != 0 {
			t.Fatalf("%d node push goroutine(s) outlived Run(once)", n)
		}
		if _, ok := cockpit.ReadPushState(f.data, f.ns.srv.URL); !ok {
			t.Fatal("Run(once) returned before its push finished")
		}
	})

	t.Run("cancelled mid-push", func(t *testing.T) {
		gate := newGateTransport()
		var releaseOnce sync.Once
		releasePush := func() { releaseOnce.Do(func() { close(gate.release) }) }
		defer releasePush()
		f := newPushFixture(t, "", func(c *cockpit.Config) {
			c.NodePushTimeout = 30 * time.Second
			c.HTTPClient = &http.Client{Transport: gate}
		})
		f.ns.set(func(ns *nodeServer) { ns.lenient = true })
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- f.d.Run(ctx, false) }()
		select {
		case <-gate.started:
		case <-time.After(hangGuard):
			cancel()
			t.Fatal("Run hung: its first tick never started the node push")
		}
		cancel()
		// Run owns the pusher: it must not return while the push is still in flight.
		// This is an absence check; only a Run that stopped waiting is cut short by it.
		select {
		case <-done:
			t.Fatal("Run returned while its node push was still in flight")
		case <-time.After(300 * time.Millisecond):
		}
		releasePush()
		select {
		case <-done:
		case <-time.After(hangGuard):
			t.Fatal("Run hung: it did not return after cancellation once its push had ended")
		}
		if n := pusherGoroutines(); n != 0 {
			t.Fatalf("%d node push goroutine(s) outlived a cancelled Run", n)
		}
		before, _ := os.ReadDir(f.data)
		time.Sleep(100 * time.Millisecond)
		after, _ := os.ReadDir(f.data)
		if len(before) != len(after) {
			t.Fatalf("data dir changed after Run returned: %d -> %d entries", len(before), len(after))
		}
	})
}

// S7(b): the cached handshake is refreshed whenever it is older than the push
// interval, with nothing having failed. The relay claim and the MCP server read
// that cache, so a server that gains rooms later is noticed within an interval.
func TestNodePushRefreshesAStaleHandshakeUnconditionally(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.step(0)
	if _, m := f.ns.counts(); m != 1 {
		t.Fatalf("meta fetched %d times at start, want 1", m)
	}
	first := cockpit.ReadMetaCache(f.data, f.ns.srv.URL)
	if !first.FullForm() || first.Capable(cockpitapi.CapabilityRooms) {
		t.Fatalf("cached handshake after start = %+v", first)
	}

	// Inside the interval nothing is fetched, with or without a push.
	f.step(30 * time.Minute)
	if _, m := f.ns.counts(); m != 1 {
		t.Fatalf("meta fetched %d times inside the interval, want 1", m)
	}

	// The server now advertises rooms; at the heartbeat the cache follows.
	f.ns.set(func(ns *nodeServer) {
		ns.meta.Capabilities = append(ns.meta.Capabilities, cockpitapi.CapabilityRooms)
	})
	f.step(31 * time.Minute)
	if _, m := f.ns.counts(); m != 2 {
		t.Fatalf("meta fetched %d times after the interval, want 2 (a refresh with no failure)", m)
	}
	if hs := cockpit.ReadMetaCache(f.data, f.ns.srv.URL); !hs.Capable(cockpitapi.CapabilityRooms) {
		t.Fatalf("cache after the heartbeat = %+v, want it to advertise rooms", hs)
	}
}

// A one-shot pass fetches /v1/meta once: the handshake the prelude fetched is the
// one the node pusher uses for its first push.
func TestOnceFetchesTheHandshakeOnlyOnce(t *testing.T) {
	f := newPushFixture(t, "", nil)
	f.ns.set(func(ns *nodeServer) { ns.lenient = true })
	_ = f.d.Run(context.Background(), true)
	push, meta := f.ns.counts()
	if meta != 1 {
		t.Fatalf("/v1/meta fetched %d times in one pass, want 1", meta)
	}
	if push != 1 {
		t.Fatalf("%d pushes, want the start-up push", push)
	}
}

// TestProbeRepoSlugBreaksTheNameRule: the slug of the `opskit cockpit connect`
// probe must break the contract's inventory name rule, which the kit applies as
// safeInventoryName, so that a server following the contract refuses the probe
// with 400 and stores nothing.
func TestProbeRepoSlugBreaksTheNameRule(t *testing.T) {
	if safeInventoryName(cockpit.ProbeRepoSlug) {
		t.Fatalf("%q follows the name rule, so a server may store the probe", cockpit.ProbeRepoSlug)
	}
}
