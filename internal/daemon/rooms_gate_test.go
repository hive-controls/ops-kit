package daemon

import (
	"context"
	"net/http"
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

type roomsFixture struct {
	d      *Daemon
	data   string
	mu     sync.Mutex
	claims int
	hits   map[string]int // requests by path
	// hangMeta makes /v1/meta a server that never answers; heldMeta records those requests.
	hangMeta bool
	heldMeta deadlineLog
	// pushed is closed when the first node inventory push arrives: the last call of a tick.
	pushed     chan struct{}
	pushedOnce sync.Once
}

// newRoomsFixture is a daemon against a fake V2 Cockpit that answers 404 to the
// relay claim (it serves no rooms yet) and 2xx to what else a tick calls. meta is
// the handshake the daemon cached on an earlier run (nil: no cache).
func newRoomsFixture(t *testing.T, meta *cockpitapi.Meta, legacy bool) *roomsFixture {
	t.Helper()
	return newRoomsFixtureServing(t, meta, legacy, nil)
}

// newRoomsFixtureWithMeta is a fixture with no cache whose /v1/meta answers by
// metaReply.
func newRoomsFixtureWithMeta(t *testing.T, metaReply func() (int, any)) *roomsFixture {
	t.Helper()
	return newRoomsFixtureServing(t, nil, false, metaReply)
}

func newRoomsFixtureServing(t *testing.T, meta *cockpitapi.Meta, legacy bool, metaReply func() (int, any)) *roomsFixture {
	t.Helper()
	tmp := t.TempDir()
	f := &roomsFixture{data: filepath.Join(tmp, "data"), pushed: make(chan struct{})}
	home, cfg := filepath.Join(tmp, "home"), filepath.Join(tmp, "cfg")
	for _, dir := range []string{home, cfg, f.data} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.hits = map[string]int{}
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		f.mu.Lock()
		f.hits[req.URL.Path]++
		hangMeta := f.hangMeta
		f.mu.Unlock()
		switch req.URL.Path {
		case cockpitapi.RouteFleetNodes:
			f.pushedOnce.Do(func() { close(f.pushed) })
		case cockpitapi.RouteRoomsRelayClaim:
			f.mu.Lock()
			f.claims++
			f.mu.Unlock()
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}), nil
		case cockpitapi.RouteFleetIndex:
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}), nil
		case cockpitapi.RouteMeta:
			if hangMeta {
				return f.heldMeta.hang(req)
			}
			if metaReply != nil {
				type reply struct {
					status int
					body   any
				}
				ch := make(chan reply, 1)
				go func() { st, b := metaReply(); ch <- reply{st, b} }()
				select {
				case r := <-ch:
					return jsonResponse(r.status, r.body), nil
				case <-req.Context().Done(): // a transport honours the caller's deadline
					return nil, req.Context().Err()
				}
			}
		}
		return jsonResponse(http.StatusOK, map[string]any{}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "", f.data)
	switch {
	case legacy:
		if err := cockpit.WriteMetaCache(f.data, cp.Config().APIURL, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
	case meta != nil:
		if err := cockpit.WriteMetaCache(f.data, cp.Config().APIURL, meta, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	d, err := New(Options{DataDir: f.data, HomeDir: home, ConfigDir: cfg, MachineID: "mac-test-1", Cockpit: cp, DisableWakeHub: true})
	if err != nil {
		t.Fatal(err)
	}
	f.d = d
	return f
}

func (f *roomsFixture) hitCount(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for p, c := range f.hits {
		if strings.HasPrefix(p, prefix) {
			n += c
		}
	}
	return n
}

func (f *roomsFixture) claimCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.claims
}

func (f *roomsFixture) log(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(StatePaths(f.data).Log)
	return string(b)
}

func v2Meta(caps ...string) *cockpitapi.Meta {
	return &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: caps}
}

// K10: a full-form handshake that does not advertise rooms means the relay claim
// is not attempted, and that is not an error: `daemon run -once` succeeds.
func TestRelayClaimIsNotAttemptedWhenTheCachedHandshakeLacksRooms(t *testing.T) {
	f := newRoomsFixture(t, v2Meta(cockpitapi.CapabilityBus, cockpitapi.CapabilityMemory), false)
	if err := f.d.Run(context.Background(), true); err != nil {
		t.Fatalf("Run(once) = %v, want success against a Cockpit without rooms", err)
	}
	if n := f.claimCount(); n != 0 {
		t.Fatalf("%d relay claim(s) attempted, want none", n)
	}
	if got := strings.Count(f.log(t), "the Cockpit does not offer \"rooms\""); got != 1 {
		t.Fatalf("log mentions it %d time(s), want once:\n%s", got, f.log(t))
	}

	// Once per run, however many ticks.
	for i := 0; i < 3; i++ {
		if err := f.d.pollAndDispatch(context.Background(), make(chan struct{}, 1), &sync.WaitGroup{}); err != nil {
			t.Fatalf("tick %d: %v", i, err)
		}
	}
	if got := strings.Count(f.log(t), "the Cockpit does not offer \"rooms\""); got != 1 {
		t.Fatalf("log mentions it %d time(s) after more ticks, want once", got)
	}
	if strings.Contains(f.log(t), "warn: relay/claim failed") {
		t.Fatalf("a claim was attempted:\n%s", f.log(t))
	}
}

// With no cached handshake, a legacy server, or a short form that says nothing
// about capabilities, the claim is attempted as before and its 404 is an error.
func TestRelayClaimIsAttemptedWithoutAProvenCapabilityGap(t *testing.T) {
	short := &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: cockpitapi.MetaModeFleet}
	for name, f := range map[string]*roomsFixture{
		"no cached handshake": newRoomsFixture(t, nil, false),
		"legacy server":       newRoomsFixture(t, nil, true),
		"short form":          newRoomsFixture(t, short, false),
	} {
		if err := f.d.Run(context.Background(), true); err == nil {
			t.Errorf("%s: Run(once) = nil, want the relay claim's 404", name)
		}
		if n := f.claimCount(); n != 1 {
			t.Errorf("%s: %d relay claim(s), want 1", name, n)
		}
		if strings.Contains(f.log(t), "rooms not served") {
			t.Errorf("%s: logged rooms-not-served without a full-form handshake", name)
		}
	}
}

// A server whose handshake advertises rooms and answers 404 to the claim is
// broken, and stays an error.
func TestRelayClaim404IsAnErrorWhenRoomsAreAdvertised(t *testing.T) {
	f := newRoomsFixture(t, v2Meta(cockpitapi.CapabilityBus, cockpitapi.CapabilityRooms), false)
	if err := f.d.Run(context.Background(), true); err == nil {
		t.Fatal("Run(once) = nil, want the relay claim's 404")
	}
	if n := f.claimCount(); n != 1 {
		t.Fatalf("%d relay claim(s), want 1", n)
	}
	if strings.Contains(f.log(t), "rooms not served") {
		t.Fatal("logged rooms-not-served although the handshake advertises rooms")
	}
}

// S7(a): a one-shot pass with no cached handshake makes one bounded GetMeta and
// caches it before the claim, so a Cockpit without rooms is not claimed from on a
// first run. A failed fetch leaves things as they were.
func TestOncePrimesTheHandshakeBeforeTheClaim(t *testing.T) {
	var metaCalls int
	f := newRoomsFixtureWithMeta(t, func() (int, any) {
		metaCalls++
		return http.StatusOK, v2Meta(cockpitapi.CapabilityBus, cockpitapi.CapabilityMemory)
	})
	if err := f.d.Run(context.Background(), true); err != nil {
		t.Fatalf("Run(once) = %v, want success against a Cockpit without rooms", err)
	}
	if n := f.claimCount(); n != 0 {
		t.Fatalf("%d relay claim(s) on a first run, want none", n)
	}
	if hs := cockpit.ReadMetaCache(f.data, f.d.cockpit.Config().APIURL); !hs.FullForm() {
		t.Fatalf("cached handshake = %+v, want the full form recorded", hs)
	}
	if metaCalls < 1 {
		t.Fatal("no GetMeta was made")
	}

	// A cached handshake is not fetched again by the prelude.
	before := metaCalls
	f.d.primeHandshake(context.Background())
	if metaCalls != before {
		t.Fatalf("prelude fetched again (%d -> %d calls) with a cache present", before, metaCalls)
	}

	// Unreachable meta: the pass continues exactly as without a cache.
	g := newRoomsFixtureWithMeta(t, func() (int, any) { return http.StatusBadGateway, map[string]string{"error": "down"} })
	if err := g.d.Run(context.Background(), true); err == nil {
		t.Fatal("Run(once) = nil, want the relay claim's 404 when the handshake could not be fetched")
	}
	if n := g.claimCount(); n != 1 {
		t.Fatalf("%d relay claim(s) with meta unreachable, want 1", n)
	}
}

// The handshake fetch before the first tick is bounded: against a Cockpit that
// never answers it, the fetch runs under onceHandshakeBudget from the moment the
// prelude began, which ends it, and nothing is cached. The test reads the deadline
// the code set, not how long the machine took; its timer only catches a hang.
func TestPrimeHandshakeIsBoundedAndOnlyForOnce(t *testing.T) {
	f := newRoomsFixture(t, nil, false)
	f.mu.Lock()
	f.hangMeta = true
	f.mu.Unlock()
	done := make(chan struct{})
	before := time.Now()
	go func() { f.d.primeHandshake(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("the prelude hung: a handshake the Cockpit never answers was waited for past its budget")
	}
	f.heldMeta.wantDeadline(t, "the prelude's handshake fetch", before, onceHandshakeBudget)
	if hs := cockpit.ReadMetaCache(f.data, f.d.cockpit.Config().APIURL); hs.Status != cockpit.HandshakeUnknown {
		t.Fatalf("cache = %+v after a timed-out fetch, want none", hs)
	}
}

// Item 5 of the e2e findings: against a Cockpit whose cached handshake does not
// advertise a route family, a tick calls none of that family's routes (not only
// the relay claim), logs no warning, and says so once per family at debug level.
func TestATickCallsNoRouteFamilyTheCachedHandshakeDoesNotOffer(t *testing.T) {
	ctx := context.Background()
	f := newRoomsFixture(t, v2Meta(cockpitapi.CapabilityFleetNodes), false) // no rooms, bus, memory or fleet.index
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "mem.db"))
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "msg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close(); _ = msgs.Close() })
	f.d.memory, f.d.messages = mem, msgs
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "waiting entry"}); err != nil {
		t.Fatal(err)
	}
	if _, err := msgs.Send(ctx, store.Message{ID: "m1", ToProject: "p", Subject: "waiting message"}); err != nil {
		t.Fatal(err)
	}
	f.d.briefingSweepInterval = time.Nanosecond
	lg, err := NewRotatingLogger(StatePaths(f.data).Log, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	f.d.logger = lg

	for i := 0; i < 3; i++ {
		if err := f.d.pollAndDispatch(ctx, make(chan struct{}, 1), &sync.WaitGroup{}); err != nil {
			t.Fatalf("tick %d: %v", i, err)
		}
		f.d.runJanitor(ctx)
	}

	for _, prefix := range []string{"/v1/rooms", "/v1/bus", "/v1/memory", cockpitapi.RouteFleetIndex} {
		if n := f.hitCount(prefix); n != 0 {
			t.Errorf("%d request(s) to %s although the handshake does not offer it", n, prefix)
		}
	}
	log := f.log(t)
	for _, noisy := range []string{"relay/claim failed", "list closed rooms", "delivery stopped", "fetch fleet index", "drain spool"} {
		if strings.Contains(log, noisy) {
			t.Errorf("a warning (%q) was logged for a family the Cockpit does not offer:\n%s", noisy, log)
		}
	}
	for _, capability := range []string{"rooms", "bus", "memory", "fleet.index"} {
		if got := strings.Count(log, "debug: the Cockpit does not offer \""+capability+"\""); got != 1 {
			t.Errorf("%q noted %d time(s), want once:\n%s", capability, got, log)
		}
	}
	// The rows stay where they were: nothing was refused or lost.
	if _, total, _ := msgs.Refused(ctx, 1); total != 0 {
		t.Error("a message was refused because the family is not offered")
	}
	if _, total, _ := msgs.Pending(ctx, 5); total != 1 {
		t.Errorf("pending messages = %d, want the one still waiting", total)
	}
	st, ok := cockpit.ReadDeliveryState(f.data, f.d.cockpit.Config().IngestURL)
	if !ok || st.Outbox.StopClass != cockpit.StopNotServed || st.Memory.StopClass != cockpit.StopNotServed {
		t.Errorf("delivery state = %+v (%v), want both queues stopped as %s so doctor says why they wait", st, ok, cockpit.StopNotServed)
	}
}

// A family the handshake does advertise is still called, and a legacy server
// (404 on meta) keeps every route as it was: the side-by-side period.
func TestATickStillCallsAdvertisedFamiliesAndALegacyServersRoutes(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]*roomsFixture{
		"advertised": newRoomsFixture(t, v2Meta(cockpitapi.CapabilityRooms, cockpitapi.CapabilityFleetIndex), false),
		"legacy":     newRoomsFixture(t, nil, true),
	} {
		f.d.briefingSweepInterval = time.Nanosecond
		lg, lerr := NewRotatingLogger(StatePaths(f.data).Log, 0)
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { _ = lg.Close() })
		f.d.logger = lg
		mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "mem.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mem.Close() })
		f.d.memory = mem
		if err := f.d.pollAndDispatch(ctx, make(chan struct{}, 1), &sync.WaitGroup{}); err == nil {
			t.Errorf("%s: the 404 of the claim should stay an error", name)
		}
		f.d.runJanitor(ctx)
		if f.hitCount("/v1/rooms") == 0 || f.hitCount(cockpitapi.RouteFleetIndex) == 0 {
			t.Errorf("%s: rooms and fleet index must still be called: %v", name, f.hits)
		}
		if strings.Contains(f.log(t), "debug: the Cockpit does not offer") {
			t.Errorf("%s: nothing is withheld here:\n%s", name, f.log(t))
		}
	}
}

// A long-running daemon on a fresh data directory has no cached handshake at its
// first tick. It fetches one before that tick, so the first relay claim and the
// first closed-room sweep already know the Cockpit offers no rooms: no 404 is
// provoked and no warning is logged on start. Run is stopped once the first tick
// has made its last call, the node inventory push (the Cockpit offers fleet nodes
// for that), not after a set time; the timers only catch a hang.
func TestFreshDataDirectoryFirstTickOfALongRunningDaemonKnowsWhatTheCockpitOffers(t *testing.T) {
	f := newRoomsFixtureWithMeta(t, func() (int, any) {
		return http.StatusOK, v2Meta(cockpitapi.CapabilityBus, cockpitapi.CapabilityMemory, cockpitapi.CapabilityFleetNodes)
	})
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "mem.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close() })
	f.d.memory = mem
	f.d.briefingSweepInterval = time.Nanosecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.d.Run(ctx, false) }()
	select {
	case <-f.pushed:
	case <-time.After(time.Minute):
		cancel()
		t.Fatal("the first tick hung: it never reached its node inventory push")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("Run hung: it did not return after its context was canceled")
	}
	if n := f.hitCount("/v1/rooms"); n != 0 {
		t.Fatalf("%d request(s) to a rooms route on the first tick of a fresh data directory (hits %v)", n, f.hits)
	}
	log := f.log(t)
	for _, noisy := range []string{"relay/claim failed", "list closed rooms"} {
		if strings.Contains(log, noisy) {
			t.Errorf("start logged %q:\n%s", noisy, log)
		}
	}
	if got := strings.Count(log, "debug: the Cockpit does not offer \"rooms\""); got != 1 {
		t.Errorf("rooms not-offered noted %d time(s), want once:\n%s", got, log)
	}
}

// A finished turn waiting in the spool stays there while the Cockpit does not
// offer rooms: relay/done is not called, nothing is dead-lettered, and the drain
// is not an error that is logged on every tick.
func TestSpooledDoneStaysPendingWhileTheCockpitDoesNotOfferRooms(t *testing.T) {
	f := newRoomsFixture(t, v2Meta(cockpitapi.CapabilityBus), false)
	sp, err := NewSpool(StatePaths(f.data).SpoolDir)
	if err != nil {
		t.Fatal(err)
	}
	f.d.spool = sp
	if err := sp.CommitPending(SpooledDone{TurnID: "41", MachineID: "mac-test-1", OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.d.drainSpool(context.Background()); err != nil {
		t.Fatalf("drainSpool = %v, want no error: not offered is not a failure", err)
	}
	if n := f.hitCount(cockpitapi.RouteRoomsRelayDone); n != 0 {
		t.Fatalf("relay/done was called %d time(s)", n)
	}
	if pend, _ := sp.ListPending(); len(pend) != 1 {
		t.Fatalf("pending = %d, want the turn kept", len(pend))
	}
	if dead, _ := sp.ListDeadLetters(); len(dead) != 0 {
		t.Fatalf("a turn was dead-lettered: %v", dead)
	}
}
