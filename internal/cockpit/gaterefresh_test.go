package cockpit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// upgradeableServer answers GET /v1/meta with a full-form meta whose capabilities
// can change (a server upgrade), counts meta fetches and other calls, and answers
// every other route 404.
type upgradeableServer struct {
	*httptest.Server
	mu       sync.Mutex
	caps     []string
	metaHits int
	other    int
}

func newUpgradeableServer(t *testing.T, caps ...string) *upgradeableServer {
	t.Helper()
	us := &upgradeableServer{caps: caps}
	us.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		us.mu.Lock()
		defer us.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == cockpitapi.RouteMeta {
			us.metaHits++
			_ = json.NewEncoder(w).Encode(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: "fleet", Capabilities: us.caps})
			return
		}
		us.other++
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	t.Cleanup(us.Close)
	return us
}

func (u *upgradeableServer) counts() (meta, other int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.metaHits, u.other
}

func (u *upgradeableServer) upgrade(caps ...string) {
	u.mu.Lock()
	u.caps = caps
	u.mu.Unlock()
}

func refreshClient(t *testing.T, url, dir string) *cockpit.Client {
	t.Helper()
	return refreshClientVia(t, url, dir, nil)
}

// refreshClientVia is refreshClient whose calls go through rt (nil: the client's own HTTP client).
func refreshClientVia(t *testing.T, url, dir string, rt http.RoundTripper) *cockpit.Client {
	t.Helper()
	var hc *http.Client
	if rt != nil {
		hc = &http.Client{Transport: rt}
	}
	return cockpit.NewClient(cockpit.Config{APIURL: url, IngestURL: url, MachineID: "ws-example-01", DataDir: dir, TestMode: true, HTTPClient: hc,
		EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" }})
}

func cacheAt(t *testing.T, dir, url string, at time.Time, caps ...string) {
	t.Helper()
	if err := cockpit.WriteMetaCache(dir, url, &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "1.0.0", Mode: "fleet", Capabilities: caps}, at); err != nil {
		t.Fatal(err)
	}
}

var stale = -(cockpit.HandshakeRefreshInterval + 10*time.Minute)

func notServed(err error) *cockpit.NotServedError {
	var ns *cockpit.NotServedError
	if errors.As(err, &ns) {
		return ns
	}
	return nil
}

// Cache fresh: the refusal stands and the Cockpit is not asked again; the reason
// says how old the cache is and how it refreshes.
func TestGateDoesNotRefetchAFreshCache(t *testing.T) {
	srv := newUpgradeableServer(t, cockpitapi.CapabilityBus, cockpitapi.CapabilityRooms)
	dir := t.TempDir()
	cacheAt(t, dir, srv.URL, time.Now().Add(-5*time.Minute), cockpitapi.CapabilityBus)
	c := refreshClient(t, srv.URL, dir)

	_, err := c.ListRooms(context.Background(), "", false)
	ns := notServed(err)
	if ns == nil || ns.Capability != cockpitapi.CapabilityRooms {
		t.Fatalf("fresh cache without rooms = %v, want *NotServedError", err)
	}
	if meta, other := srv.counts(); meta != 0 || other != 0 {
		t.Fatalf("a fresh cache reached the server: meta %d, other %d", meta, other)
	}
	for _, want := range []string{"cached 5m ago", "daemon refreshes it", "re-fetches a cache older than"} {
		if !strings.Contains(ns.Reason, want) {
			t.Errorf("reason %q lacks %q", ns.Reason, want)
		}
	}
}

// Cache stale and the server gained the capability: the refused call re-fetches
// once, the cache is rewritten, and the call goes through.
func TestGateRefetchesAStaleCacheAndAllowsWhatTheServerNowOffers(t *testing.T) {
	srv := newUpgradeableServer(t, cockpitapi.CapabilityBus)
	dir := t.TempDir()
	cacheAt(t, dir, srv.URL, time.Now().Add(stale), cockpitapi.CapabilityBus)
	srv.upgrade(cockpitapi.CapabilityBus, cockpitapi.CapabilityRooms) // the server was upgraded
	c := refreshClient(t, srv.URL, dir)

	_, err := c.ListRooms(context.Background(), "", false)
	if notServed(err) != nil {
		t.Fatalf("a stale cache must be re-fetched and the call allowed, got %v", err)
	}
	meta, other := srv.counts()
	if meta != 1 || other != 1 {
		t.Fatalf("expected one meta fetch then the call: meta %d, other %d", meta, other)
	}
	if hs := cockpit.ReadMetaCache(dir, srv.URL); !hs.Capable(cockpitapi.CapabilityRooms) || time.Since(hs.FetchedAt) > time.Minute {
		t.Fatalf("the cache was not rewritten with the new capability: %+v", hs)
	}
	// The next call decides from the new cache: no further meta fetch.
	_, _ = c.ListRooms(context.Background(), "", false)
	if m2, _ := srv.counts(); m2 != 1 {
		t.Fatalf("meta fetched again after the cache was refreshed: %d", m2)
	}
}

// Cache stale and the server still lacks it: one re-fetch, then the refusal, whose
// reason says the handshake was just refreshed; and no second re-fetch in the same
// interval.
func TestGateRefetchesAStaleCacheOncePerInterval(t *testing.T) {
	srv := newUpgradeableServer(t, cockpitapi.CapabilityBus)
	dir := t.TempDir()
	cacheAt(t, dir, srv.URL, time.Now().Add(stale), cockpitapi.CapabilityBus)
	c := refreshClient(t, srv.URL, dir)

	_, err := c.ListRooms(context.Background(), "", false)
	ns := notServed(err)
	if ns == nil || !strings.Contains(ns.Reason, "just refreshed") {
		t.Fatalf("want a refusal that says the handshake was just refreshed, got %v", err)
	}
	// Refreshing wrote a fresh cache, so a second refusal is from a fresh cache.
	_, _ = c.ListRooms(context.Background(), "", false)
	if meta, other := srv.counts(); meta != 1 || other != 0 {
		t.Fatalf("meta %d other %d, want exactly one fetch and no route call", meta, other)
	}
}

// Cache stale and the server unreachable: the call is refused as before (no hang,
// no loop), the reason says the Cockpit did not answer, and a second refused call
// in the same interval does not try again. The test reads what the code decided,
// not how long the machine took: the one refresh is a GET of the handshake under
// HandshakeProbeTimeout, and the second call sends nothing.
func TestGateStaleCacheWithUnreachableServerRefusesAndDoesNotRetry(t *testing.T) {
	srv := newUpgradeableServer(t, cockpitapi.CapabilityBus)
	dir := t.TempDir()
	cacheAt(t, dir, srv.URL, time.Now().Add(stale), cockpitapi.CapabilityBus)
	url := srv.URL
	srv.Close()
	rec := &deadlineTransport{base: http.DefaultTransport}
	c := refreshClientVia(t, url, dir, rec)

	before := time.Now()
	_, err := c.ListRooms(context.Background(), "", false)
	ns := notServed(err)
	if ns == nil || !strings.Contains(ns.Reason, "did not answer a refresh") {
		t.Fatalf("want a refusal that says the refresh got no answer, got %v", err)
	}
	sent := rec.sentCalls()
	if len(sent) != 1 || sent[0].path != cockpitapi.RouteMeta {
		t.Fatalf("Cockpit calls %+v; want one refresh of the handshake", sent)
	}
	wantDeadline(t, "the handshake refresh", sent[0], before, cockpit.HandshakeProbeTimeout)
	_, err = c.ListRooms(context.Background(), "", false)
	if notServed(err) == nil {
		t.Fatalf("second refused call = %v, want a refusal", err)
	}
	if n := len(rec.sentCalls()); n != 1 {
		t.Fatalf("the second refused call made %d new attempt(s), want none", n-1)
	}
}

// The allow path never fetches, however old the cache is.
func TestGateNeverRefetchesOnTheAllowPath(t *testing.T) {
	srv := newUpgradeableServer(t, cockpitapi.CapabilityBus, cockpitapi.CapabilityRooms)
	dir := t.TempDir()
	cacheAt(t, dir, srv.URL, time.Now().Add(stale*10), cockpitapi.CapabilityRooms)
	c := refreshClient(t, srv.URL, dir)
	_, _ = c.ListRooms(context.Background(), "", false)
	if meta, other := srv.counts(); meta != 0 || other != 1 {
		t.Fatalf("allow path: meta %d other %d, want 0 and 1", meta, other)
	}
}

// A re-fetch that fails leaves the cache stale, so the interval limit is the only
// thing that stops every later refused call from trying again: a Cockpit that
// answers meta with a server error is asked once, not once per call.
func TestGateFailedRefetchIsNotRetriedWithinTheInterval(t *testing.T) {
	var mu sync.Mutex
	metaHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		metaHits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cacheAt(t, dir, srv.URL, time.Now().Add(stale), cockpitapi.CapabilityBus)
	c := refreshClient(t, srv.URL, dir)
	for i := 0; i < 3; i++ {
		if _, err := c.ListRooms(context.Background(), "", false); notServed(err) == nil {
			t.Fatalf("call %d = %v, want a refusal", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if metaHits != 1 {
		t.Fatalf("a failing Cockpit was asked %d times for the handshake, want 1 per interval", metaHits)
	}
}

// The verbs that call a V2-only route gate on the same cache through NewGate, and
// it re-reads a stale cache by the same rule: the CLI's `memory show --fleet`,
// `fleet nodes` and the bus pager are not refused forever after a server upgrade.
func TestNewGateRefetchesAStaleCacheOnRefusalOnly(t *testing.T) {
	ctx := context.Background()
	srv := newUpgradeableServer(t, cockpitapi.CapabilityBus)
	dir := t.TempDir()
	c := refreshClient(t, srv.URL, dir)

	// Fresh cache lacking the capability: refused, no fetch, reason names age and refresh.
	cacheAt(t, dir, srv.URL, time.Now().Add(-20*time.Minute), cockpitapi.CapabilityBus)
	_, err := cockpit.NewGate(ctx, c, dir, cockpitapi.CapabilityMemory, false)
	ns := notServed(err)
	if ns == nil || !strings.Contains(ns.Reason, "cached 20m ago") || !strings.Contains(ns.Reason, "daemon refreshes it") {
		t.Fatalf("fresh cache = %v, want a refusal that names the cache age and the refresh", err)
	}
	if meta, _ := srv.counts(); meta != 0 {
		t.Fatalf("a fresh cache was re-fetched (%d)", meta)
	}

	// Stale cache and the server gained the capability: allowed, cache rewritten.
	cacheAt(t, dir, srv.URL, time.Now().Add(stale), cockpitapi.CapabilityBus)
	srv.upgrade(cockpitapi.CapabilityBus, cockpitapi.CapabilityMemory)
	if _, err := cockpit.NewGate(ctx, c, dir, cockpitapi.CapabilityMemory, false); err != nil {
		t.Fatalf("stale cache, server upgraded: %v", err)
	}
	if hs := cockpit.ReadMetaCache(dir, srv.URL); !hs.Capable(cockpitapi.CapabilityMemory) {
		t.Fatalf("cache not rewritten: %+v", hs)
	}

	// Allowed with a stale cache: never fetched.
	cacheAt(t, dir, srv.URL, time.Now().Add(stale*10), cockpitapi.CapabilityMemory)
	before, _ := srv.counts()
	if _, err := cockpit.NewGate(ctx, c, dir, cockpitapi.CapabilityMemory, false); err != nil {
		t.Fatal(err)
	}
	if after, _ := srv.counts(); after != before {
		t.Fatalf("the allow path fetched the handshake")
	}
}

// A legacy-cached server that has since been upgraded is also re-read on refusal.
func TestNewGateRefetchesAStaleLegacyCache(t *testing.T) {
	srv := newUpgradeableServer(t, cockpitapi.CapabilityMemory)
	dir := t.TempDir()
	if err := cockpit.WriteMetaCache(dir, srv.URL, nil, time.Now().Add(stale)); err != nil {
		t.Fatal(err)
	}
	c := refreshClient(t, srv.URL, dir)
	if _, err := cockpit.NewGate(context.Background(), c, dir, cockpitapi.CapabilityMemory, false); err != nil {
		t.Fatalf("a legacy cache older than the interval must be re-read: %v", err)
	}
}
