package cockpit_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// Handshake.Offers is the one decision. It is false only for a compatible
// server's full-form meta that lacks the capability: every other state (no cache,
// short form, legacy, incompatible) keeps the call as it always was.
func TestHandshakeOffers(t *testing.T) {
	full := func(caps ...string) cockpit.Handshake {
		return cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: "fleet", Capabilities: caps}, time.Now())
	}
	short := cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: "fleet"}, time.Now())
	cases := []struct {
		name string
		hs   cockpit.Handshake
		want bool
	}{
		{"full form without the capability", full(cockpitapi.CapabilityBus), false},
		{"full form with it", full(cockpitapi.CapabilityRooms), true},
		{"full form, no capabilities at all", full(), false},
		{"short form says nothing", short, true},
		{"legacy server keeps its routes", cockpit.Handshake{Status: cockpit.HandshakeLegacy}, true},
		{"no usable cache", cockpit.Handshake{Status: cockpit.HandshakeUnknown}, true},
		{"incompatible contract says nothing about offers", cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: "9.0", ServerVersion: "2.0.0", Capabilities: nil}, time.Now()), true},
	}
	for _, tc := range cases {
		if got := tc.hs.Offers(cockpitapi.CapabilityRooms); got != tc.want {
			t.Errorf("%s: Offers(rooms) = %t, want %t", tc.name, got, tc.want)
		}
	}
}

type countingServer struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newCountingServer(t *testing.T) *countingServer {
	t.Helper()
	cs := &countingServer{hits: map[string]int{}}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.hits[r.URL.Path]++
		cs.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	t.Cleanup(cs.Close)
	return cs
}

func (c *countingServer) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, v := range c.hits {
		n += v
	}
	return n
}

// One gate in the client's request path covers every call site of every route
// family: a Cockpit whose cached handshake does not advertise a capability is
// never called for its routes, whoever asks (daemon, MCP, CLI).
func TestClientDoesNotCallAFamilyTheHandshakeSaysIsNotOffered(t *testing.T) {
	type call struct {
		name       string
		capability string
		run        func(c *cockpit.Client) error
	}
	ctx := context.Background()
	calls := []call{
		{"SendBusMessages", cockpitapi.CapabilityBus, func(c *cockpit.Client) error {
			return c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{{ID: "m1", FromProject: "p", ToProject: "p"}})
		}},
		{"ListBusMessages", cockpitapi.CapabilityBus, func(c *cockpit.Client) error {
			_, err := c.ListBusMessages(ctx, cockpitapi.BusListParams{Project: "p"})
			return err
		}},
		{"ClaimBusMessage", cockpitapi.CapabilityBus, func(c *cockpit.Client) error { return c.ClaimBusMessage(ctx, "m1", "agent", 60) }},
		{"MarkBusRead", cockpitapi.CapabilityBus, func(c *cockpit.Client) error { return c.MarkBusRead(ctx, []string{"m1"}) }},
		{"ListRooms", cockpitapi.CapabilityRooms, func(c *cockpit.Client) error { _, err := c.ListRooms(ctx, "", false); return err }},
		{"ListClosedRooms", cockpitapi.CapabilityRooms, func(c *cockpit.Client) error { _, err := c.ListClosedRooms(ctx); return err }},
		{"GetRoom", cockpitapi.CapabilityRooms, func(c *cockpit.Client) error { _, err := c.GetRoom(ctx, "r1"); return err }},
		{"RelayClaim", cockpitapi.CapabilityRooms, func(c *cockpit.Client) error {
			_, err := c.RelayClaim(ctx, cockpitapi.RelayClaimRequest{MachineID: "ws-example-01"})
			return err
		}},
		{"RelayDone", cockpitapi.CapabilityRooms, func(c *cockpit.Client) error {
			return c.RelayDone(ctx, cockpitapi.RelayDonePayload{TurnID: 1, MachineID: "ws-example-01"})
		}},
		{"WaitRoom", cockpitapi.CapabilityRooms, func(c *cockpit.Client) error { _, err := c.WaitRoom(ctx, "seat", 1); return err }},
		{"RoomOwner", cockpitapi.CapabilityRoomsOwner, func(c *cockpit.Client) error {
			_, err := c.RoomOwner(ctx, cockpitapi.RoomOwnerClose, cockpitapi.RoomOwnerRequest{Room: "r1"})
			return err
		}},
		{"PushMemory", cockpitapi.CapabilityMemory, func(c *cockpit.Client) error { return c.PushMemory(ctx, store.Entry{ID: "e1", Title: "t"}) }},
		{"SearchFleetMemory", cockpitapi.CapabilityMemory, func(c *cockpit.Client) error { _, err := c.SearchFleetMemory(ctx, "q", "", 5); return err }},
		{"GetMemoryEntry", cockpitapi.CapabilityMemory, func(c *cockpit.Client) error { _, err := c.GetMemoryEntry(ctx, "e1"); return err }},
		{"ListNodes", cockpitapi.CapabilityFleetNodes, func(c *cockpit.Client) error { _, err := c.ListNodes(ctx); return err }},
		{"GetNode", cockpitapi.CapabilityFleetNodes, func(c *cockpit.Client) error { _, err := c.GetNode(ctx, "ws-example-01"); return err }},
		{"PushNode", cockpitapi.CapabilityFleetNodes, func(c *cockpit.Client) error { return c.PushNode(ctx, cockpitapi.NodePushRequest{}) }},
		{"GetFleetIndex", cockpitapi.CapabilityFleetIndex, func(c *cockpit.Client) error { _, err := c.GetFleetIndex(ctx); return err }},
	}
	all := []string{cockpitapi.CapabilityBus, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityMemory, cockpitapi.CapabilityFleetNodes, cockpitapi.CapabilityFleetIndex}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			srv := newCountingServer(t)
			dir := t.TempDir()
			env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok", "OPSKIT_COCKPIT_INGEST_TOKEN": "ingest-tok", "OPSKIT_COCKPIT_ADMIN_TOKEN": "admin-tok"}
			client := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, MachineID: "ws-example-01", DataDir: dir, TestMode: true,
				EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
			cache := func(caps ...string) {
				t.Helper()
				if err := cockpit.WriteMetaCache(dir, srv.URL, &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: "fleet", Capabilities: caps}, time.Now()); err != nil {
					t.Fatal(err)
				}
			}

			// Advertised by everything else but this family: not called.
			var others []string
			for _, c := range all {
				if c != tc.capability {
					others = append(others, c)
				}
			}
			cache(others...)
			err := tc.run(client)
			var ns *cockpit.NotServedError
			if !errors.As(err, &ns) || ns.Capability != tc.capability {
				t.Fatalf("%s with %q not advertised = %v, want *NotServedError for it", tc.name, tc.capability, err)
			}
			if srv.total() != 0 {
				t.Fatalf("%s reached the server %d time(s) although the handshake says %q is not offered", tc.name, srv.total(), tc.capability)
			}

			// Advertised: called (the fake answers 404, which stays a plain API error).
			cache(all...)
			if err := tc.run(client); srv.total() == 0 {
				t.Fatalf("%s with %q advertised did not call the server (err %v)", tc.name, tc.capability, err)
			}

			// No cache at all (first start) or a legacy server: called, as before.
			for _, legacyOrNone := range []func(){
				func() { _ = removeCache(dir) },
				func() { _ = cockpit.WriteMetaCache(dir, srv.URL, nil, time.Now()) },
			} {
				legacyOrNone()
				before := srv.total()
				_ = tc.run(client)
				if srv.total() == before {
					t.Fatalf("%s was not called with no handshake / a legacy one", tc.name)
				}
			}
		})
	}
}

func removeCache(dir string) error {
	return os.Remove(filepath.Join(dir, cockpit.MetaCacheFilename))
}

// Advertises is the strict reading: nil only for a full-form meta that lists
// the capability. A cache that lists it, or a fresh one that does not, decides
// with no request; a missing or stale cache is fetched once (here the server is
// legacy: a 404 on meta, which advertises nothing), at most once per process
// per HandshakeRefreshInterval, as every gate refreshes (decideWithRefresh).
func TestAdvertisesReadsTheCacheAndFetchesOnlyWhenItCannotSay(t *testing.T) {
	srv := newCountingServer(t)
	dir := t.TempDir()
	newClient := func() *cockpit.Client {
		return cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, DataDir: dir, TestMode: true,
			EnvLookup: func(string) (string, bool) { return "", false }})
	}
	client := newClient()
	ctx := context.Background()
	write := func(at time.Time, caps ...string) {
		t.Helper()
		if err := cockpit.WriteMetaCache(dir, srv.URL, &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: "fleet", Capabilities: caps}, at); err != nil {
			t.Fatal(err)
		}
	}
	notServed := func(err error) bool { return errors.Is(err, cockpit.ErrNotServed) }
	write(time.Now(), cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	if err := cockpit.Advertises(ctx, client, dir, cockpitapi.CapabilityRoomsOwner); err != nil || srv.total() != 0 {
		t.Fatalf("a cache that lists it: %v, %d request(s)", err, srv.total())
	}
	write(time.Now(), cockpitapi.CapabilityRooms)
	if err := cockpit.Advertises(ctx, client, dir, cockpitapi.CapabilityRoomsOwner); !notServed(err) || srv.total() != 0 {
		t.Fatalf("a fresh cache that does not list it: %v, %d request(s)", err, srv.total())
	}
	write(time.Now().Add(-2*cockpit.HandshakeRefreshInterval), cockpitapi.CapabilityRooms)
	if err := cockpit.Advertises(ctx, client, dir, cockpitapi.CapabilityRoomsOwner); !notServed(err) || srv.hits[cockpitapi.RouteMeta] != 1 {
		t.Fatalf("a stale cache: %v, meta fetched %d time(s), want once", err, srv.hits[cockpitapi.RouteMeta])
	}
	_ = removeCache(dir)
	if err := cockpit.Advertises(ctx, client, dir, cockpitapi.CapabilityRooms); !notServed(err) || srv.hits[cockpitapi.RouteMeta] != 1 {
		t.Fatalf("the same process again within the interval: %v, meta fetched %d time(s), want still once", err, srv.hits[cockpitapi.RouteMeta])
	}
	if err := cockpit.Advertises(ctx, newClient(), dir, cockpitapi.CapabilityRooms); !notServed(err) || srv.hits[cockpitapi.RouteMeta] != 2 {
		t.Fatalf("no cache, a legacy server, a new process: %v, meta fetched %d time(s)", err, srv.hits[cockpitapi.RouteMeta])
	}
}
