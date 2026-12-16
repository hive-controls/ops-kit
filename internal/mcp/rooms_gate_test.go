package mcp_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/mcp"
)

func hasTool(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// The room tools are the one Cockpit-backed tool set the MCP server registers
// conditionally. The tool list follows the daemon's cached handshake, read from
// the file at server construction, with no network call; with no cache, or a
// cache that does not rule rooms out, it is the list a Cockpit-configured
// machine has always had.
func TestRoomToolsFollowTheCachedHandshake(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()

	meta := func(server string, caps ...string) *cockpitapi.Meta {
		return &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: server, Mode: cockpitapi.MetaModeFleet, Capabilities: caps}
	}
	other := meta("2.0.0", cockpitapi.CapabilityBus)
	other.ContractVersion = "9.0"
	cases := []struct {
		name      string
		write     bool
		meta      *cockpitapi.Meta // nil with write = a cached legacy server
		wantRooms bool
	}{
		{"no cache: today's list", false, nil, true},
		{"legacy cache: today's list", true, nil, true},
		{"short-form cache says nothing about capabilities", true, meta("", ""), true},
		{"incompatible contract: today's list", true, other, true},
		{"full meta advertising rooms", true, meta("2.0.0", cockpitapi.CapabilityBus, "rooms"), true},
		{"full meta without rooms (a step-3 server)", true, meta("2.0.0", cockpitapi.CapabilityBus, cockpitapi.CapabilityMemory), false},
		{"full meta with no capabilities at all", true, meta("2.0.0"), false},
	}
	for _, c := range cases {
		root := t.TempDir()
		res := isolatedPaths(t, root)
		if c.write {
			dataDir, err := res.DataDir()
			if err != nil {
				t.Fatal(err)
			}
			if c.meta != nil && c.meta.ServerVersion == "" {
				c.meta.Capabilities = nil
			}
			if err := cockpit.WriteMetaCache(dataDir, srv.URL, c.meta, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		client := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, EnvLookup: func(string) (string, bool) { return "", false }})
		names := mcp.NewConfiguredServer(&mcp.ServerDeps{Version: "test", RepoRoot: root, Resolver: res, Cockpit: client, EnvLookup: func(string) (string, bool) { return "", false }}).ToolNames()
		for _, tool := range []string{"room_read", "room_post", "room_manage"} {
			if got := hasTool(names, tool); got != c.wantRooms {
				t.Errorf("%s: %s registered = %v, want %v", c.name, tool, got, c.wantRooms)
			}
		}
		// Every other tool is unaffected.
		for _, tool := range []string{"search_memory", "get_memory_entry", "check_messages", "bus_manage", "send_message"} {
			if !hasTool(names, tool) {
				t.Errorf("%s: %s must always be registered", c.name, tool)
			}
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("building the tool list made %d network requests; it must read only the cache file", requests.Load())
	}
}

func TestRoomToolsAreAbsentWithoutACockpitRegardlessOfCache(t *testing.T) {
	root := t.TempDir()
	res := isolatedPaths(t, root)
	names := mcp.NewConfiguredServer(&mcp.ServerDeps{Version: "test", RepoRoot: root, Resolver: res, EnvLookup: func(string) (string, bool) { return "", false }}).ToolNames()
	if hasTool(names, "room_read") {
		t.Fatalf("no Cockpit configured: room tools must not be registered: %v", names)
	}
}

// ops_fleet include_health says whether the Cockpit is reachable. It asks the
// handshake route, which every server answers, and not a rooms route, so a
// Cockpit that does not offer rooms (or a legacy one answering 404 on meta) is
// not reported degraded and no rooms route is called.
func TestOpsFleetHealthProbesTheHandshakeNotARoomsRoute(t *testing.T) {
	var metaHits, roomsHits atomic.Int32
	meta := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case cockpitapi.RouteMeta:
			metaHits.Add(1)
			w.WriteHeader(meta)
			if meta == http.StatusOK {
				_, _ = w.Write([]byte(`{"contract_version":"1.4","mode":"fleet"}`))
			}
		default:
			roomsHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	res := isolatedPaths(t, root)
	client := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, TestMode: true, EnvLookup: func(string) (string, bool) { return "", false }})
	server := mcp.NewConfiguredServer(&mcp.ServerDeps{Version: "test", RepoRoot: root, Resolver: res, Cockpit: client, EnvLookup: func(string) (string, bool) { return "", false }})

	txt, isErr := callToolText(t, server, 1, "ops_fleet", map[string]any{"include_health": true})
	if isErr || !strings.Contains(txt, "Cockpit connectivity: reachable") {
		t.Fatalf("a server answering meta must read reachable (err %v):\n%s", isErr, txt)
	}
	meta = http.StatusNotFound // a legacy server: no meta, still reachable
	if txt, _ = callToolText(t, server, 2, "ops_fleet", map[string]any{"include_health": true}); !strings.Contains(txt, "Cockpit connectivity: reachable") {
		t.Fatalf("a legacy server (404 on meta) is reachable:\n%s", txt)
	}
	meta = http.StatusInternalServerError
	if txt, _ = callToolText(t, server, 3, "ops_fleet", map[string]any{"include_health": true}); !strings.Contains(txt, "Cockpit connectivity: degraded") {
		t.Fatalf("a failing server is degraded:\n%s", txt)
	}
	if roomsHits.Load() != 0 {
		t.Fatalf("the health probe called %d non-handshake route(s)", roomsHits.Load())
	}
}

// A claim, completion or release the Cockpit refuses because the session has no
// agent name says how to fix it, in every lifecycle action.
func TestBusLifecycleTellsAnAgentlessSessionToRegisterFirst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == cockpitapi.RouteBusMessages:
			_, _ = w.Write([]byte(`{"messages":[{"id":"abcdef01-0000-0000-0000-000000000000","to_project":"p","subject":"s","status":"unread"}]}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/bus/"):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"agent is required: plain text of at most 128 bytes"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	res := isolatedPaths(t, root)
	client := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, MachineID: "ws-example-01", TestMode: true,
		EnvLookup: func(k string) (string, bool) {
			return "tok-test", k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN"
		}})
	server := mcp.NewConfiguredServer(&mcp.ServerDeps{Version: "test", RepoRoot: root, Resolver: res, Cockpit: client, EnvLookup: func(string) (string, bool) { return "", false }})
	for i, action := range []string{"claim", "complete", "fail", "release"} {
		txt, isErr := callToolText(t, server, i+1, "bus_manage", map[string]any{"action": action, "id": "abcdef01"})
		if !isErr || !strings.Contains(txt, "agent is required") || !strings.Contains(txt, "bus_manage action=register_agent") {
			t.Errorf("%s = (%v) %q, want the server's sentence plus how to register first", action, isErr, txt)
		}
	}
}
