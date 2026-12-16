package mcp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/store"
)

// updateParityGolden regenerates testdata/parity-memory-bus.golden. The golden
// was first captured from the code as it stood before the memory and bus read
// logic moved out of internal/mcp, so it pins the MCP tool output byte for byte
// across that move: same inputs, same text, same error flag.
//
// The two test-only golden switches are this one and
// OPSKIT_UPDATE_ENVELOPE_GOLDEN=1 (cmd/opskit, testdata/envelope-golden). Use
// neither to make a failing test pass without reading the diff.
const updateParityGolden = "OPSKIT_UPDATE_PARITY_GOLDEN"

type parityCall struct {
	tool string
	args map[string]any
}

type parityScenario struct {
	name  string
	build func(t *testing.T) *mcp.Server
	calls []parityCall
}

func parityCockpit(handler func(w http.ResponseWriter, r *http.Request)) *cockpit.Client {
	return cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler(rec, req)
			return rec.Result(), nil
		})},
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "tok", true
			}
			return "", false
		},
		TestMode: true,
	})
}

func parityFleetHandler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/memory/search":
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{
			{"id": "fleet-copy-of-shared", "origin_id": "shared-2222", "title": "Shared Fleet Pattern", "repo": "ops-kit",
				"summary": "Synced across machines", "action": "pattern", "machine_label": "mac-studio", "score": 0.92},
			{"id": "collector-dup-1", "title": "Cross-Machine Collector Note", "repo": "example-app",
				"summary": "Concise ruling summary", "action": "memory-native-file", "machine_label": "gpu-workstation", "score": 0.85,
				"body": "Collector body text"},
			{"id": "collector-dup-2", "title": "Cross-Machine Collector Note", "repo": "example-app",
				"action": "memory-file", "machine_label": "gpu-workstation", "score": 0.80},
			{"id": "superseded-9999", "title": "Superseded Collector Note", "repo": "ops-kit",
				"summary": "Should be hidden", "action": "memory-file", "superseded_by": "newer-id", "score": 0.99},
			{"id": "fleet-only-aaaa1111", "origin_id": "orig-aaaa", "title": "Fleet Only Decision", "repo": "ops-kit",
				"summary": "Fleet only MemoryGuard summary", "narrative": "Fleet narrative", "body": "Fleet body", "action": "decision",
				"machine_id": "box-7", "score": 0.5},
		}})
	case "/v1/bus/messages":
		id := r.URL.Query().Get("id")
		all := []map[string]any{
			{"id": "fleet-msg-0001-aaaa", "from_project": "peer-app", "to_project": "ops-kit", "kind": "handoff", "subject": "Fleet handoff",
				"body": "fleet body one", "created_at": "2026-01-02T03:04:05Z", "status": "unread"},
			{"id": "fleet-msg-0002-bbbb", "from_project": "peer-app", "to_project": "ops-kit", "kind": "note", "subject": "Fleet read note",
				"body": "fleet body two", "created_at": "2026-01-02T03:05:05Z", "status": "done", "read_at": "2026-01-02T04:00:00Z"},
		}
		var out []map[string]any
		for _, m := range all {
			if id == "" || m["id"] == id {
				out = append(out, m)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": out})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// parityCreatedAt is the creation time of every seeded memory entry, read from
// the clock once for the whole test binary. Search ranks by recency (an entry
// created a second later outranks one with the same text, whatever its id), and
// WriteEntry stamps created_at to the second from the wall clock, so entries
// seeded without a time land either side of a second boundary now and then and
// two equal-text entries swap places in the golden. One shared time makes every
// pair tie, and a tie is ranked by id. It is an hour back so that no stamp
// WriteEntry takes itself can equal it (TestParityMemorySeedDoesNotReadTheWallClock
// relies on that), which leaves the printed scores at 1.00: the decay over an
// hour is below the rounding of %.2f.
var parityCreatedAt = time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)

func parityMemory(t *testing.T, root string) *store.MemoryStore {
	t.Helper()
	mem, err := store.OpenMemoryStore(filepath.Join(root, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close() })
	for _, e := range []store.Entry{
		{ID: "local-only-1111", Project: "ops-kit", Kind: "decision", Title: "Local Guardrail Rule", Summary: "Short MemoryGuard local summary",
			Body: "Detailed body for local guardrail", Tags: []string{"guard", "rule"}, ThreadID: "thr-1"},
		{ID: "shared-2222", Project: "ops-kit", Kind: "pattern", Title: "Shared Fleet Pattern", Summary: "MemoryGuard synced across machines",
			Body: "Full shared pattern body"},
		{ID: "global-3333", Kind: "note", Title: "Global Note", Summary: "MemoryGuard global", Body: "Global body"},
		{ID: "ambig-4441", Project: "ops-kit", Title: "Ambiguous One", Summary: "MemoryGuard ambiguous", Body: "a"},
		{ID: "ambig-4442", Project: "ops-kit", Title: "Ambiguous Two", Summary: "MemoryGuard ambiguous", Body: "b"},
	} {
		e.CreatedAt = parityCreatedAt
		if _, err := mem.WriteEntry(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	return mem
}

// TestParityMemorySeedDoesNotReadTheWallClock fails when a seeded entry is
// stamped by the wall clock: that is what let the two "Ambiguous" entries swap
// places in the golden whenever a second boundary fell between their writes.
func TestParityMemorySeedDoesNotReadTheWallClock(t *testing.T) {
	mem := parityMemory(t, t.TempDir())
	for _, id := range []string{"local-only-1111", "shared-2222", "global-3333", "ambig-4441", "ambig-4442"} {
		e, err := mem.GetEntry(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if e.CreatedAt != parityCreatedAt {
			t.Errorf("%s: created_at = %q, want the fixed %q", id, e.CreatedAt, parityCreatedAt)
		}
	}
}

func parityMessages(t *testing.T, root string) *store.MessageStore {
	t.Helper()
	ms, err := store.OpenMessageStore(filepath.Join(root, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	for _, m := range []store.Message{
		{ID: "local-msg-0001-aaaa", FromProject: "ops-kit", ToProject: "ops-kit", Kind: "note", Subject: "Local note", Body: "local body", CreatedAt: "2026-01-01T00:00:00Z"},
		{ID: "local-msg-0002-bbbb", FromProject: "ops-kit", ToProject: "ops-kit", Kind: "decision", Subject: "Local read decision", Body: "local read body",
			CreatedAt: "2026-01-01T00:01:00Z", ReadAt: "2026-01-01T00:02:00Z"},
	} {
		if _, err := ms.Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
	return ms
}

func paritySrv(t *testing.T, deps *mcp.ServerDeps, root string) *mcp.Server {
	t.Helper()
	deps.Version = "test"
	deps.RepoRoot = root
	deps.Runtime = "claude"
	deps.Resolver = isolatedPaths(t, root)
	deps.EnvLookup = func(k string) (string, bool) {
		if k == "OPSKIT_PROJECT_SLUG" {
			return "ops-kit", true
		}
		return "", false
	}
	return mcp.NewConfiguredServer(deps)
}

func parityScenarios() []parityScenario {
	searchCalls := []parityCall{
		{"search_memory", map[string]any{"query": "MemoryGuard"}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "limit": 2}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "project": "ops-kit", "max_chars": 260}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "tag": "guard"}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "thread": "thr-1"}},
		{"search_memory", map[string]any{"query": "nothing-matches-this-zzz"}},
		{"search_memory", map[string]any{"query": "   "}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "max_chars": 0}},
		{"get_memory_entry", map[string]any{"id": "local-only-1111"}},
		{"get_memory_entry", map[string]any{"id": "local-only"}},
		{"get_memory_entry", map[string]any{"id": "ambig-444"}},
		{"get_memory_entry", map[string]any{"id": "no-such-entry"}},
		{"get_memory_entry", map[string]any{"id": "../escape"}},
	}
	fleetCalls := []parityCall{
		{"get_memory_entry", map[string]any{"id": "fleet-only-aaaa1111"}}, // cold cache: must not hit the network
		{"search_memory", map[string]any{"query": "MemoryGuard", "fleet": true}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "fleet": true, "limit": 3}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "fleet": true, "tag": "guard"}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "fleet": true, "max_chars": 300}},
		{"search_memory", map[string]any{"query": "MemoryGuard", "fleet": false}},
		{"get_memory_entry", map[string]any{"id": "fleet-only-aaaa1111"}},
		{"get_memory_entry", map[string]any{"id": "orig-aaaa"}},
		{"get_memory_entry", map[string]any{"id": "fleet-only"}},
		{"get_memory_entry", map[string]any{"id": "collector-dup-1"}},
		{"get_memory_entry", map[string]any{"id": "collector-dup"}},
		{"get_memory_entry", map[string]any{"id": "shared-2222"}},
		{"get_memory_entry", map[string]any{"id": "superseded-9999"}},
	}
	busCalls := []parityCall{
		{"bus_manage", map[string]any{"action": "get", "id": "fleet-msg-0001-aaaa"}},
		{"bus_manage", map[string]any{"action": "get", "id": "fleet-msg-0002-bbbb"}},
		{"bus_manage", map[string]any{"action": "get", "id": "fleet-msg-0001"}},
		{"bus_manage", map[string]any{"action": "get", "id": "local-msg-0001-aaaa"}},
		{"bus_manage", map[string]any{"action": "get", "id": "local-msg-0002"}},
		{"bus_manage", map[string]any{"action": "get", "id": "nope-nope"}},
		{"bus_manage", map[string]any{"action": "get", "id": "bad/id"}},
		{"bus_manage", map[string]any{"action": "get", "ids": []string{"a", "b"}}},
		{"check_messages", map[string]any{"project": "ops-kit"}},
		{"check_messages", map[string]any{"project": "ops-kit", "include_read": true}},
		{"check_messages", map[string]any{"project": "ops-kit", "status": "all"}},
	}
	return []parityScenario{
		{name: "memory-local-only", calls: searchCalls, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			return paritySrv(t, &mcp.ServerDeps{Memory: parityMemory(t, root)}, root)
		}},
		{name: "memory-local-plus-fleet", calls: fleetCalls, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			return paritySrv(t, &mcp.ServerDeps{Memory: parityMemory(t, root), Cockpit: parityCockpit(parityFleetHandler)}, root)
		}},
		{name: "memory-fleet-only-nil-store", calls: []parityCall{
			{"search_memory", map[string]any{"query": "MemoryGuard", "fleet": true}},
			{"get_memory_entry", map[string]any{"id": "fleet-only-aaaa1111"}},
			{"get_memory_entry", map[string]any{"id": "missing-when-nil-store"}},
			{"search_memory", map[string]any{"query": "MemoryGuard"}},
		}, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			return paritySrv(t, &mcp.ServerDeps{Cockpit: parityCockpit(parityFleetHandler)}, root)
		}},
		{name: "memory-fleet-default-and-failure", calls: []parityCall{
			{"search_memory", map[string]any{"query": "MemoryGuard"}},
			{"search_memory", map[string]any{"query": "MemoryGuard", "limit": 1}},
		}, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			cp := cockpit.NewClient(cockpit.Config{
				APIURL: "http://127.0.0.1:8090", IngestURL: "http://127.0.0.1:8091",
				FleetSearchDefault: true,
				HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					rec := httptest.NewRecorder()
					rec.WriteHeader(http.StatusInternalServerError)
					_ = json.NewEncoder(rec).Encode(map[string]string{"error": "boom"})
					return rec.Result(), nil
				})},
				EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" },
				TestMode:  true,
			})
			return paritySrv(t, &mcp.ServerDeps{Memory: parityMemory(t, root), Cockpit: cp}, root)
		}},
		{name: "bus-local-only", calls: busCalls, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			return paritySrv(t, &mcp.ServerDeps{Messages: parityMessages(t, root)}, root)
		}},
		{name: "bus-fleet-and-local", calls: busCalls, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			return paritySrv(t, &mcp.ServerDeps{Messages: parityMessages(t, root), Cockpit: parityCockpit(parityFleetHandler)}, root)
		}},
		{name: "bus-fleet-client-error", calls: busCalls[:3], build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			cp := parityCockpit(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "no"})
			})
			return paritySrv(t, &mcp.ServerDeps{Messages: parityMessages(t, root), Cockpit: cp}, root)
		}},
		{name: "bus-fleet-server-error-falls-back-to-local", calls: []parityCall{
			{"bus_manage", map[string]any{"action": "get", "id": "local-msg-0001-aaaa"}},
			{"bus_manage", map[string]any{"action": "get", "id": "fleet-msg-0001-aaaa"}},
			{"check_messages", map[string]any{"project": "ops-kit"}},
		}, build: func(t *testing.T) *mcp.Server {
			root := t.TempDir()
			cp := parityCockpit(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
			})
			return paritySrv(t, &mcp.ServerDeps{Messages: parityMessages(t, root), Cockpit: cp}, root)
		}},
	}
}

// TestMCPMemoryAndBusToolOutputParity runs every scenario and compares the
// tool results with the golden captured from the pre-move code.
func TestMCPMemoryAndBusToolOutputParity(t *testing.T) {
	var got strings.Builder
	for _, sc := range parityScenarios() {
		srv := sc.build(t)
		fmt.Fprintf(&got, "######## %s\n", sc.name)
		for i, c := range sc.calls {
			txt, isErr := callToolText(t, srv, i+1, c.tool, c.args)
			argsJSON, _ := json.Marshal(c.args)
			fmt.Fprintf(&got, "==== %s %s\nis_error=%v\n%s\n", c.tool, argsJSON, isErr, txt)
		}
	}
	golden := filepath.Join("testdata", "parity-memory-bus.golden")
	if os.Getenv(updateParityGolden) == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (regenerate with %s=1): %v", updateParityGolden, err)
	}
	if string(want) != got.String() {
		t.Fatalf("MCP memory/bus tool output changed.\n--- want\n%s\n--- got\n%s", want, got.String())
	}
}
