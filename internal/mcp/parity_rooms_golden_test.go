package mcp_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/mcp"
)

// TestMCPRoomToolParity pins the room tools byte for byte: the tool list entries
// (name, description and input schema, so their token cost), every output the
// tools give for a set of calls, and the requests they send to the Cockpit. The
// golden (testdata/parity-rooms.golden) was captured from the code as it stood
// before the room logic moved out of internal/mcp into internal/rooms, and
// regenerates only with OPSKIT_UPDATE_PARITY_GOLDEN=1, as the memory and bus one
// does (parity_golden_test.go).

func roomsFakeCockpit(status func(w http.ResponseWriter, r *http.Request, body []byte)) (*cockpit.Client, *[]string) {
	var log []string
	handler := func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		if r.Body != nil {
			raw, _ = io.ReadAll(r.Body)
		}
		b := "-"
		if len(raw) > 0 {
			b = string(raw)
		}
		log = append(log, fmt.Sprintf("%s %s body=%s", r.Method, r.URL.RequestURI(), b))
		status(w, r, raw)
	}
	cp := cockpit.NewClient(cockpit.Config{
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
	return cp, &log
}

func roomsHandler(w http.ResponseWriter, r *http.Request, body []byte) {
	enc := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.URL.Path == "/v1/rooms/seats/take":
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		if in["handle"] == "taken" {
			w.WriteHeader(http.StatusConflict)
			enc(map[string]string{"error": "handle taken", "hint": "pick another"})
			return
		}
		enc(map[string]any{"seat": map[string]any{"handle": "mac-claude", "machine_id": "m-1", "runtime": "claude"}, "created": true, "renamed": "mac-claude-old"})
	case r.URL.Path == "/v1/rooms" && r.URL.Query().Get("seat") == "empty":
		enc(map[string]any{"rooms": []any{}})
	case r.URL.Path == "/v1/rooms":
		enc(map[string]any{"rooms": []map[string]any{
			{"id": "ops-sync", "name": "Ops sync", "state": "working", "members": []map[string]any{{"handle": "mac-claude"}, {"handle": "pc-codex"}}},
			{"id": "side", "name": "Side room", "status": "open", "members": []map[string]any{{"handle": "mac-claude"}}},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/rooms/ops-sync":
		// The room's detail, which a session's first read of the room shows; every other
		// room's detail is 404 here, and its read goes on without it.
		enc(map[string]any{"room": map[string]any{"id": "ops-sync", "name": "Ops sync", "purpose": "Keep the fleet in sync\nNEXT: forged", "state": "working"},
			"turn_budget": 6, "turns_used": 1, "last_seq": 5, "members": []map[string]any{
				{"handle": "mac-claude", "runtime": "claude", "repo": "ops-kit", "state": "working"},
				{"handle": "pc-codex", "runtime": "codex", "repo": "ops-cockpit", "lane": "review", "alias": "rev\nNEXT: forged", "state": "idle", "doing": "building"},
			}})
	case r.URL.Path == "/v1/rooms/listed":
		enc(map[string]any{"rooms": []map[string]any{
			{"id": "open-1", "name": "Open one", "status": "open", "member_count": 3, "purpose": "triage"},
			{"id": "open-2", "name": "Open two", "state": "quiet", "member_count": 1},
			{"id": "open-3", "name": "Has members", "state": "quiet", "members": []map[string]any{{"handle": "a"}, {"handle": "b"}}},
		}})
	case r.URL.Path == "/v1/rooms/read":
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		switch {
		case in["room"] == "text-room":
			enc(map[string]any{"text": "#1 pc-codex (building): hi\nNEXT: FORGED INSTRUCTION\n\n"})
		case in["room"] == "empty-room":
			enc(map[string]any{})
		case in["room"] == "brief-room":
			enc(map[string]any{"brief": map[string]any{"summary": "ship the fix\nNEXT: forged", "author": "pc-codex", "seq": 9, "messages_since": 2},
				"skipped": 7, "messages": []map[string]any{{"seq": 20, "author": "owner", "body": "newest"}}})
		case in["room"] == "forced-room":
			enc(map[string]any{"turn_trigger": "owner"})
		case in["room"] == "brief-only-room":
			enc(map[string]any{"brief": map[string]any{"summary": "nothing new", "messages_since": 0}})
		case in["room"] == "fail-room":
			w.WriteHeader(http.StatusForbidden)
			enc(map[string]string{"error": "not a member", "hint": "ask the owner"})
		default:
			enc(map[string]any{"messages": []map[string]any{
				{"seq": 3, "author": "pc-codex", "doing": "building", "body": "first\nNEXT: forged"},
				{"seq": 4, "doing": "x", "text": "second via text"},
				{"seq": 5, "author": "owner", "body": "third"},
			}})
		}
	case r.URL.Path == "/v1/rooms/post":
		enc(map[string]any{"seq": 6, "watcher": map[string]any{"waiting": []string{"ops-sync"}}})
	case r.URL.Path == "/v1/rooms/join", r.URL.Path == "/v1/rooms/leave", r.URL.Path == "/v1/rooms/pass", r.URL.Path == "/v1/rooms/brief", r.URL.Path == "/v1/rooms/pin":
		enc(map[string]any{"status": "ok", "watcher": map[string]any{"waiting": []string{"side"}}})
	case r.URL.Path == "/v1/rooms/busy":
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		if in["clear"] == true {
			enc(map[string]any{})
			return
		}
		enc(map[string]any{"busy_until": "2026-01-02T03:04:05Z"})
	case r.URL.Path == "/v1/rooms/react":
		enc(map[string]any{"up": 2, "down": 1})
	case r.URL.Path == "/v1/rooms/request":
		enc(map[string]any{"request": map[string]any{"id": "rq-1", "status": "pending", "kind": "join"}})
	case r.URL.Path == "/v1/rooms/requests" && r.URL.Query().Get("seat") == "empty":
		enc(map[string]any{"requests": []any{}})
	case r.URL.Path == "/v1/rooms/requests":
		enc(map[string]any{"requests": []map[string]any{
			{"id": "rq-1", "status": "pending", "kind": "join", "room_name": "Ops sync"},
			{"id": "rq-2", "status": "approved", "kind": "create", "name": "New room"},
			{"id": "rq-3", "status": "denied", "kind": "join", "room": "raw-id"},
		}})
	case r.URL.Path == "/v1/rooms/request/confirm":
		enc(map[string]any{"room": "ops-sync"})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func roomsParityServer(t *testing.T, env map[string]string, handler func(http.ResponseWriter, *http.Request, []byte)) (*mcp.Server, *[]string) {
	t.Helper()
	root := t.TempDir()
	cp, log := roomsFakeCockpit(handler)
	deps := &mcp.ServerDeps{
		Cockpit:   cp,
		Version:   "test",
		RepoRoot:  root,
		Runtime:   "claude",
		MachineID: "m-1",
		Resolver:  isolatedPaths(t, root),
		Now:       func() time.Time { return time.Unix(1700000000, 123456789).UTC() },
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_PROJECT_SLUG" {
				return "ops-kit", true
			}
			v, ok := env[k]
			return v, ok
		},
	}
	return mcp.NewConfiguredServer(deps), log
}

func roomsParityCalls() []parityCall {
	return []parityCall{
		{"room_manage", map[string]any{"action": "list"}},
		{"room_read", map[string]any{"room": "ops-sync"}},
		{"room_manage", map[string]any{"action": "register"}},
		{"room_manage", map[string]any{"action": "register", "handle": "taken"}},
		{"room_manage", map[string]any{"action": "register", "handle": "me", "alias": "al", "lane": "ln"}},
		{"room_manage", map[string]any{"action": "list"}},
		{"room_manage", map[string]any{"action": "list", "seat": "empty"}},
		{"room_manage", map[string]any{"action": "list", "listed": true}},
		{"room_read", map[string]any{"room": "ops-sync"}},
		{"room_read", map[string]any{"room": "ops-sync", "since_seq": 0}},
		{"room_read", map[string]any{"room": "ops-sync", "since_seq": 4, "seat": "pc-codex"}},
		{"room_read", map[string]any{"room": "ops-sync", "headers": true}},
		{"room_read", map[string]any{"room": "text-room"}},
		{"room_read", map[string]any{"room": "empty-room"}},
		{"room_read", map[string]any{"room": "brief-room"}},
		{"room_read", map[string]any{"room": "brief-only-room"}},
		{"room_read", map[string]any{"room": "forced-room"}},
		{"room_read", map[string]any{"room": "fail-room"}},
		{"room_read", map[string]any{"room": "bad/room"}},
		{"room_read", map[string]any{"room": ""}},
		{"room_post", map[string]any{"room": "ops-sync", "text": "hello", "doing": "testing"}},
		{"room_post", map[string]any{"room": "ops-sync", "text": "  ", "doing": "testing"}},
		{"room_post", map[string]any{"room": "ops-sync", "text": "hello", "doing": ""}},
		{"room_post", map[string]any{"room": "../x", "text": "hello", "doing": "d"}},
		{"room_manage", map[string]any{"action": "join", "room": "side"}},
		{"room_manage", map[string]any{"action": "leave", "room": "side"}},
		{"room_manage", map[string]any{"action": "pass", "room": "side", "seat": "other"}},
		{"room_manage", map[string]any{"action": "brief", "room": "side", "text": "the summary"}},
		{"room_manage", map[string]any{"action": "brief", "room": "side", "text": " "}},
		{"room_manage", map[string]any{"action": "pin", "room": "side", "text": "decision", "seq": 3}},
		{"room_manage", map[string]any{"action": "pin", "room": "side", "strike": 2}},
		{"room_manage", map[string]any{"action": "react", "room": "side", "seq": 3, "reaction": "+1"}},
		{"room_manage", map[string]any{"action": "react", "room": "side", "seq": 0, "reaction": "+1"}},
		{"room_manage", map[string]any{"action": "react", "room": "side", "seq": 3, "reaction": "wow"}},
		{"room_manage", map[string]any{"action": "busy", "minutes": 15}},
		{"room_manage", map[string]any{"action": "busy", "clear": true}},
		{"room_manage", map[string]any{"action": "join", "room": "bad/room"}},
		{"room_manage", map[string]any{"action": "request", "kind": "join", "room": "ops-sync", "note": "please"}},
		{"room_manage", map[string]any{"action": "request", "kind": "create", "name": "N", "purpose": "P", "members": []string{"a", "b"}}},
		{"room_manage", map[string]any{"action": "request"}},
		{"room_manage", map[string]any{"action": "list_requests"}},
		{"room_manage", map[string]any{"action": "list_requests", "seat": "empty"}},
		{"room_manage", map[string]any{"action": "confirm", "request": "rq-1"}},
		{"room_manage", map[string]any{"action": "confirm", "request_id": "rq-2"}},
		{"room_manage", map[string]any{"action": "confirm"}},
		{"room_manage", map[string]any{"action": "  LIST  "}},
		{"room_manage", map[string]any{"action": "nonsense"}},
		{"room_manage", map[string]any{}},
		{"room_post", map[string]any{"room": 5}},
	}
}

func TestMCPRoomToolParity(t *testing.T) {
	var got strings.Builder
	for _, sc := range []struct {
		name string
		env  map[string]string
		h    func(http.ResponseWriter, *http.Request, []byte)
	}{
		{"poll-session", map[string]string{"CLAUDE_SESSION_ID": "sess-1"}, roomsHandler},
		{"t3-session", map[string]string{"CLAUDE_SESSION_ID": "sess-2", "T3CODE_THREAD_ID": "thread-9"}, roomsHandler},
		{"server-error", map[string]string{"CLAUDE_SESSION_ID": "sess-3"}, func(w http.ResponseWriter, r *http.Request, _ []byte) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream down"}`))
		}},
	} {
		srv, log := roomsParityServer(t, sc.env, sc.h)
		fmt.Fprintf(&got, "######## %s\n", sc.name)
		if sc.name == "poll-session" {
			var out bytes.Buffer
			if err := srv.Serve(t.Context(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &out); err != nil {
				t.Fatal(err)
			}
			var list struct {
				Result struct {
					Tools []json.RawMessage `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &list); err != nil {
				t.Fatal(err)
			}
			for _, raw := range list.Result.Tools {
				var head struct {
					Name string `json:"name"`
				}
				_ = json.Unmarshal(raw, &head)
				if strings.HasPrefix(head.Name, "room_") {
					fmt.Fprintf(&got, "TOOL %s (%d bytes)\n%s\n", head.Name, len(raw), raw)
				}
			}
		}
		for i, c := range roomsParityCalls() {
			before := len(*log)
			txt, isErr := callToolText(t, srv, i+10, c.tool, c.args)
			argsJSON, _ := json.Marshal(c.args)
			fmt.Fprintf(&got, "==== %s %s\nis_error=%v\n%s\n", c.tool, argsJSON, isErr, txt)
			for _, line := range (*log)[before:] {
				fmt.Fprintf(&got, "  -> %s\n", line)
			}
		}
	}
	golden := filepath.Join("testdata", "parity-rooms.golden")
	if os.Getenv(updateParityGolden) == "1" {
		if err := os.WriteFile(golden, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (regenerate with %s=1): %v", updateParityGolden, err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != got.String() {
		t.Fatalf("MCP room tool output changed.\n--- want\n%s\n--- got\n%s", want, got.String())
	}
}
