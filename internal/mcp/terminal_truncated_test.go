package mcp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/store"
)

// K8: text a tool returns that came from elsewhere is made terminal-safe, and
// text with nothing unsafe in it is not touched at all (its exact form is pinned
// by the parity goldens), not even by trimming.
func TestMCPTextOutputIsTerminalSafeAndOtherwiseByteIdentical(t *testing.T) {
	root := t.TempDir()
	mem, err := store.OpenMemoryStore(filepath.Join(root, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	ms, err := store.OpenMessageStore(filepath.Join(root, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()
	ctx := context.Background()
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "plain-0001", Title: "Plain", Body: "ends with newlines\n\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "evil-0001", Title: "Evil\x1b[2J", Summary: "s", Body: "line\u202eone\nline two\x07"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Send(ctx, store.Message{ID: "msg-evil-0001", ToProject: "ops-kit", Subject: "Subject\x1b]0;x\x07", Body: "body\u200b text\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Send(ctx, store.Message{ID: "msg-plain-0001", ToProject: "ops-kit", Subject: "Plain subject", Body: "body\n"}); err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version: "test", RepoRoot: root, Runtime: "claude", Resolver: isolatedPaths(t, root), Memory: mem, Messages: ms,
		EnvLookup:       func(string) (string, bool) { return "", false },
		InspectAncestry: func() ([]proctree.Ancestor, error) { return nil, nil },
	})
	unsafe := "\x1b\x07\u202e\u200b"

	// Safe output: exactly what the formatter produces, trailing newlines included.
	txt, _ := callToolText(t, srv, 1, "get_memory_entry", map[string]any{"id": "plain-0001"})
	if !strings.HasSuffix(txt, "ends with newlines\n\n") {
		t.Fatalf("a safe entry was altered: %q", txt)
	}
	txt, _ = callToolText(t, srv, 2, "bus_manage", map[string]any{"action": "get", "id": "msg-plain-0001"})
	if !strings.HasSuffix(txt, "body\n") {
		t.Fatalf("a safe message was altered: %q", txt)
	}

	// Unsafe output loses its control and format characters but keeps its lines.
	txt, _ = callToolText(t, srv, 3, "get_memory_entry", map[string]any{"id": "evil-0001"})
	if strings.ContainsAny(txt, unsafe) || !strings.Contains(txt, "lineone\nline two") {
		t.Fatalf("entry not sanitised: %q", txt)
	}
	txt, _ = callToolText(t, srv, 4, "bus_manage", map[string]any{"action": "get", "id": "msg-evil-0001"})
	if strings.ContainsAny(txt, unsafe) || !strings.Contains(txt, "body text") {
		t.Fatalf("message not sanitised: %q", txt)
	}
	txt, _ = callToolText(t, srv, 5, "search_memory", map[string]any{"query": "Evil"})
	if strings.ContainsAny(txt, unsafe) || !strings.Contains(txt, "Evil") {
		t.Fatalf("search not sanitised: %q", txt)
	}
}

// A hit the server shortened is never presented as the entry: get_memory_entry
// fetches the whole entry by id; a whole hit is answered from the cache with no
// request.
func TestGetMemoryEntryFetchesByIDWhenTheCachedHitIsTruncated(t *testing.T) {
	root := t.TempDir()
	var fetches atomic.Int32
	failFetch := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/memory/search":
			_ = json.NewEncoder(w).Encode(cockpitapi.FleetMemorySearchResponse{Results: []cockpitapi.FleetMemoryHit{
				{ID: "short-1111", Title: "Short", Repo: "ops-kit", Body: "BEGIN-ONLY", Truncated: true, MachineLabel: "box", Score: 0.9},
				{ID: "whole-2222", Title: "Whole", Repo: "ops-kit", Body: "the whole body", MachineLabel: "box", Score: 0.8},
			}})
		case r.URL.Path == "/v1/memory/short-1111":
			fetches.Add(1)
			if failFetch {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "short-1111", Title: "Short", Repo: "ops-kit", Body: "BEGIN-ONLY and then the rest of the entry", MachineLabel: "box"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	cp := cockpit.NewClient(cockpit.Config{
		APIURL: srv.URL, IngestURL: srv.URL, TestMode: true,
		EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" },
	})
	d := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version: "test", RepoRoot: root, Runtime: "claude", Resolver: isolatedPaths(t, root), Cockpit: cp,
		EnvLookup:       func(string) (string, bool) { return "", false },
		InspectAncestry: func() ([]proctree.Ancestor, error) { return nil, nil },
	})
	txt, isErr := callToolText(t, d, 1, "search_memory", map[string]any{"query": "Short", "fleet": true})
	if isErr || !strings.Contains(txt, "[truncated") {
		t.Fatalf("search text must mark the truncated hit: %q", txt)
	}
	if strings.Count(txt, "[truncated") != 1 {
		t.Fatalf("only the truncated hit is marked: %q", txt)
	}

	if txt, isErr = callToolText(t, d, 2, "get_memory_entry", map[string]any{"id": "whole-2222"}); isErr || !strings.Contains(txt, "the whole body") || fetches.Load() != 0 {
		t.Fatalf("a whole hit answers from the cache: (%v, %q, %d fetches)", isErr, txt, fetches.Load())
	}
	txt, isErr = callToolText(t, d, 3, "get_memory_entry", map[string]any{"id": "short-1111"})
	if isErr || !strings.Contains(txt, "and then the rest of the entry") || fetches.Load() != 1 {
		t.Fatalf("a truncated hit is fetched by id: (%v, %q, %d fetches)", isErr, txt, fetches.Load())
	}

	// If the fetch fails the truncated text is not served as the entry.
	failFetch = true
	txt, isErr = callToolText(t, d, 4, "get_memory_entry", map[string]any{"id": "short-1111"})
	if !isErr || strings.Contains(txt, "BEGIN-ONLY") || !strings.Contains(txt, "truncated") {
		t.Fatalf("a failed fetch must be an error, not the shortened hit: (%v, %q)", isErr, txt)
	}
}
