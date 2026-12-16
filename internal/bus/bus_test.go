package bus_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body any) *http.Response {
	raw, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(raw))),
	}
}

func TestSendFailClosedAndInboxParity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = msgStore.Close() }()

	// Fail closed when from_project is empty or unsafe.
	for _, badFrom := range []string{"", "   ", "../escape", "bad/slash", "-leading"} {
		if _, err := bus.Send(ctx, msgStore, nil, bus.SendInput{
			FromProject: badFrom,
			ToProject:   "target-repo",
			Subject:     "hi",
		}); err == nil {
			t.Fatalf("expected fail-closed error for from_project=%q", badFrom)
		}
	}
	for _, badTo := range []string{"", ".", "..", "a/b", "-flag"} {
		if _, err := bus.Send(ctx, msgStore, nil, bus.SendInput{
			FromProject: "ops-kit",
			ToProject:   badTo,
			Subject:     "hi",
		}); err == nil {
			t.Fatalf("expected fail-closed error for to_project=%q", badTo)
		}
	}
	if _, err := bus.Send(ctx, msgStore, nil, bus.SendInput{
		FromProject: "ops-kit",
		ToProject:   "target-repo",
		ToAgent:     "bad/agent",
		Subject:     "hi",
	}); err == nil {
		t.Fatal("expected invalid to_agent error")
	}

	// Offline send succeeds and renders LOCAL-ONLY.
	offRes, err := bus.Send(ctx, msgStore, nil, bus.SendInput{
		FromProject: "ops-kit",
		ToProject:   "repo-a",
		Subject:     "Offline notice",
		Body:        "Stored in SQLite",
	})
	if err != nil {
		t.Fatalf("offline bus.Send: %v", err)
	}
	if offRes.Synced || offRes.DeliverySummary() != "LOCAL-ONLY" {
		t.Fatalf("unexpected offline delivery: %+v", offRes)
	}

	// Online Cockpit send marks synced and merges fleet + broadcasts cleanly.
	var pushedCount int
	client := cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/messages":
				pushedCount++
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			case r.Method == http.MethodGet && r.URL.Path == "/v1/bus/messages":
				return jsonResponse(http.StatusOK, map[string]any{
					"messages": []map[string]any{
						{
							"id":           "fleet-broadcast-1",
							"from_project": "repo-b",
							"to_project":   "repo-a",
							"kind":         "note",
							"subject":      "Broadcast",
							"created_at":   "2099-01-01T00:00:00Z",
							"status":       "unread",
						},
						{
							"id":           "fleet-other-agent-1",
							"from_project": "repo-b",
							"to_project":   "repo-a",
							"to_agent":     "other-agent",
							"kind":         "note",
							"subject":      "Filtered out",
							"created_at":   "2099-01-01T00:00:01Z",
							"status":       "unread",
						},
					},
				}), nil
			default:
				return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
			}
		})},
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "tok", true
			}
			return "", false
		},
		TestMode: true,
	})

	onRes, err := bus.Send(ctx, msgStore, client, bus.SendInput{
		FromProject: "ops-kit",
		ToProject:   "repo-a",
		Kind:        "handoff",
		Subject:     "Ready on fleet",
		FromAgent:   "ops-kit",
	})
	if err != nil {
		t.Fatalf("online bus.Send: %v", err)
	}
	if !onRes.Synced || onRes.DeliverySummary() != "FLEET-OK" {
		t.Fatalf("unexpected online delivery: %+v", onRes)
	}
	if pushedCount == 0 {
		t.Fatal("expected Cockpit POST /v1/bus/messages call")
	}

	inboxRes, err := bus.Inbox(ctx, msgStore, client, bus.InboxFilter{
		Project: "repo-a",
		Agent:   "codex",
	})
	if err != nil {
		t.Fatalf("bus.Inbox: %v", err)
	}
	text := inboxRes.FormatText()
	if !strings.Contains(text, "Broadcast") || strings.Contains(text, "Filtered out") {
		t.Fatalf("expected unaddressed fleet broadcast preserved and other-agent filtered, got:\n%s", text)
	}
}

func TestInboxSurfacesRedeliverErrorPreservingOfflineResilience(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = msgStore.Close() }()

	// Seed an unsynced local message.
	if _, err := bus.Send(ctx, msgStore, nil, bus.SendInput{
		FromProject: "ops-kit",
		ToProject:   "repo-a",
		Subject:     "Pending outbox item",
	}); err != nil {
		t.Fatalf("offline send: %v", err)
	}

	// Cockpit ingest rejects redelivery with 401 while read-tier GET still works.
	client := cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/messages":
				return jsonResponse(http.StatusUnauthorized, map[string]any{"error": "invalid ingest token"}), nil
			case r.Method == http.MethodGet && r.URL.Path == "/v1/bus/messages":
				return jsonResponse(http.StatusOK, map[string]any{
					"messages": []map[string]any{{
						"id":           "fleet-ok-1",
						"from_project": "ops-kit",
						"to_project":   "repo-a",
						"subject":      "Live fleet message",
						"created_at":   "2099-01-01T00:00:00Z",
						"status":       "unread",
					}},
				}), nil
			default:
				return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
			}
		})},
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "tok-test", true
			}
			return "", false
		},
		TestMode: true,
	})

	res, err := bus.Inbox(ctx, msgStore, client, bus.InboxFilter{Project: "repo-a"})
	if err != nil {
		t.Fatalf("bus.Inbox must stay non-fatal on redeliver failure, got err=%v", err)
	}
	if res.RedeliverErr == "" || !strings.Contains(res.RedeliverErr, "expected ingest bearer token") {
		t.Fatalf("expected surfaced RedeliverErr with ingest tier hint, got %q", res.RedeliverErr)
	}
	if res.FleetErr != "" {
		t.Fatalf("expected empty FleetErr when GET succeeded, got %q", res.FleetErr)
	}
	txt := res.FormatText()
	if !strings.Contains(txt, "outbox redeliver failed:") || !strings.Contains(txt, "Pending outbox item") || !strings.Contains(txt, "Live fleet message") {
		t.Fatalf("expected surfaced redeliver note alongside both local and fleet messages, got:\n%s", txt)
	}
}

func TestInboxUnreadFilteringCockpitQueryAndReadBadge(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = msgStore.Close() }()

	// Seed a locally-read synced row, a remotely-read synced row (still unread locally,
	// omitted by Cockpit when include_read=false), and an unsynced local-only row (must
	// survive even when absent from a non-truncated Cockpit GET response).
	localRead, err := msgStore.Send(ctx, store.Message{
		ID:          "local-read-1111",
		FromProject: "ops-kit",
		ToProject:   "repo-a",
		Subject:     "Local read row",
		CreatedAt:   "2099-01-01T00:00:00Z",
		SyncedAt:    "2026-12-01T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := msgStore.MarkRead(ctx, localRead.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := msgStore.Send(ctx, store.Message{
		ID:          "fleet-read-2222",
		FromProject: "ops-kit",
		ToProject:   "repo-a",
		Subject:     "Read remotely on Cockpit",
		CreatedAt:   "2099-01-03T00:00:00Z",
		SyncedAt:    "2026-12-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := msgStore.Send(ctx, store.Message{
		ID:          "local-unsynced-5555",
		FromProject: "ops-kit",
		ToProject:   "repo-a",
		Subject:     "Unsynced local-only unread",
		CreatedAt:   "2099-01-05T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	cockpitMessages := []map[string]any{
		{
			"id":           "fleet-unread-1111",
			"from_project": "ops-kit",
			"to_project":   "repo-a",
			"kind":         "note",
			"subject":      "True unread",
			"created_at":   "2099-01-04T00:00:00Z",
			"status":       "unread",
		},
		{
			"id":           "fleet-read-2222",
			"from_project": "ops-kit",
			"to_project":   "repo-a",
			"kind":         "note",
			"subject":      "Read remotely on Cockpit",
			"created_at":   "2099-01-03T00:00:00Z",
			"read_at":      "2099-01-03T01:00:00Z",
			"status":       "unread",
		},
		{
			"id":           "fleet-inprog-3333",
			"from_project": "ops-kit",
			"to_project":   "repo-a",
			"kind":         "brief",
			"subject":      "Claimed in progress",
			"created_at":   "2099-01-02T00:00:00Z",
			"status":       "in_progress",
		},
		{
			"id":           "fleet-done-4444",
			"from_project": "ops-kit",
			"to_project":   "repo-a",
			"kind":         "result",
			"subject":      "Already done",
			"created_at":   "2099-01-01T00:00:00Z",
			"read_at":      "2099-01-01T01:00:00Z",
			"status":       "done",
		},
	}

	var gotStatusParams []string
	var gotLimitParams []string
	client := cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/messages":
				// Keep local-unsynced-5555 unsynced so we verify local-only rows survive non-truncated Cockpit GETs.
				return jsonResponse(http.StatusServiceUnavailable, map[string]any{"error": "ingest temporarily down"}), nil
			case r.Method == http.MethodGet && r.URL.Path == "/v1/bus/messages":
				q := r.URL.Query()
				gotStatusParams = append(gotStatusParams, q.Get("status"))
				gotLimitParams = append(gotLimitParams, q.Get("limit"))
				includeRead := q.Get("include_read") == "true"
				statusParam := q.Get("status")
				var filtered []map[string]any
				for _, m := range cockpitMessages {
					readAt, _ := m["read_at"].(string)
					st, _ := m["status"].(string)
					if !includeRead && statusParam == "" {
						// Mirror real Cockpit default: omit rows where read_at IS NOT NULL or terminal.
						if readAt != "" || st == "done" || st == "failed" {
							continue
						}
					}
					filtered = append(filtered, m)
				}
				return jsonResponse(http.StatusOK, map[string]any{"messages": filtered}), nil
			default:
				return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
			}
		})},
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "tok-test", true
			}
			return "", false
		},
		TestMode: true,
	})

	// 1. Status:"unread", IncludeRead:false omits status on Cockpit wire request, bumps limit >= 100,
	//    drops stale synced local row (fleet-read-2222) absent from non-truncated Cockpit response,
	//    excludes non-unread Cockpit rows, and preserves unsynced local-only row (local-unsynced-5555).
	resUnread, err := bus.Inbox(ctx, msgStore, client, bus.InboxFilter{
		Project:     "repo-a",
		Status:      "unread",
		IncludeRead: false,
		Limit:       20,
	})
	if err != nil {
		t.Fatalf("bus.Inbox(unread, includeRead=false): %v", err)
	}
	if len(gotStatusParams) != 1 || gotStatusParams[0] != "" {
		t.Fatalf("expected Cockpit status query param omitted for unread+!IncludeRead, got %v", gotStatusParams)
	}
	if gotLimitParams[0] != "100" {
		t.Fatalf("expected Cockpit limit bumped to 100, got %v", gotLimitParams)
	}
	if len(resUnread.Headers) != 2 || resUnread.Headers[0].ID != "local-unsynced-5555" || resUnread.Headers[1].ID != "fleet-unread-1111" {
		t.Fatalf("expected [local-unsynced-5555, fleet-unread-1111] (and stale synced fleet-read-2222 dropped), got %+v", resUnread.Headers)
	}

	// 2. Caller filter.Limit is strictly enforced even when Cockpit listParams.Limit was bumped to 100.
	resLimited, err := bus.Inbox(ctx, msgStore, client, bus.InboxFilter{
		Project:     "repo-a",
		Status:      "unread",
		IncludeRead: false,
		Limit:       1,
	})
	if err != nil {
		t.Fatalf("bus.Inbox(limit=1): %v", err)
	}
	if len(resLimited.Headers) != 1 || resLimited.Headers[0].ID != "local-unsynced-5555" {
		t.Fatalf("expected caller Limit=1 truncation to newest matching row, got %+v", resLimited.Headers)
	}

	// 3. Status:"open", IncludeRead:false omits status on wire and keeps unread + in_progress without read_at (+ unsynced local-only).
	resOpen, err := bus.Inbox(ctx, msgStore, client, bus.InboxFilter{
		Project:     "repo-a",
		Status:      "open",
		IncludeRead: false,
		Limit:       20,
	})
	if err != nil {
		t.Fatalf("bus.Inbox(open, includeRead=false): %v", err)
	}
	if len(gotStatusParams) != 3 || gotStatusParams[2] != "" {
		t.Fatalf("expected Cockpit status query param omitted for open+!IncludeRead, got %v", gotStatusParams)
	}
	if len(resOpen.Headers) != 3 {
		t.Fatalf("expected 3 headers (unsynced local + fleet unread + fleet in_progress), got %+v", resOpen.Headers)
	}
	for _, h := range resOpen.Headers {
		if h.ID == "fleet-read-2222" {
			t.Fatalf("stale synced row fleet-read-2222 must not leak under open+!IncludeRead")
		}
	}

	// 4. IncludeRead:true returns read rows and FormatText renders [read] badge only on non-terminal rows.
	resAll, err := bus.Inbox(ctx, msgStore, client, bus.InboxFilter{
		Project:     "repo-a",
		IncludeRead: true,
		Limit:       20,
	})
	if err != nil {
		t.Fatalf("bus.Inbox(includeRead=true): %v", err)
	}
	txt := resAll.FormatText()
	if !strings.Contains(txt, "Read remotely on Cockpit [read]") {
		t.Fatalf("expected [read] badge on read unread message, got:\n%s", txt)
	}
	if strings.Contains(txt, "Already done [read]") {
		t.Fatalf("terminal done message must not render [read] badge, got:\n%s", txt)
	}
}
