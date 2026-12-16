package cockpit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

var readEnv = map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1"}

func TestGetMemoryEntryEscapesTheIDAndUsesTheReadCredential(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.EscapedPath(), r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "a/b c", Title: "T", Tags: []string{"x"}})
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)
	got, err := c.GetMemoryEntry(context.Background(), "a/b c")
	if err != nil || got.ID != "a/b c" || got.Title != "T" || len(got.Tags) != 1 {
		t.Fatalf("entry = %+v, %v", got, err)
	}
	if gotPath != "/v1/memory/a%2Fb%20c" {
		t.Fatalf("path = %q, want the id path-escaped", gotPath)
	}
	if gotAuth != "Bearer read-tok-1" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
}

func TestGetMemoryEntryNeverRequestsTheSearchRoute(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)
	for _, id := range []string{"search", "", "  "} {
		_, err := c.GetMemoryEntry(context.Background(), id)
		var apiErr *cockpit.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("id %q: want a local 404 APIError, got %v", id, err)
		}
	}
	if hits != 0 {
		t.Fatalf("%d requests reached the server; the id %q is the search route", hits, "search")
	}
}

func TestListNodesAndGetNode(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/v1/fleet/nodes":
			_ = json.NewEncoder(w).Encode(cockpitapi.NodeListResponse{Nodes: []cockpitapi.Node{{MachineID: "m-1"}, {MachineID: "m-2"}}})
		case "/v1/fleet/nodes/m%2F3":
			_ = json.NewEncoder(w).Encode(cockpitapi.Node{MachineID: "m/3", Label: "L"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"no such machine"}`))
		}
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)
	nodes, err := c.ListNodes(context.Background())
	if err != nil || len(nodes) != 2 || nodes[1].MachineID != "m-2" {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}
	n, err := c.GetNode(context.Background(), "m/3")
	if err != nil || n.Label != "L" {
		t.Fatalf("node = %+v, %v", n, err)
	}
	_, err = c.GetNode(context.Background(), "ghost")
	var apiErr *cockpit.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound || !strings.Contains(apiErr.ErrMsg, "no such machine") {
		t.Fatalf("unknown machine: %v", err)
	}
	if _, err := c.GetNode(context.Background(), " "); err == nil {
		t.Fatal("a blank machine id must be rejected before any request")
	}
	if len(paths) != 3 {
		t.Fatalf("requests = %v", paths)
	}
}

func TestReadVerbsAreBoundedByTheReadDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	c := metaClient(t, srv.URL, readEnv, func(cfg *cockpit.Config) {
		cfg.ReadTimeout = 150 * time.Millisecond
		cfg.Timeout = time.Minute // the shared HTTP client's own limit must not be what stops these
	})
	calls := map[string]func() error{
		"GetMemoryEntry": func() error { _, err := c.GetMemoryEntry(context.Background(), "id-1"); return err },
		"ListNodes":      func() error { _, err := c.ListNodes(context.Background()); return err },
		"GetNode":        func() error { _, err := c.GetNode(context.Background(), "m-1"); return err },
	}
	for name, call := range calls {
		start := time.Now()
		err := call()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: want a deadline error, got %v", name, err)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("%s: took %v, the read deadline did not bound it", name, took)
		}
	}
}

func TestDefaultReadTimeoutIsTight(t *testing.T) {
	if cockpit.DefaultReadTimeout != cockpit.DefaultNodePushTimeout || cockpit.DefaultReadTimeout > 10*time.Second {
		t.Fatalf("DefaultReadTimeout = %v", cockpit.DefaultReadTimeout)
	}
}

func TestListBusMessagesPageSendsTheCursorAndReturnsNextCursor(t *testing.T) {
	var query map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query()
		_ = json.NewEncoder(w).Encode(cockpitapi.BusListResponse{
			Messages:   []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "p", Subject: "s"}},
			NextCursor: "cur-2",
		})
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, readEnv, nil)

	page, err := c.ListBusMessagesPage(context.Background(), cockpitapi.BusListParams{Project: "p", Limit: 5}, "cur-1")
	if err != nil || page.NextCursor != "cur-2" || len(page.Messages) != 1 {
		t.Fatalf("page = %+v, %v", page, err)
	}
	if got := query[cockpitapi.QueryCursor]; len(got) != 1 || got[0] != "cur-1" {
		t.Fatalf("cursor query = %v", got)
	}
	if got := query[cockpitapi.QueryLimit]; len(got) != 1 || got[0] != "5" {
		t.Fatalf("limit query = %v", got)
	}

	// The unchanged list call sends no cursor and still returns just the messages.
	msgs, err := c.ListBusMessages(context.Background(), cockpitapi.BusListParams{Project: "p"})
	if err != nil || len(msgs) != 1 {
		t.Fatalf("msgs = %+v, %v", msgs, err)
	}
	if _, has := query[cockpitapi.QueryCursor]; has {
		t.Fatalf("ListBusMessages must not send a cursor: %v", query)
	}
}
