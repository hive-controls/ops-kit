package bus_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// K3: a server may cut a page by size and return fewer rows than the limit with
// a next_cursor. Synced local rows missing from that page are not gone from the
// fleet and must not be dropped; the same short reply without a cursor is the
// complete list, and rows it omits are closed remotely.
func TestInboxTreatsTheFleetListAsCompleteOnlyWithoutACursor(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		cursor string
		want   int
	}{
		{"cut by size, more pages follow", "page-2", 20},
		{"complete", "", 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := openMessages(t)
			var served []cockpitapi.BusEnvelope
			for i := 0; i < 20; i++ {
				id := fmt.Sprintf("m-%02d", i)
				created := fmt.Sprintf("2026-02-01T00:%02d:00Z", 59-i)
				if _, err := ms.Send(ctx, store.Message{ID: id, FromProject: "ops-kit", ToProject: "ops-kit", Subject: id, CreatedAt: created}); err != nil {
					t.Fatal(err)
				}
				if err := ms.MarkSynced(ctx, id, ""); err != nil {
					t.Fatal(err)
				}
				if i < 12 {
					served = append(served, cockpitapi.BusEnvelope{ID: id, ToProject: "ops-kit", Subject: id, CreatedAt: created, Status: "unread"})
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, cockpitapi.BusListResponse{Messages: served, NextCursor: tc.cursor})
			}))
			defer srv.Close()

			res, err := bus.Inbox(ctx, ms, busClient(srv.URL), bus.InboxFilter{Project: "ops-kit", Limit: 20})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Headers) != tc.want {
				t.Fatalf("%d rows listed, want %d", len(res.Headers), tc.want)
			}
		})
	}
}

// One limit for a message, with or without a Cockpit: an over-limit message is
// refused at send time and nothing is stored.
func TestSendEnforcesTheBusLimitsWithAndWithoutACockpit(t *testing.T) {
	ctx := context.Background()
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		writeJSON(w, map[string]any{"ok": true})
	}))
	defer srv.Close()

	// Agent and project names are bounded more tightly (64 characters) by
	// formats.SafeID before they reach the limit check, which the transport test
	// in internal/cockpit covers.
	base := bus.SendInput{FromProject: "ops-kit", ToProject: "repo-a", Subject: "s", MachineID: "host"}
	for name, mut := range map[string]struct {
		fn    func(*bus.SendInput)
		limit string
	}{
		"body":         {func(in *bus.SendInput) { in.Body = strings.Repeat("x", cockpitapi.BusMaxBodyBytes+1) }, "BusMaxBodyBytes"},
		"subject":      {func(in *bus.SendInput) { in.Subject = strings.Repeat("x", cockpitapi.BusMaxSubjectBytes+1) }, "BusMaxSubjectBytes"},
		"kind":         {func(in *bus.SendInput) { in.Kind = strings.Repeat("x", cockpitapi.BusMaxKindBytes+1) }, "BusMaxKindBytes"},
		"from_session": {func(in *bus.SendInput) { in.FromSession = strings.Repeat("x", cockpitapi.BusMaxFromSessionBytes+1) }, "BusMaxFromSessionBytes"},
	} {
		for _, withCockpit := range []bool{false, true} {
			ms := openMessages(t)
			var client *cockpit.Client
			if withCockpit {
				client = busClient(srv.URL)
			}
			in := base
			mut.fn(&in)
			_, err := bus.Send(ctx, ms, client, in)
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), mut.limit) {
				t.Errorf("%s (cockpit=%v): err = %v, want a message naming the field and %s", name, withCockpit, err, mut.limit)
			}
			if left, _ := ms.UnsyncedOutbox(ctx, 10); len(left) != 0 {
				t.Errorf("%s (cockpit=%v): the refused message was stored", name, withCockpit)
			}
		}
	}
	if posts.Load() != 0 {
		t.Fatalf("%d request(s) for refused messages, want none", posts.Load())
	}
	// At the limit it is accepted.
	ms := openMessages(t)
	in := base
	in.Body = strings.Repeat("x", cockpitapi.BusMaxBodyBytes)
	if _, err := bus.Send(ctx, ms, nil, in); err != nil {
		t.Fatalf("a body at the limit: %v", err)
	}
}

// K1: the machine id a send carries is the configured one, not the host name the
// caller passed; the stored row records the same.
func TestSendStampsTheConfiguredMachineID(t *testing.T) {
	ctx := context.Background()
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var envs []cockpitapi.BusEnvelope
		_ = decodeJSON(r, &envs)
		for _, e := range envs {
			seen = append(seen, e.MachineID)
		}
		writeJSON(w, map[string]any{"ok": true})
	}))
	defer srv.Close()
	client := cockpit.NewClient(cockpit.Config{
		APIURL: srv.URL, IngestURL: srv.URL, MachineID: "mac-1",
		EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_INGEST_TOKEN" },
	})
	ms := openMessages(t)
	res, err := bus.Send(ctx, ms, client, bus.SendInput{FromProject: "ops-kit", ToProject: "repo-a", Subject: "s", MachineID: "my-host-name"})
	if err != nil || !res.Synced {
		t.Fatalf("send = (%+v, %v)", res, err)
	}
	if len(seen) != 1 || seen[0] != "mac-1" {
		t.Fatalf("machine_id on the wire = %v, want [mac-1]", seen)
	}
	if res.Message.MachineID != "mac-1" {
		t.Fatalf("stored machine_id = %q, want the configured id", res.Message.MachineID)
	}
}

// The inbox shows a refused row as refused, with why, and never as local-only.
func TestInboxFlagsRefusedRowsAndDoesNotRetryThem(t *testing.T) {
	ctx := context.Background()
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		writeJSON(w, cockpitapi.BusListResponse{})
	}))
	defer srv.Close()
	ms := openMessages(t)
	if _, err := ms.Send(ctx, store.Message{ID: "refused-1", FromProject: "ops-kit", ToProject: "ops-kit", Subject: "Refused subject", CreatedAt: "2026-02-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := ms.MarkRefused(ctx, "refused-1", 413, "HTTP 413: request body too large"); err != nil {
		t.Fatal(err)
	}
	res, err := bus.Inbox(ctx, ms, busClient(srv.URL), bus.InboxFilter{Project: "ops-kit", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	text := res.FormatText()
	if !strings.Contains(text, "refused: HTTP 413: request body too large") || strings.Contains(text, "local-only") {
		t.Fatalf("inbox text = %q, want the refused badge with its reason and no local-only badge", text)
	}
	if posts.Load() != 0 {
		t.Fatalf("%d redelivery POST(s) for a refused row, want none", posts.Load())
	}
}

func decodeJSON(r *http.Request, v any) error { return json.NewDecoder(r.Body).Decode(v) }
