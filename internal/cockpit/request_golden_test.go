package cockpit_test

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

var updateRequestGoldens = flag.Bool("update-request-goldens", false, "rewrite cockpitapi/testdata/requests.golden from current client behaviour")

const (
	goldenAPIBase    = "http://127.0.0.1:8090"
	goldenIngestBase = "http://127.0.0.1:8091"
)

// requestGoldenPath is shared with the contract package so one directory holds
// every golden that pins the wire format.
var requestGoldenPath = filepath.Join("..", "..", "cockpitapi", "testdata", "requests.golden")

// TestClientRequestGoldens records, for every client method, the exact request
// the client puts on the wire: method, base URL (read "api" vs write
// "ingest"), bearer token tier, path with query string, and body bytes. It
// covers zero, partial, full and negative numeric inputs. The golden file is
// the contract a server is written against; do not edit it to make a refactor
// pass.
func TestClientRequestGoldens(t *testing.T) {
	ctx := context.Background()
	var calls []string
	tr := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(req.Body)
		}
		base := req.URL.Scheme + "://" + req.URL.Host
		switch base {
		case goldenAPIBase:
			base = "api"
		case goldenIngestBase:
			base = "ingest"
		}
		tier := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		bodyText := "-"
		if len(body) > 0 {
			bodyText = string(body)
		}
		calls = append(calls, fmt.Sprintf("%s %s %s tier=%s\n  body=%s", req.Method, base, req.URL.RequestURI(), tier, bodyText))
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		_, _ = rec.WriteString(`{"claimed":1}`)
		return rec.Result(), nil
	})
	// newClientFor builds the golden client for a configured machine id. Most
	// cases use "cfg-machine"; the cases whose wire machine_id is stamped from the
	// configuration use the machine the golden was recorded with.
	newClientFor := func(machine string) *cockpit.Client {
		return cockpit.NewClient(cockpit.Config{
			APIURL:     goldenAPIBase,
			IngestURL:  goldenIngestBase,
			MachineID:  machine,
			Label:      "cfg-label",
			HTTPClient: &http.Client{Transport: tr},
			EnvLookup: func(k string) (string, bool) {
				switch k {
				case "OPSKIT_COCKPIT_READ_TOKEN":
					return "read", true
				case "OPSKIT_COCKPIT_INGEST_TOKEN":
					return "ingest", true
				case "OPSKIT_COCKPIT_ADMIN_TOKEN":
					return "admin", true
				}
				return "", false
			},
			TestMode: true,
		})
	}

	newClient := func() *cockpit.Client { return newClientFor("cfg-machine") }

	identity := &cockpitapi.SeatIdentity{Repo: "ops-kit", MachineID: "m1", Runtime: "codex", Lane: "l1"}
	fullTarget := cockpitapi.RoomTarget{Room: "rm-1", Seat: "mac-codex", Identity: identity, SessionID: "sess-1"}
	seatOnly := cockpitapi.RoomTarget{Seat: "mac-codex"}
	zero, neg, five := 0, -1, 5

	type tc struct {
		name string
		run  func(c *cockpit.Client)
	}
	cases := []tc{
		{"SendBusMessages/nil", func(c *cockpit.Client) { _ = c.SendBusMessages(ctx, nil) }},
		{"SendBusMessages/minimal", func(c *cockpit.Client) {
			_ = c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "p", Subject: "s"}})
		}},
		{"SendBusMessages/full-and-empty", func(c *cockpit.Client) {
			_ = c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{
				{ID: "m1", FromProject: "a", ToProject: "b", FromSession: "s", MachineID: "mc", Kind: "k", Subject: "subj", Body: "body", CreatedAt: "2026-01-02T03:04:05Z", ToAgent: "ta", FromAgent: "fa", Attempts: 2},
				{},
			})
		}},
		{"ListBusMessages/zero", func(c *cockpit.Client) { _, _ = c.ListBusMessages(ctx, cockpitapi.BusListParams{}) }},
		{"ListBusMessages/project", func(c *cockpit.Client) {
			_, _ = c.ListBusMessages(ctx, cockpitapi.BusListParams{Project: "ops kit"})
		}},
		{"ListBusMessages/full", func(c *cockpit.Client) {
			_, _ = c.ListBusMessages(ctx, cockpitapi.BusListParams{Project: "p", ID: "i&d", IncludeRead: true, Status: "unread", Agent: "ag", Limit: 25})
		}},
		{"ListBusMessages/negative-limit", func(c *cockpit.Client) {
			_, _ = c.ListBusMessages(ctx, cockpitapi.BusListParams{ID: "i", Limit: -3})
		}},
		{"GetBusMessage", func(c *cockpit.Client) { _, _ = c.GetBusMessage(ctx, "m 1/x") }},
		{"ResolveBusMessageID/empty", func(c *cockpit.Client) { _, _ = c.ResolveBusMessageID(ctx, "  ", "p") }},
		{"ResolveBusMessageID/prefix", func(c *cockpit.Client) { _, _ = c.ResolveBusMessageID(ctx, "abc", "ops-kit") }},
		{"ClaimBusMessage/lease-zero", func(c *cockpit.Client) { _ = c.ClaimBusMessage(ctx, "m1", "agent", 0) }},
		{"ClaimBusMessage/lease-negative", func(c *cockpit.Client) { _ = c.ClaimBusMessage(ctx, "m1", "agent", -5) }},
		{"ClaimBusMessage/lease-30", func(c *cockpit.Client) { _ = c.ClaimBusMessage(ctx, "m1", "agent", 30) }},
		{"CompleteBusMessage/with-note", func(c *cockpit.Client) { _ = c.CompleteBusMessage(ctx, "m1", "agent", "done", "all good") }},
		{"CompleteBusMessage/empty-note", func(c *cockpit.Client) { _ = c.CompleteBusMessage(ctx, "m1", "", "failed", "") }},
		{"ReleaseBusMessage", func(c *cockpit.Client) { _ = c.ReleaseBusMessage(ctx, "m1", "agent") }},
		{"MarkBusRead/nil", func(c *cockpit.Client) { _ = c.MarkBusRead(ctx, nil) }},
		{"MarkBusRead/ids", func(c *cockpit.Client) { _ = c.MarkBusRead(ctx, []string{"a", "b"}) }},
		{"RedeliverLocalOutbox", func(*cockpit.Client) {
			// A machine id is required to send (identity.go), and the envelope of a
			// delivered row carries it (delivery_test.go). The recorded contract is the
			// envelope without one, so this sends that envelope directly.
			c := newClientFor("cfg-machine")
			env := c.BusEnvelopeOf(store.Message{ID: "out-1", FromProject: "a", ToProject: "b", Kind: "note", Subject: "s", Body: "b", CreatedAt: "2026-01-01T00:00:00Z", ToAgent: "ta"})
			env.MachineID = ""
			if err := c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{env}); err != nil {
				t.Fatal(err)
			}
		}},

		{"TakeSeat/minimal", func(c *cockpit.Client) {
			_, _ = c.TakeSeat(ctx, cockpitapi.TakeSeatRequest{Repo: "r", MachineID: "m", Runtime: "rt"})
		}},
		{"TakeSeat/full", func(c *cockpit.Client) {
			_, _ = c.TakeSeat(ctx, cockpitapi.TakeSeatRequest{Repo: "r", MachineID: "m", Runtime: "rt", SessionID: "s", WakeKind: "wk", WakeAddress: "wa", Handle: "h", Alias: "al", Lane: "l"})
		}},
		{"ListRooms/default", func(c *cockpit.Client) { _, _ = c.ListRooms(ctx, "", false) }},
		{"ListRooms/blank-seat", func(c *cockpit.Client) { _, _ = c.ListRooms(ctx, "   ", false) }},
		{"ListRooms/seat", func(c *cockpit.Client) { _, _ = c.ListRooms(ctx, "mac codex&x", false) }},
		{"ListRooms/listed-ignores-seat", func(c *cockpit.Client) { _, _ = c.ListRooms(ctx, "mac-codex", true) }},
		{"ListClosedRooms", func(c *cockpit.Client) { _, _ = c.ListClosedRooms(ctx) }},
		{"GetRoom", func(c *cockpit.Client) { _, _ = c.GetRoom(ctx, "room 1/../x") }},
		{"GetRoomMessages/default", func(c *cockpit.Client) { _, _ = c.GetRoomMessages(ctx, "room 1/../x", cockpit.RoomMessagesQuery{}) }},
		{"GetRoomMessages/since-and-limit", func(c *cockpit.Client) {
			_, _ = c.GetRoomMessages(ctx, "r1", cockpit.RoomMessagesQuery{SinceSeq: &five, Limit: 200})
		}},
		{"GetRoomMessages/before-zero", func(c *cockpit.Client) {
			_, _ = c.GetRoomMessages(ctx, "r1", cockpit.RoomMessagesQuery{BeforeSeq: &zero})
		}},
		{"GetRoomMessages/negative-since-negative-limit", func(c *cockpit.Client) {
			_, _ = c.GetRoomMessages(ctx, "r1", cockpit.RoomMessagesQuery{SinceSeq: &neg, Limit: -1})
		}},
		{"GetRoomMessages/both-cursors", func(c *cockpit.Client) {
			_, _ = c.GetRoomMessages(ctx, "r1", cockpit.RoomMessagesQuery{SinceSeq: &five, BeforeSeq: &five})
		}},
		{"GetRoomMessages/empty-id", func(c *cockpit.Client) { _, _ = c.GetRoomMessages(ctx, "  ", cockpit.RoomMessagesQuery{}) }},
		{"RoomOwner/send", func(c *cockpit.Client) {
			_, _ = c.RoomOwner(ctx, cockpitapi.RoomOwnerSend, cockpitapi.RoomOwnerRequest{Room: "r1", ID: "own-1", Text: "hello @mac-codex"})
		}},
		{"RoomOwner/create-full", func(c *cockpit.Client) {
			b := 0
			_, _ = c.RoomOwner(ctx, cockpitapi.RoomOwnerCreate, cockpitapi.RoomOwnerRequest{Name: "n", Purpose: "p", Members: []string{"a", "b"}, Budget: &b, Listed: true})
		}},
		{"RoomOwner/pause-off", func(c *cockpit.Client) {
			off := false
			_, _ = c.RoomOwner(ctx, cockpitapi.RoomOwnerPause, cockpitapi.RoomOwnerRequest{Room: "r1", On: &off})
		}},
		{"RoomOwner/escaped-action", func(c *cockpit.Client) { _, _ = c.RoomOwner(ctx, "a b/../c", cockpitapi.RoomOwnerRequest{}) }},
		{"ReadRoom/zero", func(c *cockpit.Client) { _, _ = c.ReadRoom(ctx, cockpitapi.ReadRoomRequest{}) }},
		{"ReadRoom/since-zero", func(c *cockpit.Client) {
			_, _ = c.ReadRoom(ctx, cockpitapi.ReadRoomRequest{RoomTarget: seatOnly, SinceSeq: &zero})
		}},
		{"ReadRoom/since-negative", func(c *cockpit.Client) {
			_, _ = c.ReadRoom(ctx, cockpitapi.ReadRoomRequest{RoomTarget: seatOnly, SinceSeq: &neg, Headers: true})
		}},
		{"ReadRoom/full", func(c *cockpit.Client) {
			_, _ = c.ReadRoom(ctx, cockpitapi.ReadRoomRequest{RoomTarget: fullTarget, SinceSeq: &five, Headers: true})
		}},
		{"PostRoom/minimal", func(c *cockpit.Client) { _, _ = c.PostRoom(ctx, cockpitapi.PostRoomRequest{ID: "id-1"}) }},
		{"PostRoom/full", func(c *cockpit.Client) {
			_, _ = c.PostRoom(ctx, cockpitapi.PostRoomRequest{RoomTarget: fullTarget, ID: "id-1", Text: "hello", Doing: "testing"})
		}},
		{"BriefRoom/empty-target", func(c *cockpit.Client) { _, _ = c.BriefRoom(ctx, cockpitapi.RoomTarget{}, "") }},
		{"BriefRoom/full", func(c *cockpit.Client) { _, _ = c.BriefRoom(ctx, fullTarget, "the brief") }},
		{"JoinRoom/empty", func(c *cockpit.Client) { _, _ = c.JoinRoom(ctx, cockpitapi.RoomTarget{}) }},
		{"JoinRoom/full", func(c *cockpit.Client) { _, _ = c.JoinRoom(ctx, fullTarget) }},
		{"LeaveRoom/seat", func(c *cockpit.Client) { _, _ = c.LeaveRoom(ctx, cockpitapi.RoomTarget{Room: "rm-1", Seat: "s"}) }},
		{"PassRoom/full", func(c *cockpit.Client) { _, _ = c.PassRoom(ctx, fullTarget) }},
		{"BusyRoom/zero", func(c *cockpit.Client) { _, _ = c.BusyRoom(ctx, fullTarget, 0, false) }},
		{"BusyRoom/negative", func(c *cockpit.Client) { _, _ = c.BusyRoom(ctx, seatOnly, -1, false) }},
		{"BusyRoom/minutes", func(c *cockpit.Client) { _, _ = c.BusyRoom(ctx, fullTarget, 15, false) }},
		{"BusyRoom/clear", func(c *cockpit.Client) { _, _ = c.BusyRoom(ctx, seatOnly, 15, true) }},
		{"BusyRoom/empty-target", func(c *cockpit.Client) { _, _ = c.BusyRoom(ctx, cockpitapi.RoomTarget{}, 0, false) }},
		{"PinRoom/text", func(c *cockpit.Client) { _, _ = c.PinRoom(ctx, fullTarget, "decision", 0, 0) }},
		{"PinRoom/text-with-seq", func(c *cockpit.Client) { _, _ = c.PinRoom(ctx, seatOnly, "decision", 4, 0) }},
		{"PinRoom/strike", func(c *cockpit.Client) { _, _ = c.PinRoom(ctx, fullTarget, "ignored", 0, 2) }},
		{"PinRoom/negative", func(c *cockpit.Client) { _, _ = c.PinRoom(ctx, seatOnly, "decision", -1, -1) }},
		{"PinRoom/empty-target", func(c *cockpit.Client) { _, _ = c.PinRoom(ctx, cockpitapi.RoomTarget{}, "", 0, 0) }},
		{"RequestRoom/minimal", func(c *cockpit.Client) {
			_, _ = c.RequestRoom(ctx, cockpitapi.RequestRoomPayload{Kind: "join"})
		}},
		{"RequestRoom/full", func(c *cockpit.Client) {
			_, _ = c.RequestRoom(ctx, cockpitapi.RequestRoomPayload{RoomTarget: fullTarget, Kind: "create", Name: "n", Purpose: "p", Members: []string{"a", "b"}, Note: "no"})
		}},
		{"ListRoomRequests", func(c *cockpit.Client) { _, _ = c.ListRoomRequests(ctx, "mac codex&x") }},
		{"ConfirmRoomRequest/full", func(c *cockpit.Client) { _, _ = c.ConfirmRoomRequest(ctx, fullTarget, "req-1") }},
		{"ConfirmRoomRequest/empty", func(c *cockpit.Client) { _, _ = c.ConfirmRoomRequest(ctx, cockpitapi.RoomTarget{}, "") }},
		{"ReactRoom/zero", func(c *cockpit.Client) { _, _ = c.ReactRoom(ctx, cockpitapi.RoomTarget{}, 0, "") }},
		{"ReactRoom/negative", func(c *cockpit.Client) { _, _ = c.ReactRoom(ctx, seatOnly, -2, "up") }},
		{"ReactRoom/full", func(c *cockpit.Client) { _, _ = c.ReactRoom(ctx, fullTarget, 5, "down") }},
		{"WaitRoom/zero", func(c *cockpit.Client) { _, _ = c.WaitRoom(ctx, "mac-codex", 0) }},
		{"WaitRoom/negative", func(c *cockpit.Client) { _, _ = c.WaitRoom(ctx, "mac-codex", -1) }},
		{"WaitRoom/timeout", func(c *cockpit.Client) { _, _ = c.WaitRoom(ctx, "mac-codex", 30) }},
		{"RelayClaim", func(c *cockpit.Client) {
			_, _ = c.RelayClaim(ctx, relayClaimGoldenInput())
		}},
		{"RelayClaim/empty-lists", func(c *cockpit.Client) {
			_, _ = c.RelayClaim(ctx, relayClaimGoldenEmptyInput())
		}},
		{"RelayDone/full", func(c *cockpit.Client) {
			_ = c.RelayDone(ctx, cockpitapi.RelayDonePayload{TurnID: 1022, MachineID: "m", OK: true, Reason: "r", T3Status: "ts", ThreadID: "th", Said: "sa"})
		}},
		{"RelayDone/minimal", func(c *cockpit.Client) {
			_ = c.RelayDone(ctx, cockpitapi.RelayDonePayload{TurnID: 7, MachineID: "m"})
		}},
		{"GetFleetIndex", func(c *cockpit.Client) { _, _ = c.GetFleetIndex(ctx) }},
		{"SearchFleetMemory/zero", func(c *cockpit.Client) { _, _ = c.SearchFleetMemory(ctx, "q", "", 0) }},
		{"SearchFleetMemory/negative-and-repo", func(c *cockpit.Client) { _, _ = c.SearchFleetMemory(ctx, "a b&c", "  ops-kit ", -4) }},
		{"SearchFleetMemory/limit", func(c *cockpit.Client) { _, _ = c.SearchFleetMemory(ctx, "q", "r", 5) }},
		{"PushMemory/full", func(*cockpit.Client) {
			c := newClientFor("mac") // an entry of this machine is stamped with the configured id
			_ = c.PushMemory(ctx, store.Entry{ID: "e1", Project: "ops-kit", Scope: "repo", Runtime: "codex", OriginMachine: "mac", Kind: "decision", Title: "T", Summary: "S", Body: "B", Tags: []string{"x", "y"}, ThreadID: "th", ContentHash: "h", CreatedAt: "2026-01-01T00:00:00Z"})
		}},
		{"PushMemory/nil-tags-config-machine", func(c *cockpit.Client) {
			_ = c.PushMemory(ctx, store.Entry{ID: "e2", Title: "T"})
		}},
		{"PushMemory/empty-tags", func(c *cockpit.Client) {
			_ = c.PushMemory(ctx, store.Entry{ID: "e3", OriginMachine: "  ", Tags: []string{}})
		}},
	}

	var out bytes.Buffer
	for _, tcase := range cases {
		calls = nil
		tcase.run(newClient())
		fmt.Fprintf(&out, "== %s\n", tcase.name)
		if len(calls) == 0 {
			out.WriteString("(no request)\n")
		}
		for _, c := range calls {
			out.WriteString(c + "\n")
		}
	}

	if *updateRequestGoldens {
		if err := os.WriteFile(requestGoldenPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(requestGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, w := out.String(), strings.ReplaceAll(string(want), "\r\n", "\n"); got != w {
		gl, wl := strings.Split(got, "\n"), strings.Split(w, "\n")
		for i := 0; i < len(gl) && i < len(wl); i++ {
			if gl[i] != wl[i] {
				t.Fatalf("request goldens differ at line %d\n got: %s\nwant: %s", i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("request goldens differ in length: got %d lines, want %d", len(gl), len(wl))
	}
}
