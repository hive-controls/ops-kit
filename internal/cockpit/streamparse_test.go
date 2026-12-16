package cockpit_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// These tests moved with the parser from internal/daemon. The daemon keeps its
// own tests of what the events do (classifyStreamEvent, handleStreamEvent).

func TestParseSSEStreamFraming(t *testing.T) {
	events := func(sse string) []string {
		var got []string
		var id string
		if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader(sse), &id, nil, func(ev cockpit.SSEEvent) { got = append(got, ev.Type) }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	t.Run("a lone CR is not a line end", func(t *testing.T) {
		// cockpitapi stream.go, "Line ends": LF, or CRLF accepted; a lone CR does not
		// end a line in this contract, so a stream that uses only CR dispatches nothing.
		if got := events("event: relay\rdata: {}\r\revent: bus\rdata: {}\r\r"); len(got) != 0 {
			t.Fatalf("events = %v from a stream with lone-CR line ends, want none", got)
		}
	})
	t.Run("a leading byte-order mark does not hide the first field", func(t *testing.T) {
		if got := events("\xEF\xBB\xBFevent: relay\ndata: {}\n\n"); len(got) != 1 || got[0] != "relay" {
			t.Fatalf("events = %v, want [relay]", got)
		}
	})
	t.Run("a mark later in the stream is not stripped", func(t *testing.T) {
		if got := events("event: ping\ndata: {}\n\n\xEF\xBB\xBFevent: relay\ndata: {}\n\n"); len(got) != 1 || got[0] != "ping" {
			t.Fatalf("events = %v, want only [ping]: a mark inside the stream is part of the field name", got)
		}
	})
	t.Run("an empty id resets the last event id", func(t *testing.T) {
		var id string
		run := func(sse string) {
			if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader(sse), &id, nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		run("id: 41\nevent: bus\n\n")
		if id != "41" {
			t.Fatalf("id = %q, want 41", id)
		}
		run("id\nevent: bus\n\n") // "id" with no value is an empty id
		if id != "" {
			t.Fatalf("id = %q after an empty id field, want it reset", id)
		}
		run("id: 7\n\n")
		run("id:\n\n")
		if id != "" {
			t.Fatalf("id = %q after \"id:\", want it reset", id)
		}
	})
	t.Run("every line counts as activity, comments included", func(t *testing.T) {
		lines := 0
		if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader(": hb\n\n: hb\nevent: x\ndata: y\n\n"), nil, func() { lines++ }, nil); err != nil {
			t.Fatal(err)
		}
		if lines != 6 {
			t.Fatalf("lines = %d, want 6", lines)
		}
	})
	t.Run("the id is copied, not aliased to the scanner buffer", func(t *testing.T) {
		var id string
		if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader("id: first-id\n\nevent: e\ndata: padding-padding-padding\n\n"), &id, nil, nil); err != nil {
			t.Fatal(err)
		}
		if id != "first-id" {
			t.Fatalf("id = %q, want first-id", id)
		}
	})
	t.Run("an id-only block moves the cursor and dispatches nothing", func(t *testing.T) {
		var id string
		n := 0
		if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader("id: c-0\n\n"), &id, nil, func(cockpit.SSEEvent) { n++ }); err != nil {
			t.Fatal(err)
		}
		if id != "c-0" || n != 0 {
			t.Fatalf("id = %q, events = %d", id, n)
		}
	})
}

func TestParseSSEStreamEventFields(t *testing.T) {
	parse := func(sse string) (evs []cockpit.SSEEvent, last string) {
		if err := cockpit.ParseSSEStream(context.Background(), strings.NewReader(sse), &last, nil, func(ev cockpit.SSEEvent) { evs = append(evs, ev) }); err != nil {
			t.Fatal(err)
		}
		return evs, last
	}
	t.Run("type, id and data of each event, in LF and in CRLF framing", func(t *testing.T) {
		lf := "id: c-0\n\nevent: ping\ndata: {}\n\nid: c-1\nevent: bus\ndata: {\"id\":\"m1\"}\n\nevent: relay\ndata: {}\n\n"
		crlf := strings.ReplaceAll(lf, "\n", "\r\n")
		for name, sse := range map[string]string{"lf": lf, "crlf": crlf} {
			evs, last := parse(sse)
			want := []cockpit.SSEEvent{
				{Type: "ping", Data: "{}"},
				{Type: "bus", ID: "c-1", HasID: true, Data: `{"id":"m1"}`},
				{Type: "relay", Data: "{}"},
			}
			if len(evs) != len(want) {
				t.Fatalf("%s: events = %+v", name, evs)
			}
			for i := range want {
				if evs[i] != want[i] {
					t.Errorf("%s: event %d = %+v, want %+v", name, i, evs[i], want[i])
				}
			}
			if last != "c-1" {
				t.Errorf("%s: last event id = %q, want c-1", name, last)
			}
		}
	})
	t.Run("an event with an empty id: field has an id and resets the cursor", func(t *testing.T) {
		evs, last := parse("id: 5\n\nid:\nevent: bus\ndata: {}\n\n")
		if len(evs) != 1 || !evs[0].HasID || evs[0].ID != "" || last != "" {
			t.Errorf("events = %+v, last = %q", evs, last)
		}
	})
	t.Run("several data lines are joined and the data is bounded", func(t *testing.T) {
		evs, _ := parse("event: x\ndata: a\ndata: b\n\n")
		if len(evs) != 1 || evs[0].Data != "a\nb" {
			t.Errorf("events = %+v", evs)
		}
		big := strings.Repeat("y", 40<<10)
		evs, _ = parse("event: x\ndata: " + big + "\ndata: " + big + "\n\n")
		if len(evs) != 1 || len(evs[0].Data) > 64<<10 {
			t.Errorf("data kept = %d bytes", len(evs[0].Data))
		}
	})
	t.Run("a block with data but no event type is not an event", func(t *testing.T) {
		if evs, _ := parse("data: {}\n\nevent:\ndata: {}\n\n"); len(evs) != 0 {
			t.Errorf("events = %+v", evs)
		}
	})
}

func TestNewStreamRequestBuildsTheOneRequest(t *testing.T) {
	req, err := cockpit.NewStreamRequest(context.Background(), "http://127.0.0.1:1/x", "tok", "cur-1")
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "GET" || req.URL.String() != "http://127.0.0.1:1/x" || req.Header.Get("Authorization") != "Bearer tok" ||
		req.Header.Get("Accept") != "text/event-stream" || req.Header.Get("Last-Event-ID") != "cur-1" {
		t.Errorf("request = %s %s %v", req.Method, req.URL, req.Header)
	}
	req, _ = cockpit.NewStreamRequest(context.Background(), "http://127.0.0.1:1/x", "", "")
	if req.Header.Get("Authorization") != "" || req.Header.Get("Last-Event-ID") != "" {
		t.Errorf("an empty token or id was sent: %v", req.Header)
	}
}
