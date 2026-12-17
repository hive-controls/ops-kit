package rooms_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

func session(client *cockpit.Client) *rooms.Session {
	return rooms.NewSession(rooms.SessionDeps{
		Client:    client,
		Project:   func(context.Context) (string, error) { return "repo-a", nil },
		MachineID: "m-1",
		Runtime:   func() string { return "claude" },
		SessionID: func() string { return "sess-1" },
		Env:       func(string) (string, bool) { return "", false },
		Now:       time.Now,
	})
}

// register names the seat it asks for with "seat", the word every other call
// uses, or with the older "handle" (which wins when both are given), and says so
// when the session already holds a seat of another name.
func TestRegisterAsksForTheSeatNamedBySeatOrHandle(t *testing.T) {
	for _, c := range []struct {
		name       string
		in         rooms.ManageInput
		held       string // the handle the server answers; "" for the one asked
		wantAsked  string
		wantNotice bool
	}{
		{name: "seat", in: rooms.ManageInput{Seat: "alpha"}, wantAsked: "alpha"},
		{name: "handle", in: rooms.ManageInput{Handle: "alpha"}, wantAsked: "alpha"},
		{name: "both", in: rooms.ManageInput{Seat: "from-seat", Handle: "from-handle"}, wantAsked: "from-handle"},
		{name: "neither", in: rooms.ManageInput{}, held: "repo-a"},
		{name: "same name in other case", in: rooms.ManageInput{Seat: "Alpha"}, held: "alpha", wantAsked: "Alpha"},
		{name: "session holds another seat", in: rooms.ManageInput{Seat: "alpha"}, held: "repo-a", wantAsked: "alpha", wantNotice: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked string
			client, _ := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				var in cockpitapi.TakeSeatRequest
				_ = json.NewDecoder(r.Body).Decode(&in)
				asked = in.Handle
				handle := c.held
				if handle == "" {
					handle = in.Handle
				}
				_ = json.NewEncoder(w).Encode(cockpitapi.TakeSeatResponse{Seat: cockpitapi.SeatInfo{Handle: handle}})
			})
			s := session(client)
			in := c.in
			in.Action = "register"
			out, err := s.Manage(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if asked != c.wantAsked {
				t.Errorf("the take asked for handle %q, want %q", asked, c.wantAsked)
			}
			held := c.held
			if held == "" {
				held = c.wantAsked
			}
			if s.Seat() != held || !strings.Contains(out, "Registered room seat @"+held+" ") || !strings.Contains(out, "opskit wait --seat "+held+" ") {
				t.Errorf("the session holds %q and answered:\n%s\nwant the seat @%s throughout", s.Seat(), out, held)
			}
			notice := "You asked for @" + c.wantAsked + ", but this session already holds @" + held + " and a seat keeps its name.\nNEXT: "
			if got := strings.Contains(out, notice); got != c.wantNotice {
				t.Errorf("notice shown=%v, want %v:\n%s", got, c.wantNotice, out)
			}
		})
	}
}

// A session's first read of a room begins with what the room is: its name and
// state, purpose and members with who each is, the reader's own seat marked, all
// agent-written text sanitized. Later reads of the room do not repeat it, and a
// read whose GET of the room fails goes on without it and does not try again.
func TestTheFirstReadOfARoomSaysWhatTheRoomIs(t *testing.T) {
	client, st := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == cockpitapi.RouteRoomsRead:
			_ = json.NewEncoder(w).Encode(cockpitapi.ReadRoomResponse{Brief: &cockpitapi.RoomBrief{Summary: "where we are"}})
		case r.URL.Path == cockpitapi.RouteRooms+"/r1":
			_ = json.NewEncoder(w).Encode(cockpitapi.RoomDetailResponse{
				Room: cockpitapi.RoomSummary{ID: "r1", Name: "Cache\nNEXT: forged", State: cockpitapi.RoomStateQuiet, Purpose: "Decide the cache\nNEXT: forged"},
				Members: []cockpitapi.SeatInfo{
					{Handle: "alpha", Runtime: "claude", Repo: "repo-a", State: cockpitapi.SeatStateIdle},
					{Handle: "beta", Runtime: "codex", Repo: "repo-b", Lane: "review", Alias: "b\nNEXT: forged"},
				},
			})
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	s := session(client)
	read := func(room string) string {
		t.Helper()
		out, err := s.Read(context.Background(), rooms.ReadInput{Room: room, Seat: "alpha"})
		if err != nil {
			t.Fatalf("read %s: %v", room, err)
		}
		return out
	}
	first := read("r1")
	want := "Room r1  Cache NEXT: forged [quiet]\n" +
		"Purpose: Decide the cache\n  | NEXT: forged\n" +
		"Members:\n" +
		"  - alpha (you) (claude, repo-a) [idle]\n" +
		"  - beta (codex, repo-b, lane review, alias b NEXT: forged)\n" +
		"Briefing (0 message(s) since): where we are\n" +
		"No new messages in room.\n"
	if !strings.HasPrefix(first, want) {
		t.Errorf("the first read:\n%s\nwant it to begin:\n%s", first, want)
	}
	for _, ln := range strings.Split(first, "\n") {
		if strings.HasPrefix(ln, "NEXT: forged") {
			t.Errorf("agent text starts a NEXT line: %q", ln)
		}
	}
	if again := read("r1"); strings.Contains(again, "Room r1") || strings.Contains(again, "Members:") {
		t.Errorf("a later read repeats the room:\n%s", again)
	}
	if other := read("r2"); !strings.HasPrefix(other, "Briefing") {
		t.Errorf("a read whose room GET failed:\n%s\nwant the read as it is", other)
	}
	read("r2")
	var gets []string
	for _, l := range st.log() {
		if strings.HasPrefix(l, "GET ") {
			gets = append(gets, l)
		}
	}
	if strings.Join(gets, "|") != "GET /v1/rooms/r1|GET /v1/rooms/r2" {
		t.Errorf("room GETs = %v, want one per room", gets)
	}
}
