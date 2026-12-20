package rooms_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// Every read of a seat says so while the room's discussion is active, also a
// peek; with none active, or one that ended, the read says nothing of it.
func TestReadSaysWhileADiscussionIsOn(t *testing.T) {
	on := &cockpitapi.RoomDiscussion{Until: "2026-01-02T14:20:00Z", AwayAt: "2026-01-02T13:55:00Z", TurnsUsed: 3}
	want := "Discussion is on until 14:20 UTC: every message reaches every seat; reply only when it adds something, otherwise pass.\n"
	zero := 0
	for _, c := range []struct {
		name string
		d    *cockpitapi.RoomDiscussion
		in   rooms.ReadInput
		show bool
	}{
		{"active", on, rooms.ReadInput{Room: "auth", Seat: "impl-a"}, true},
		{"active-peek", on, rooms.ReadInput{Room: "auth", Seat: "impl-a", SinceSeq: &zero}, true},
		{"none", nil, rooms.ReadInput{Room: "auth", Seat: "impl-a"}, false},
		{"ended", &cockpitapi.RoomDiscussion{Until: on.Until, TurnsUsed: 60, EndedReason: cockpitapi.DiscussionEndedTurns}, rooms.ReadInput{Room: "auth", Seat: "impl-a"}, false},
	} {
		f := &inviteCockpit{read: cockpitapi.ReadRoomResponse{Discussion: c.d}, detail: cockpitapi.RoomDetailResponse{Room: cockpitapi.RoomSummary{ID: "auth", Name: "Auth"}}}
		out, err := inviteSession(t, f, false, v17...).Read(context.Background(), c.in)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, want) != c.show || !c.show && strings.Contains(out, "Discussion") {
			t.Errorf("%s: read answered\n%s\nwant the discussion line shown=%v", c.name, out, c.show)
		}
	}
}

// A person reading a room (opskit room read) sees the discussion: on, until
// when, its turns and when the away limit ends it, or why it ended.
func TestTranscriptShowsTheDiscussion(t *testing.T) {
	for _, c := range []struct {
		d    *cockpitapi.RoomDiscussion
		want string
	}{
		{&cockpitapi.RoomDiscussion{Until: "2026-01-02T14:20:00Z", AwayAt: "2026-01-02T13:55:00Z", TurnsUsed: 12},
			"Discussion: on until 14:20 UTC, 12 of 60 turns; it ends at 13:55 UTC unless you write in the room from the browser.\n"},
		{&cockpitapi.RoomDiscussion{Until: "2026-01-02T14:20:00Z", EndedReason: cockpitapi.DiscussionEndedAway},
			"Discussion: ended (no word from you in the browser for 15 minutes).\n"},
		{&cockpitapi.RoomDiscussion{Until: "not\na time", EndedReason: "later\x1b[2J"}, "Discussion: ended (later"},
		{&cockpitapi.RoomDiscussion{Until: "not\na time"}, "Discussion: on until not a time, 0 of 60 turns.\n"},
	} {
		text := rooms.FormatTranscript(rooms.Transcript{Room: cockpitapi.RoomDetailResponse{Room: cockpitapi.RoomSummary{ID: "r1", Name: "R", Discussion: c.d}}})
		if !strings.Contains(text, c.want) || strings.Contains(text, "\x1b") {
			t.Errorf("transcript\n%s\nlacks %q", text, c.want)
		}
	}
	if text := rooms.FormatTranscript(rooms.Transcript{Room: cockpitapi.RoomDetailResponse{Room: cockpitapi.RoomSummary{ID: "r1", Name: "R"}}}); strings.Contains(text, "Discussion") {
		t.Errorf("a room with no discussion shows one:\n%s", text)
	}
}

// register repeats the name others see, so an agent that changed it sees that
// it took; a 1.7 server's reply without one shows nothing new.
func TestRegisterRepeatsTheShownName(t *testing.T) {
	for _, c := range []struct{ alias, want string }{{"reviewer", "status=resumed, shown_as=reviewer)"}, {"", "status=resumed)"}} {
		client, _ := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
			created := false
			_ = json.NewEncoder(w).Encode(cockpitapi.TakeSeatResponse{Seat: cockpitapi.SeatInfo{Handle: "claude-ops", Alias: c.alias}, Created: &created})
		})
		s := rooms.NewSession(rooms.SessionDeps{Client: client, Project: func(context.Context) (string, error) { return "repo-a", nil },
			MachineID: "m-1", Runtime: func() string { return "claude" }, SessionID: func() string { return "sess-1" },
			Env: func(string) (string, bool) { return "", false }})
		out, err := s.Manage(context.Background(), rooms.ManageInput{Action: "register", Alias: c.alias})
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("alias %q: register answered %q, %v; want %q", c.alias, out, err, c.want)
		}
	}
}
