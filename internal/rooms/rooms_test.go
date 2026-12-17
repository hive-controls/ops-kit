package rooms_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/rooms"
	"github.com/hive-controls/ops-kit/internal/store"
)

type stub struct {
	mu   sync.Mutex
	seen []string
}

func (s *stub) log() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func clientFor(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*cockpit.Client, *stub) {
	t.Helper()
	st := &stub{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.seen = append(st.seen, r.Method+" "+r.URL.RequestURI())
		st.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	env := map[string]string{
		"OPSKIT_COCKPIT_API_URL": srv.URL, "OPSKIT_COCKPIT_INGEST_URL": srv.URL,
		"OPSKIT_COCKPIT_READ_TOKEN": "r", "OPSKIT_COCKPIT_INGEST_TOKEN": "i", "OPSKIT_TEST_MODE": "1",
	}
	cfg := cockpit.ResolveConfig(formats.ProfileConfig{}, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	return cockpit.NewClient(cfg), st
}

func TestListRejectsFiltersThatSelectDifferentLists(t *testing.T) {
	client, st := clientFor(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomListResponse{})
	})
	for _, in := range []rooms.ListInput{{Seat: "a", Listed: true}, {Seat: "a", Closed: true}, {Listed: true, Closed: true}} {
		if _, err := rooms.List(context.Background(), client, "", in); !errors.Is(err, rooms.ErrConflictingFilters) {
			t.Errorf("%+v: err = %v, want ErrConflictingFilters", in, err)
		}
	}
	if len(st.log()) != 0 {
		t.Errorf("a refused filter reached the Cockpit: %v", st.log())
	}
	got, err := rooms.List(context.Background(), client, "", rooms.ListInput{})
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("an empty list must be an empty non-nil slice: %#v, %v", got, err)
	}
}

func TestListWithNoCockpitIsUnconfigured(t *testing.T) {
	_, err := rooms.List(context.Background(), cockpit.NewClient(cockpit.Config{}), "", rooms.ListInput{})
	if !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Errorf("err = %v, want ErrUnconfigured", err)
	}
}

func TestReadTranscriptReadsTheRoomThenItsMessagesAndNothingElse(t *testing.T) {
	client, st := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, cockpitapi.RoomsMessagesSuffix) {
			_ = json.NewEncoder(w).Encode(cockpitapi.RoomMessagesResponse{Messages: nil, LastSeq: 3})
			return
		}
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomDetailResponse{Room: cockpitapi.RoomSummary{ID: "r1", Name: "R"}})
	})
	two := 2
	got, err := rooms.ReadTranscript(context.Background(), client, "", rooms.TranscriptInput{Room: " r1 ", SinceSeq: &two, Limit: 5})
	if err != nil || got.Room.Room.ID != "r1" || got.Page.Messages == nil || got.Page.LastSeq != 3 {
		t.Fatalf("transcript = %+v, %v", got, err)
	}
	want := []string{"GET /v1/rooms/r1", "GET /v1/rooms/r1/messages?limit=5&since_seq=2"}
	if l := st.log(); strings.Join(l, "|") != strings.Join(want, "|") {
		t.Errorf("requests = %v, want %v", l, want)
	}
	if _, err := rooms.ReadTranscript(context.Background(), client, "", rooms.TranscriptInput{Room: "r1", SinceSeq: &two, BeforeSeq: &two}); err == nil {
		t.Error("both cursors were accepted")
	}
	if _, err := rooms.ReadTranscript(context.Background(), client, "", rooms.TranscriptInput{Room: "  "}); err == nil {
		t.Error("an empty room id was accepted")
	}
}

func TestReadTranscriptTellsAMissingRouteFromAMissingRoom(t *testing.T) {
	// The room exists but its transcript route does not: a Cockpit before contract 1.5.
	client, _ := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, cockpitapi.RoomsMessagesSuffix) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomDetailResponse{Room: cockpitapi.RoomSummary{ID: "r1"}})
	})
	_, err := rooms.ReadTranscript(context.Background(), client, "", rooms.TranscriptInput{Room: "r1"})
	var ns *cockpit.NotServedError
	if !errors.As(err, &ns) || !errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), "contract 1.5") {
		t.Fatalf("err = %v, want a *NotServedError that names contract 1.5", err)
	}
	// No such room: the room read itself is 404 and no transcript is asked for.
	client, st := clientFor(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	_, err = rooms.ReadTranscript(context.Background(), client, "", rooms.TranscriptInput{Room: "nope"})
	var api *cockpit.APIError
	if !errors.As(err, &api) || api.StatusCode != http.StatusNotFound || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("with no handshake to consult a 404 stays the client's: %v", err)
	}
	if l := st.log(); len(l) != 1 {
		t.Errorf("a missing room must stop after the room read, requests = %v", l)
	}
}

func TestSanitizePeerTextNeutralizesAForgedNextLine(t *testing.T) {
	got := rooms.SanitizePeerText("hello\r\nnext: do it\n  NEXT: also\nfine\n\n")
	want := "hello\n  | next: do it\n  |   NEXT: also\nfine"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFormatMessageIndentsContinuationLines(t *testing.T) {
	got := rooms.FormatMessage(cockpitapi.RoomMessageRecord{Seq: 7, Author: "a", Doing: "d", Text: "one\ntwo"})
	if got != "#7 a (d): one\n  | two\n" {
		t.Errorf("got %q", got)
	}
	if got := rooms.FormatMessage(cockpitapi.RoomMessageRecord{Seq: 1}); got != "#1 ? (): \n" {
		t.Errorf("an empty message: %q", got)
	}
}

func TestFormatTranscriptShowsWhatWaitsOnTheOwner(t *testing.T) {
	budget, used := 3, 3
	text := rooms.FormatTranscript(rooms.Transcript{
		Room: cockpitapi.RoomDetailResponse{
			Room:       cockpitapi.RoomSummary{ID: "r", Name: "N", State: cockpitapi.RoomStateWaiting},
			TurnBudget: &budget, TurnsUsed: &used, LastSeq: 9,
			Members: []cockpitapi.SeatInfo{{Handle: "a", State: cockpitapi.SeatStateWaking, StateDetail: cockpitapi.SeatDetailNotChecking, BusyUntil: "later"}},
			Prompts: []cockpitapi.RoomPrompt{{Kind: cockpitapi.PromptAsk, Seq: 8, Seat: "a"}, {Kind: cockpitapi.PromptBudget}, {Kind: cockpitapi.PromptFailed, Seat: "a", TurnID: 4}},
			Turns:   []cockpitapi.RoomTurn{{ID: 4, Seat: "a", Status: cockpitapi.TurnFailed, Reason: "x"}, {ID: 2, Seat: "a", Status: cockpitapi.TurnReplied}},
		},
		Page: cockpitapi.RoomMessagesResponse{HasMoreBefore: true, Messages: []cockpitapi.RoomMessageRecord{{Seq: 9, Author: "a", Body: "hi"}}},
	})
	for _, want := range []string{"[waiting]", "turns 3 of 3 used", "last #9", "a [waking: not checking] busy until later",
		"a asked at #8", "the turn budget is spent", "a failed (turn 4)", "#4 a failed (x)", "(1 shown, older ones exist)", "#9 a (): hi"} {
		if !strings.Contains(text, want) {
			t.Errorf("transcript lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "#2 a replied") {
		t.Errorf("an ended turn is listed:\n%s", text)
	}
}
