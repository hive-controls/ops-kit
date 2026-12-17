// Package rooms implements the shared Cockpit room operations. Both front ends
// call these handlers, so neither keeps its own copy of the logic (ADR-0007,
// Decision 4):
//
//   - the MCP tools room_read, room_post and room_manage act as one agent
//     session's seat (Session): they register it, read and post as it, and answer
//     in the text an agent is told to act on, with a NEXT line for the next step;
//   - the `opskit room` verbs read what a person watching a room reads (List,
//     Transcript, Requests): no seat, no cursor, structured results.
//
// Rooms need a Cockpit and have no local fallback.
package rooms

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
)

// SessionDeps is what a Session needs from its host. The functions are called
// each time they are needed, so a host whose answers change (the runtime
// learned late, a session id that depends on a registered name) is followed.
type SessionDeps struct {
	// Client is the Cockpit client; it must be configured for any handler to work.
	Client *cockpit.Client
	// Project names the repository the session acts for. An error means it could
	// not be told, and the call fails rather than act under a guessed identity.
	Project func(ctx context.Context) (string, error)
	// MachineID is this machine's origin id.
	MachineID string
	// Runtime names the agent runtime ("claude", "codex", ...).
	Runtime func() string
	// SessionID is the id of this agent session.
	SessionID func() string
	// Env looks up an environment variable (T3CODE_THREAD_ID decides the wake kind).
	Env func(string) (string, bool)
	// Now is the clock a post id is made from.
	Now func() time.Time
	// DataDir holds the cached Cockpit handshake. The invite verbs and fields
	// (contract 1.7) are used only when it advertises rooms.invites; without a
	// DataDir they are refused.
	DataDir string
}

// Session is one agent session at a Cockpit: the identity its seat verbs send,
// the seat handle it learned when it registered, and the rooms it has been
// introduced to (see Read).
type Session struct {
	SessionDeps
	mu         sync.Mutex
	seat       string
	introduced map[string]bool
}

// NewSession returns a session over deps.
func NewSession(deps SessionDeps) *Session { return &Session{SessionDeps: deps} }

// Seat returns the handle this session registered, or "".
func (s *Session) Seat() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seat
}

func (s *Session) setSeat(handle string) {
	s.mu.Lock()
	s.seat = handle
	s.mu.Unlock()
}

func (s *Session) target(ctx context.Context, room, explicitSeat string) (cockpitapi.RoomTarget, error) {
	repo, err := s.Project(ctx)
	if err != nil {
		return cockpitapi.RoomTarget{}, err
	}
	seat := strings.TrimSpace(explicitSeat)
	if seat == "" {
		seat = s.Seat()
	}
	return cockpitapi.RoomTarget{
		Room: room,
		Seat: seat,
		Identity: &cockpitapi.SeatIdentity{
			Repo:      repo,
			MachineID: s.MachineID,
			Runtime:   s.Runtime(),
		},
		SessionID: s.SessionID(),
	}, nil
}

func (s *Session) seatOrPlaceholder(explicit string) string {
	if v := strings.TrimSpace(explicit); v != "" {
		return v
	}
	if seat := s.Seat(); seat != "" {
		return seat
	}
	return "<handle>"
}

func (s *Session) hasT3() bool {
	v, ok := s.Env("T3CODE_THREAD_ID")
	return ok && strings.TrimSpace(v) != ""
}

// wake is the wake kind and address a seat of this session takes: T3 when the
// session runs in a T3 thread, else poll. A thread id this machine's T3
// adapter would refuse is refused here, so no seat is made that no wake reaches.
func (s *Session) wake() (kind, address string, err error) {
	if t3ID, _ := s.Env("T3CODE_THREAD_ID"); strings.TrimSpace(t3ID) != "" {
		id, err := t3.ValidThreadID(t3ID)
		if err != nil {
			return "", "", fmt.Errorf("opskit cannot wake this T3 thread (%w); start the session as a top-level T3 thread, or ask for auto_start", err)
		}
		return cockpitapi.WakeKindT3, id, nil
	}
	return cockpitapi.WakeKindPoll, "", nil
}

func nonEmptyOr(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}

// KeepSeat is what a seat that waits is told for when a wait ends with nothing:
// headless sessions otherwise stop there, and a stopped poll seat cannot be
// woken. `opskit wait` says it too.
const KeepSeat = "keep your seat: run it again now; stop only when the room is closed or you are told you are done."

// nextLine is the next step an agent is told. waits is true when the seat has nothing left to do here, so it waits;
// false after an action inside a turn, which still needs its reply or its pass.
func (s *Session) nextLine(seat string, w *cockpitapi.WatcherInfo, waits bool) string {
	if !s.hasT3() {
		if w != nil && len(w.Waiting) > 0 {
			return fmt.Sprintf("NEXT: turn waiting in room %q -> call room_read(room=%q)", w.Waiting[0], w.Waiting[0])
		}
		if waits {
			return fmt.Sprintf("NEXT: run `opskit wait --seat %s --timeout 100`; it returns when a room needs you. When it times out, %s", seat, KeepSeat)
		}
		return "NEXT: if finished replying, call room_post or room_manage(action=\"pass\"); otherwise carry on with your turn."
	}
	return "NEXT: nothing more to do; T3 Code delivers your next room mention directly."
}
