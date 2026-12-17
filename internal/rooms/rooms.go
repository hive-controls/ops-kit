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
}

// Session is one agent session at a Cockpit: the identity its seat verbs send
// and the seat handle it learned when it registered.
type Session struct {
	SessionDeps
	mu   sync.Mutex
	seat string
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

func nonEmptyOr(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}

func (s *Session) nextLine(seat string, w *cockpitapi.WatcherInfo, afterTurn bool) string {
	if !s.hasT3() {
		if w != nil && len(w.Waiting) > 0 {
			return fmt.Sprintf("NEXT: turn waiting in room %q -> call room_read(room=%q)", w.Waiting[0], w.Waiting[0])
		}
		if afterTurn {
			return fmt.Sprintf("NEXT: wait for mentions via `opskit wait --seat %s` (or check room_read when woken).", seat)
		}
		return "NEXT: if finished replying, call room_post or room_manage(action=\"pass\"); otherwise wait for next wake."
	}
	return "NEXT: nothing more to do; T3 Code delivers your next room mention directly."
}
