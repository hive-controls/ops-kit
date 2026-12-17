package rooms

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
)

// The seat handlers below are the logic of the MCP tools room_read, room_post and
// room_manage. Each returns the text the tool answers with, or an error whose
// text is the tool's error message, prefixed with the tool and action as the tool
// has always printed it.

// ReadInput is a seat's read of one room. A non-nil SinceSeq or Headers makes it
// a read-only peek that moves no cursor.
type ReadInput struct {
	Room     string `json:"room"`
	Seat     string `json:"seat"`
	SinceSeq *int   `json:"since_seq"`
	Headers  bool   `json:"headers"`
}

// Read is room_read: POST /v1/rooms/read as this session's seat. The first read
// of a room in the session begins with what the room is (intro).
func (s *Session) Read(ctx context.Context, in ReadInput) (string, error) {
	if err := formats.SafeID(in.Room); err != nil {
		return "", fmt.Errorf("room_read: %w", err)
	}
	target, err := s.target(ctx, in.Room, in.Seat)
	if err != nil {
		return "", fmt.Errorf("room_read: %w", err)
	}
	resp, err := s.Client.ReadRoom(ctx, cockpitapi.ReadRoomRequest{
		RoomTarget: target,
		SinceSeq:   in.SinceSeq,
		Headers:    in.Headers,
	})
	if err != nil {
		return "", fmt.Errorf("room_read: %w", err)
	}
	var sb strings.Builder
	first := !s.wasIntroduced(in.Room)
	intro, detail := s.intro(ctx, in.Room, target.Seat)
	sb.WriteString(intro)
	invites := s.invitesKnown()
	leads := invites && s.readerLeads(ctx, target, resp, detail)
	if resp.Text != "" {
		sb.WriteString(SanitizePeerText(resp.Text))
	} else {
		if resp.TurnTrigger == cockpitapi.TurnTriggerOwner {
			sb.WriteString(OwnerAsked + "\n")
		}
		sb.WriteString(briefLine(resp.Brief))
		if resp.Skipped > 0 {
			fmt.Fprintf(&sb, "%d older unread message(s) not shown.\n", resp.Skipped)
		}
		if len(resp.Messages) == 0 {
			sb.WriteString("No new messages in room.")
		}
		for _, m := range resp.Messages {
			sb.WriteString(formatMessage(m, leads))
		}
	}
	if invites {
		if extras := s.readExtras(ctx, target, resp, leads, first, in.SinceSeq != nil || in.Headers); extras != "" {
			if !strings.HasSuffix(sb.String(), "\n") {
				sb.WriteByte('\n')
			}
			sb.WriteString(strings.TrimRight(extras, "\n"))
		}
	}
	sb.WriteByte('\n')
	if in.SinceSeq != nil || in.Headers {
		fmt.Fprintf(&sb, "NEXT: that was a read-only peek; call room_read(room=%q) to claim/advance cursor if woken.", in.Room)
	} else {
		fmt.Fprintf(&sb, "NEXT: room_post(room=%q, text=<reply>, doing=<summary>) or room_manage(action=\"pass\", room=%q)", in.Room, in.Room)
	}
	return sb.String(), nil
}

// wasIntroduced reports whether this session has read the room before.
func (s *Session) wasIntroduced(room string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.introduced[room]
}

// readExtras is what a read adds with contract 1.7: in every read of the
// room's lead, that it leads and the asks that wait for it (leadBlock), and, on
// the first read of the room in this session or a turn the owner caused (an
// approval is one), the invites the reader asked for with their start lines. A
// peek does not ask for the invites.
func (s *Session) readExtras(ctx context.Context, target cockpitapi.RoomTarget, resp cockpitapi.ReadRoomResponse, leads, first, peek bool) string {
	out := ""
	if leads {
		out = leadBlock(resp.Asks, target.Room)
	}
	if !peek && (first || resp.TurnTrigger == cockpitapi.TurnTriggerOwner) {
		out += s.leadInvites(ctx, target)
	}
	return out
}

// readerLeads reports whether the reader leads the room. It is read each time,
// never remembered, so a seat made lead later is told at its next read: only
// the lead gets asks (ReadRoomResponse.Asks); else the room tells, from the
// intro's GET or one more.
func (s *Session) readerLeads(ctx context.Context, target cockpitapi.RoomTarget, resp cockpitapi.ReadRoomResponse, detail *cockpitapi.RoomDetailResponse) bool {
	if len(resp.Asks) > 0 {
		return true
	}
	if target.Seat == "" {
		return false
	}
	if detail == nil {
		d, err := s.Client.GetRoom(ctx, target.Room)
		if err != nil {
			return false
		}
		detail = &d
	}
	return strings.EqualFold(detail.Room.Lead, target.Seat)
}

// intro is FormatIntro for the first read of a room in this session, read with
// GET /v1/rooms/{id} (which moves no cursor), and "" for every later read. It is
// tried once per room: when the GET fails the read goes on without it. It also
// returns the room it read, nil when it read none.
func (s *Session) intro(ctx context.Context, room, seat string) (string, *cockpitapi.RoomDetailResponse) {
	s.mu.Lock()
	done := s.introduced[room]
	if s.introduced == nil {
		s.introduced = map[string]bool{}
	}
	s.introduced[room] = true
	s.mu.Unlock()
	if done {
		return "", nil
	}
	d, err := s.Client.GetRoom(ctx, room)
	if err != nil {
		return "", nil
	}
	return FormatIntro(d, seat), &d
}

// PostInput is a seat's message to one room.
type PostInput struct {
	Room    string `json:"room"`
	Text    string `json:"text"`
	Doing   string `json:"doing"`
	Seat    string `json:"seat"`
	Forward int    `json:"forward"`
}

// Post is room_post: POST /v1/rooms/post with a fresh client id, so the client's
// one retry of a lost answer is the same post.
func (s *Session) Post(ctx context.Context, in PostInput) (string, error) {
	if err := formats.SafeID(in.Room); err != nil {
		return "", fmt.Errorf("room_post: %w", err)
	}
	if strings.TrimSpace(in.Text) == "" {
		return "", errors.New("room_post: text is required")
	}
	if strings.TrimSpace(in.Doing) == "" {
		return "", errors.New("room_post: doing is required")
	}
	if in.Forward < 0 {
		return "", errors.New("room_post: forward must be the seq of an ask to you")
	}
	if in.Forward > 0 {
		if err := s.invitesServed(ctx); err != nil {
			return "", fmt.Errorf("room_post: forward: %w", err)
		}
	}
	target, err := s.target(ctx, in.Room, in.Seat)
	if err != nil {
		return "", fmt.Errorf("room_post: %w", err)
	}
	resp, err := s.Client.PostRoom(ctx, cockpitapi.PostRoomRequest{
		RoomTarget: target,
		ID:         fmt.Sprintf("rm-%d", s.Now().UnixNano()),
		Text:       in.Text,
		Doing:      in.Doing,
		Forward:    in.Forward,
	})
	if err != nil {
		return "", fmt.Errorf("room_post: %w", err)
	}
	seat := s.seatOrPlaceholder(in.Seat)
	return fmt.Sprintf("Posted to %s (seq %d).\n%s%s", in.Room, resp.Seq, postNotes(resp.Notes), s.nextLine(seat, resp.Watcher, true)), nil
}

// ManageInput is one room_manage call: Action selects what the other fields mean.
type ManageInput struct {
	Action    string   `json:"action"`
	Room      string   `json:"room"`
	Seat      string   `json:"seat"`
	Handle    string   `json:"handle"`
	Alias     string   `json:"alias"`
	Lane      string   `json:"lane"`
	Listed    bool     `json:"listed"`
	Text      string   `json:"text"`
	Seq       int      `json:"seq"`
	Strike    int      `json:"strike"`
	Minutes   int      `json:"minutes"`
	Clear     bool     `json:"clear"`
	Reaction  string   `json:"reaction"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Purpose   string   `json:"purpose"`
	Members   []string `json:"members"`
	Note      string   `json:"note"`
	Request   string   `json:"request"`
	RequestID string   `json:"request_id"`
	// Code and Invites are contract 1.7 (rooms.invites): the code accept
	// redeems, and the invites a create or invite request asks for.
	Code    string                  `json:"code"`
	Invites []cockpitapi.InviteSpec `json:"invites"`
}

// Manage is room_manage: register, list, join, leave, brief, busy, pass, pin,
// react, request, list_requests and confirm; with rooms.invites also accept and
// invites.
func (s *Session) Manage(ctx context.Context, in ManageInput) (string, error) {
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "register":
		return s.register(ctx, in)
	case "list":
		// The joinable list has no seat filter; the client ignores a seat for it.
		seat := nonEmptyOr(in.Seat, s.Seat())
		if in.Listed {
			seat = ""
		}
		rooms, err := List(ctx, s.Client, "", ListInput{Seat: seat, Listed: in.Listed})
		if err != nil {
			return "", fmt.Errorf("room_manage list: %w", err)
		}
		if len(rooms) == 0 {
			return "No rooms.\n" + s.nextLine(s.seatOrPlaceholder(in.Seat), nil, true), nil
		}
		return FormatList(rooms, in.Listed) + s.nextLine(s.seatOrPlaceholder(in.Seat), nil, true), nil
	case "join", "leave", "pass", "brief", "pin", "react", "busy":
		return s.act(ctx, action, in)
	case "accept":
		return s.accept(ctx, in)
	case "invites":
		return s.invites(ctx, in)
	case "request":
		if strings.TrimSpace(in.Kind) == "" {
			return "", errors.New("room_manage request: kind is required")
		}
		if usesInvites(in) {
			for _, inv := range in.Invites {
				if (strings.TrimSpace(inv.Provider) == "") != (strings.TrimSpace(inv.Model) == "") {
					return "", fmt.Errorf("room_manage request: invite @%s: %s", redact.OneLine(inv.Seat), ProviderModelRule)
				}
			}
			if err := s.invitesServed(ctx); err != nil {
				return "", fmt.Errorf("room_manage request: invites: %w", err)
			}
		}
		target, err := s.target(ctx, in.Room, in.Seat)
		if err != nil {
			return "", fmt.Errorf("room_manage request: %w", err)
		}
		resp, err := s.Client.RequestRoom(ctx, cockpitapi.RequestRoomPayload{
			RoomTarget: target,
			Kind:       in.Kind,
			Name:       in.Name,
			Purpose:    in.Purpose,
			Members:    in.Members,
			Note:       in.Note,
			Invites:    in.Invites,
		})
		if err != nil {
			return "", fmt.Errorf("room_manage request: %w", err)
		}
		seat := s.seatOrPlaceholder(in.Seat)
		after := ""
		if len(in.Invites) > 0 {
			after = " Once approved, your first room_read of the room, or room_manage(action=\"invites\"), gives each invite's start line."
		}
		return fmt.Sprintf("Requested room action %s (%s). The owner decides it; room_manage(action=\"list_requests\") shows the answer.%s\n%s%s",
			resp.Request.ID, resp.Request.Status, after, formatInviteSpecs(in.Invites), s.nextLine(seat, resp.Watcher, true)), nil
	case "list_requests":
		reqs, err := Requests(ctx, s.Client, "", nonEmptyOr(in.Seat, s.Seat()))
		if err != nil {
			return "", fmt.Errorf("room_manage list_requests: %w", err)
		}
		if len(reqs) == 0 {
			return "No requests.", nil
		}
		return FormatRequests(reqs), nil
	case "confirm":
		if s.invitesKnown() {
			return "", fmt.Errorf("room_manage confirm: %w", ErrOwnerApproves)
		}
		reqID := nonEmptyOr(in.Request, in.RequestID)
		if err := formats.SafeID(reqID); err != nil {
			return "", fmt.Errorf("room_manage confirm: %w", err)
		}
		target, err := s.target(ctx, "", in.Seat)
		if err != nil {
			return "", fmt.Errorf("room_manage confirm: %w", err)
		}
		resp, err := s.Client.ConfirmRoomRequest(ctx, target, reqID)
		if err != nil {
			return "", fmt.Errorf("room_manage confirm: %w", err)
		}
		seat := s.seatOrPlaceholder(in.Seat)
		return fmt.Sprintf("Confirmed request %s (room=%s).\n%s",
			reqID, resp.Room, s.nextLine(seat, resp.Watcher, true)), nil
	default:
		return "", fmt.Errorf("room_manage: unknown action %q", in.Action)
	}
}

func (s *Session) register(ctx context.Context, in ManageInput) (string, error) {
	wakeKind, wakeAddr := s.wake()
	repo, err := s.Project(ctx)
	if err != nil {
		return "", fmt.Errorf("room_manage register: %w", err)
	}
	// "seat" names the seat here as in every other call; "handle" is the older word for it.
	asked := nonEmptyOr(in.Handle, strings.TrimSpace(in.Seat))
	resp, err := s.Client.TakeSeat(ctx, cockpitapi.TakeSeatRequest{
		Repo:        repo,
		MachineID:   s.MachineID,
		Runtime:     s.Runtime(),
		SessionID:   s.SessionID(),
		WakeKind:    wakeKind,
		WakeAddress: wakeAddr,
		Handle:      asked,
		Alias:       in.Alias,
		Lane:        in.Lane,
	})
	if err != nil {
		return "", fmt.Errorf("room_manage register: %w", err)
	}
	if resp.Seat.Handle != "" {
		s.setSeat(resp.Seat.Handle)
	}
	seat := s.seatOrPlaceholder(resp.Seat.Handle)
	next := s.nextLine(seat, nil, true)
	if asked != "" && !strings.EqualFold(asked, seat) {
		next = fmt.Sprintf("You asked for @%s, but this session already holds @%s and a seat keeps its name.\n%s", SanitizePeerText(asked), seat, next)
	}
	extra := ""
	if resp.Created != nil {
		if *resp.Created {
			extra += ", status=created"
		} else {
			extra += ", status=resumed"
		}
	}
	if resp.Renamed != "" {
		extra += ", renamed_from=" + resp.Renamed
	}
	return fmt.Sprintf("Registered room seat @%s (machine=%s, runtime=%s, wake=%s%s)\n%s",
		seat, nonEmptyOr(resp.Seat.MachineID, s.MachineID), nonEmptyOr(resp.Seat.Runtime, s.Runtime()), wakeKind, extra, next), nil
}

// act is the seat actions that name a room (and busy, which does not).
func (s *Session) act(ctx context.Context, action string, in ManageInput) (string, error) {
	fail := func(err error) (string, error) { return "", fmt.Errorf("room_manage %s: %w", action, err) }
	if action != "busy" {
		if err := formats.SafeID(in.Room); err != nil {
			return fail(err)
		}
	}
	var (
		resp    cockpitapi.RoomActionResponse
		err     error
		summary string
		after   bool
	)
	target, terr := s.target(ctx, in.Room, in.Seat)
	if terr != nil {
		return fail(terr)
	}
	switch action {
	case "join":
		resp, err = s.Client.JoinRoom(ctx, target)
		summary = fmt.Sprintf("Joined room %s.", in.Room)
	case "leave":
		resp, err = s.Client.LeaveRoom(ctx, target)
		summary = fmt.Sprintf("Left room %s.", in.Room)
		after = true
	case "pass":
		resp, err = s.Client.PassRoom(ctx, target)
		summary = fmt.Sprintf("Passed turn in %s.", in.Room)
		after = true
	case "brief":
		if strings.TrimSpace(in.Text) == "" {
			return "", errors.New("room_manage brief: text is required")
		}
		resp, err = s.Client.BriefRoom(ctx, target, in.Text)
		summary = fmt.Sprintf("Briefing saved for %s.", in.Room)
		after = true
	case "pin":
		resp, err = s.Client.PinRoom(ctx, target, in.Text, in.Seq, in.Strike)
		summary = fmt.Sprintf("Updated pin in %s.", in.Room)
	case "react":
		if in.Seq < 1 {
			return "", errors.New("room_manage react: seq >= 1 is required")
		}
		switch in.Reaction {
		case "+1", "-1", "none":
		default:
			return "", errors.New("room_manage react: reaction must be one of +1, -1, none")
		}
		resp, err = s.Client.ReactRoom(ctx, target, in.Seq, in.Reaction)
		summary = fmt.Sprintf("Reaction %s on #%d in %s (+%d -%d).", in.Reaction, in.Seq, in.Room, resp.Up, resp.Down)
	case "busy":
		busyTarget := target
		busyTarget.Room = ""
		resp, err = s.Client.BusyRoom(ctx, busyTarget, in.Minutes, in.Clear)
		if resp.BusyUntil == "" {
			summary = "Busy marker cleared."
		} else {
			summary = fmt.Sprintf("Marked busy until %s.", resp.BusyUntil)
		}
	}
	if err != nil {
		return fail(err)
	}
	seat := s.seatOrPlaceholder(in.Seat)
	return summary + "\n" + s.nextLine(seat, resp.Watcher, after), nil
}
