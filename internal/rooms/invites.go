package rooms

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
)

// Invites and the room lead (contract 1.7, capability rooms.invites; ADR-0010).
// Every verb and field of it is used only with a Cockpit whose handshake
// advertises the capability: a 1.6 server ignores the new fields without an
// error, so its answer proves nothing.

// maxCodeBytes is the longest invite code a client takes (cockpitapi
// rooms_invites.go: opaque text of at most 64 bytes).
const maxCodeBytes = 64

// StartLine is the one line an invited session needs: the lead passes it to the
// session it starts, the daemon to the thread it starts, or the owner pastes it.
// It is made here and nowhere else in the kit (the web UI has its own copy, in
// the same words). ok is false when a part could not be put in a line safely:
// room and seat must be safe ids, and the code printable ASCII without spaces,
// quotes or backslashes, at most 64 bytes.
func StartLine(room, seat, code string) (line string, ok bool) {
	if formats.SafeID(room) != nil || formats.SafeID(seat) != nil || !validCode(code) {
		return "", false
	}
	return fmt.Sprintf("Join room %s as @%s: call room_manage(action=\"accept\", code=\"%s\") and follow its NEXT line.", room, seat, code), true
}

func validCode(code string) bool {
	if code == "" || len(code) > maxCodeBytes {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if c <= ' ' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// startHow is what the seat that asked is told to do with its start lines.
const startHow = "Give each line only to the session you start for it, as its first message: a T3 thread, or a terminal session, which keeps its seat with `opskit wait`. Never post a line or a code in the room. If you cannot start sessions, tell @owner which seats wait; the owner copies each line in the Cockpit page (\"Copy start line\"). A line works once, on its machine, until it expires."

// youLead tells the reader that it leads the room and what that means.
const youLead = "You lead this room: members' @owner questions come to you first. Pass on what only the owner can decide (forward=<seq>, else ask @owner in the room); never decide it, and never ask it again. [ask to the owner] needs nothing from you. Give @owner the final result once."

// memberAsks tells a member who is not the lead how to ask the owner: as
// usual, with @owner; the lead named sees it first. Results go to the lead,
// or each one would wait on the owner as a question.
const memberAsks = "Ask the owner with @owner; the lead @%[1]s sees it first and answers or passes it on. Give your results to @%[1]s, not to @owner.\n"

// passOn is how the lead handles an ask: shown above the asks that wait.
const passOn = "If a question is the owner's to decide, pass it on with its call below; do not decide it. Otherwise answer the asker by mentioning them."

// askForRoom is the call for a room with new seats, named where an agent
// reached for another action.
const askForRoom = "to ask for a room with new seats use action=request, kind=create"

// maxAskRunes bounds the first line of an ask shown to the lead.
const maxAskRunes = 200

// ProviderModelRule is the rule for an invite's provider and model, in the
// words the tool, the room_manage refusal and the daemon's refusal share: T3
// takes them only together (contract 1.7: one alone is 400).
const ProviderModelRule = "provider and model go together: give both or neither"

// ErrOwnerApproves is the answer to a seat's confirm on a Cockpit with
// rooms.invites: only the owner approves a request (contract 1.7, a seat's
// confirm is always 403 there).
var ErrOwnerApproves = errors.New("only the owner approves a request: in the Cockpit's browser page, or with `opskit room owner confirm-request` at their terminal")

// ErrNoInvites wraps the refusal of an invite verb or field on a Cockpit that
// does not advertise rooms.invites.
var ErrNoInvites = errors.New("this Cockpit does not offer invites or a room lead (capability rooms.invites)")

// invitesServed refuses an invite verb unless the handshake advertises
// rooms.invites (cockpit.Advertises: a stale or missing cache is fetched once).
func (s *Session) invitesServed(ctx context.Context) error {
	if strings.TrimSpace(s.DataDir) == "" {
		return fmt.Errorf("%w: the kit has no data directory to read the handshake from", ErrNoInvites)
	}
	if err := cockpit.Advertises(ctx, s.Client, s.DataDir, cockpitapi.CapabilityRoomsInvites); err != nil {
		var ns *cockpit.NotServedError
		if errors.As(err, &ns) {
			return fmt.Errorf("%w; update the Cockpit, or ask the owner to add the seat", ErrNoInvites)
		}
		return err
	}
	return nil
}

// invitesKnown is the cheap reading for what a read adds: the cached handshake
// advertises rooms.invites. It never touches the network.
func (s *Session) invitesKnown() bool {
	if strings.TrimSpace(s.DataDir) == "" || s.Client == nil {
		return false
	}
	return cockpit.ReadMetaCache(s.DataDir, s.Client.Config().APIURL).Capable(cockpitapi.CapabilityRoomsInvites)
}

// accept is room_manage accept: the session redeems an invite's code and takes
// its seat, with the same identity and wake kind as register.
func (s *Session) accept(ctx context.Context, in ManageInput) (string, error) {
	fail := func(err error) (string, error) { return "", fmt.Errorf("room_manage accept: %w", err) }
	code := strings.TrimSpace(in.Code)
	if !validCode(code) {
		return fail(errors.New("code is required: copy it exactly from the start line"))
	}
	if err := s.invitesServed(ctx); err != nil {
		return fail(err)
	}
	wakeKind, wakeAddr, err := s.wake()
	if err != nil {
		return fail(err)
	}
	repo, err := s.Project(ctx)
	if err != nil {
		return fail(err)
	}
	resp, err := s.Client.AcceptInvite(ctx, cockpitapi.AcceptInviteRequest{
		Code:        code,
		MachineID:   s.MachineID,
		Repo:        repo,
		Runtime:     s.Runtime(),
		SessionID:   s.SessionID(),
		WakeAddress: wakeAddr,
		WakeKind:    wakeKind,
	})
	if err != nil {
		return fail(err)
	}
	seat := resp.Seat.Handle
	if seat == "" {
		seat = resp.Invite.Seat
	}
	if seat != "" {
		s.setSeat(seat)
	}
	room := nonEmptyOr(resp.Room.ID, resp.Invite.Room)
	var sb strings.Builder
	fmt.Fprintf(&sb, "You are @%s in room %s", redact.OneLine(seat), redact.OneLine(room))
	if name := redact.OneLine(resp.Room.Name); name != "" && name != room {
		fmt.Fprintf(&sb, " (%s)", name)
	}
	fmt.Fprintf(&sb, " (wake=%s).\n", wakeKind)
	if resp.Room.Purpose != "" {
		fmt.Fprintf(&sb, "Purpose: %s\n", peerBlock(resp.Room.Purpose))
	}
	if resp.Room.Lead != "" {
		fmt.Fprintf(&sb, memberAsks, redact.OneLine(resp.Room.Lead))
	}
	if resp.Invite.Brief != "" {
		from := "the owner"
		if by := redact.OneLine(resp.Invite.AskedBy); by != "" {
			from = "@" + by
		}
		fmt.Fprintf(&sb, "Task from %s: %s\n", from, peerBlock(resp.Invite.Brief))
	}
	fmt.Fprintf(&sb, "NEXT: call room_read(room=%q), then do your task and post to the room.", room)
	if s.hasT3() {
		sb.WriteString(" T3 Code delivers your next room mention directly.")
	} else {
		fmt.Fprintf(&sb, " When you have nothing left to do, run `opskit wait --seat %s --timeout 100`.", redact.OneLine(nonEmptyOr(seat, "<handle>")))
	}
	return sb.String(), nil
}

// invites is room_manage invites: the invites this seat asked for, with a start
// line for each open one.
func (s *Session) invites(ctx context.Context, in ManageInput) (string, error) {
	fail := func(err error) (string, error) { return "", fmt.Errorf("room_manage invites: %w", err) }
	if len(in.Invites) > 0 || strings.TrimSpace(in.Kind) != "" || strings.TrimSpace(in.Name) != "" {
		return fail(errors.New("invites lists your invites; " + askForRoom))
	}
	if in.Room != "" {
		if err := formats.SafeID(in.Room); err != nil {
			return fail(err)
		}
	}
	if err := s.invitesServed(ctx); err != nil {
		return fail(err)
	}
	target, err := s.target(ctx, in.Room, in.Seat)
	if err != nil {
		return fail(err)
	}
	invs, err := s.Client.SeatInvites(ctx, target)
	if err != nil {
		return fail(err)
	}
	if len(invs) == 0 {
		return "No open or pending invites.\n" + s.nextLine(s.seatOrPlaceholder(in.Seat), nil, true), nil
	}
	return FormatSeatInvites(invs) + s.nextLine(s.seatOrPlaceholder(in.Seat), nil, true), nil
}

// FormatSeatInvites is the invites of the seat that asked for them, one line
// each, and the start line of each open invite the seat may start itself; each
// line ends in a newline. A daemon start's line is shown only when the start
// failed (then it still works), so no one starts a second session for it.
func FormatSeatInvites(invs []cockpitapi.RoomInvite) string {
	var sb strings.Builder
	lines := 0
	sb.WriteString("Invites:\n")
	for _, inv := range invs {
		fmt.Fprintf(&sb, "  - @%s in %s: %s", redact.OneLine(inv.Seat), redact.OneLine(inv.Room), inviteState(inv))
		sb.WriteByte('\n')
		if inv.Status != cockpitapi.InviteOpen || (inv.AutoStart && inv.Start != cockpitapi.StartFailed) {
			continue
		}
		if line, ok := StartLine(inv.Room, inv.Seat, inv.Code); ok {
			fmt.Fprintf(&sb, "    start line: %s\n", line)
			lines++
		}
	}
	if lines > 0 {
		sb.WriteString(startHow + "\n")
	}
	return sb.String()
}

// inviteState is an invite's status in words: pending, open with its machine
// and expiry, and a daemon start's state.
func inviteState(inv cockpitapi.RoomInvite) string {
	one := redact.OneLine
	switch inv.Status {
	case cockpitapi.InvitePending:
		return "pending, waits for the owner's approval"
	case cockpitapi.InviteOpen:
	default:
		return one(inv.Status)
	}
	st := "open"
	if inv.MachineID != "" {
		st += " on machine " + one(inv.MachineID)
	}
	if inv.Repo != "" {
		st += ", repo " + one(inv.Repo)
	}
	if inv.ExpiresAt != "" {
		st += ", until " + one(inv.ExpiresAt)
	}
	if inv.AutoStart {
		switch inv.Start {
		case cockpitapi.StartFailed:
			st += "; opskit on " + one(nonEmptyOr(inv.MachineID, "its machine")) + " could not start it"
			if inv.Reason != "" {
				st += " (" + one(inv.Reason) + ")"
			}
			st += ", so start it by hand"
		case cockpitapi.StartStarted:
			st += "; opskit on " + one(nonEmptyOr(inv.MachineID, "its machine")) + " started it"
		default:
			st += "; opskit on " + one(nonEmptyOr(inv.MachineID, "its machine")) + " starts it (" + one(nonEmptyOr(inv.Start, cockpitapi.StartWaiting)) + ")"
		}
	}
	return st
}

// formatInviteSpecs is what a request proposes to invite, one indented line each.
func formatInviteSpecs(specs []cockpitapi.InviteSpec) string {
	one := redact.OneLine
	var sb strings.Builder
	for _, in := range specs {
		fmt.Fprintf(&sb, "    invite: @%s", one(in.Seat))
		if in.MachineID != "" {
			fmt.Fprintf(&sb, " on %s", one(in.MachineID))
		}
		if in.Repo != "" {
			fmt.Fprintf(&sb, " in %s", one(in.Repo))
		}
		if in.AutoStart {
			sb.WriteString(", the daemon starts it")
			if in.Provider != "" || in.Model != "" {
				fmt.Fprintf(&sb, " (%s)", one(strings.Trim(in.Provider+" "+in.Model, " ")))
			} else {
				sb.WriteString(" (T3's default model)")
			}
		}
		if in.Brief != "" {
			fmt.Fprintf(&sb, ": %s", one(in.Brief))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// leadBlock is what every read of the room's lead adds: that it leads, and
// the open asks to it, as the server lists them (ReadRoomResponse.Asks), each
// with who asks, the first line of the question and the call that passes it on.
func leadBlock(asks []cockpitapi.RoomPinLine, room string) string {
	var sb strings.Builder
	sb.WriteString(youLead + "\n")
	if len(asks) == 0 {
		return sb.String()
	}
	sb.WriteString("Waiting for your answer. " + passOn + "\n")
	for _, a := range asks {
		fmt.Fprintf(&sb, "  - #%d @%s asks the owner: %s\n", a.Seq, redact.OneLine(nonEmptyOr(a.Author, "?")), firstLine(a.Text))
		fmt.Fprintf(&sb, "    pass on: room_post(room=%q, forward=%d, text=..., doing=...)\n", room, a.Seq)
	}
	return sb.String()
}

// firstLine is the first non-empty line of an ask, without its leading @owner,
// safe for a terminal and at most maxAskRunes long.
func firstLine(text string) string {
	text = strings.TrimSpace(text)
	if at := "@" + cockpitapi.OwnerMention; len(text) >= len(at) && strings.EqualFold(text[:len(at)], at) {
		text = strings.TrimLeft(text[len(at):], " :,")
	}
	for _, ln := range strings.Split(SanitizePeerText(text), "\n") {
		if ln = redact.Terminal(ln, redact.TerminalOptions{MaxRunes: maxAskRunes, Ellipsis: true}); ln != "" {
			return ln
		}
	}
	return ""
}

// leadInvites is what a read adds for the seat that asked for invites in this
// room: its invites and their start lines. It is asked for on the first read of
// a room in a session and on a turn the owner caused (an approval is one), and
// is "" when there are none or the list cannot be read.
func (s *Session) leadInvites(ctx context.Context, target cockpitapi.RoomTarget) string {
	invs, err := s.Client.SeatInvites(ctx, target)
	if err != nil || len(invs) == 0 {
		return ""
	}
	return FormatSeatInvites(invs)
}

// usesInvites reports whether a request uses the 1.7 fields.
func usesInvites(in ManageInput) bool {
	return len(in.Invites) > 0 || strings.EqualFold(strings.TrimSpace(in.Kind), cockpitapi.RequestKindInvite)
}

// postNotes is the reply's notes, one line each (where an ask went).
func postNotes(notes []string) string {
	var sb strings.Builder
	for _, n := range notes {
		if n = redact.OneLine(n); n != "" {
			fmt.Fprintf(&sb, "Note: %s\n", n)
		}
	}
	return sb.String()
}
