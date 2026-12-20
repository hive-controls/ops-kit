package rooms

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/redact"
)

// The owner actions (ADR-0007 Decision 8): what the owner of a Cockpit's rooms
// does, through POST /v1/rooms/owner/<action> with the admin token. OwnerActions
// is the one list of them: `opskit room owner`, its help and its tests are made
// from it, and each row is the handler of its action (what it needs, what it
// says when done). Only a person may run them (the policy floor, and the
// command's terminal check and typed yes); this package does not decide who
// calls, but it never sends an action that was not confirmed (Owner).

// Inputs of an owner action. Each names one field of cockpitapi.RoomOwnerRequest
// and is the flag of the same name on the command line.
const (
	InRoom    = "room"    // Room
	InSeat    = "seat"    // Seat
	InName    = "name"    // Name
	InPurpose = "purpose" // Purpose
	InMember  = "member"  // Members, one per use
	InBudget  = "budget"  // Budget
	InListed  = "listed"  // Listed
	InText    = "text"    // Text
	InID      = "id"      // ID (send: made when absent)
	InOff     = "off"     // On=false (pause and mute send On=true without it)
	InSeq     = "seq"     // Seq
	InTurn    = "turn"    // TurnID
	InRequest = "request" // Request
	InReason  = "reason"  // Reason
	InInvite  = "invite"  // Invite (an invite id)
	InBrief   = "brief"   // Invites[0].Brief, the invited seat's task
	InMachine = "machine" // Invites[0].MachineID (the CLI defaults it to this machine)
	InRepo    = "repo"    // Invites[0].Repo
	InMinutes = "minutes" // Minutes
	InAlias   = "alias"   // Alias ("" clears it)
)

// OwnerAction is one owner action.
type OwnerAction struct {
	// Verb is the command-line name ("add-member"); Action the wire name
	// (cockpitapi.RoomOwnerAddMember).
	Verb, Action string
	// Summary is one line of help.
	Summary string
	// Required and Optional are the inputs it takes, in help order.
	Required, Optional []string
	// Warning, when set, is what the action does that cannot be undone; it is
	// shown with the plan.
	Warning  func(cockpitapi.RoomOwnerRequest) string
	planLine func(cockpitapi.RoomOwnerRequest) string
	check    func(cockpitapi.RoomOwnerRequest) error
	done     func(cockpitapi.RoomOwnerRequest, cockpitapi.RoomOwnerResponse) string
	// capability, when set, is what the action needs besides rooms.owner (the
	// actions of contract 1.7 and 1.8): it is sent only to a Cockpit that
	// advertises it.
	capability string
}

// capabilityOffers names what each capability an owner action may need offers,
// for the refusal on a Cockpit that does not advertise it.
var capabilityOffers = map[string]string{
	cockpitapi.CapabilityRoomsInvites:    "invites and a room lead",
	cockpitapi.CapabilityRoomsDiscussion: "timed discussions",
	cockpitapi.CapabilityRoomsAlias:      "the shown name of a seat",
}

// Capability is what the action needs besides rooms.owner, or "" when it needs
// nothing more.
func (a OwnerAction) Capability() string { return a.capability }

// Takes reports whether the action takes the input.
func (a OwnerAction) Takes(input string) bool {
	for _, in := range append(append([]string(nil), a.Required...), a.Optional...) {
		if in == input {
			return true
		}
	}
	return false
}

func onOff(req cockpitapi.RoomOwnerRequest, on, off string) string {
	if req.On != nil && !*req.On {
		return off
	}
	return on
}

// firstInvite is the one invite an invite action carries.
func firstInvite(r cockpitapi.RoomOwnerRequest) cockpitapi.InviteSpec {
	if len(r.Invites) == 0 {
		return cockpitapi.InviteSpec{Seat: r.Seat}
	}
	return r.Invites[0]
}

// inviteDone is an invite as the owner is told of it: id, seat, state and, while
// it is open and nothing else starts it, its start line.
func inviteDone(inv cockpitapi.RoomInvite) string {
	out := fmt.Sprintf("Invite %s: @%s in %s, %s.", redact.OneLine(inv.ID), redact.OneLine(inv.Seat), redact.OneLine(inv.Room), inviteState(inv))
	if inv.Status == cockpitapi.InviteOpen && !(inv.AutoStart && inv.Start != cockpitapi.StartFailed) {
		if line, ok := StartLine(inv.Room, inv.Seat, inv.Code); ok {
			out += " Paste this line into a new session: " + line
		}
	}
	return out
}

// OwnerActions is every owner action of contract 1.5 to 1.8, one row each.
var OwnerActions = []OwnerAction{
	{Verb: "create", Action: cockpitapi.RoomOwnerCreate, Summary: "make a room",
		Required: []string{InName}, Optional: []string{InPurpose, InMember, InBudget, InListed},
		check: func(r cockpitapi.RoomOwnerRequest) error { return budgetInRange(r.Budget) },
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			p := fmt.Sprintf("Create room %q", r.Name)
			if r.Purpose != "" {
				p += fmt.Sprintf(" for %q", r.Purpose)
			}
			if len(r.Members) > 0 {
				p += " with " + strings.Join(r.Members, ", ")
			}
			if r.Budget != nil {
				p += fmt.Sprintf(", turn budget %d", *r.Budget)
			}
			if r.Listed {
				p += ", offered to join requests"
			}
			return p + "."
		},
		done: func(_ cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Created room %s.", out.Room)
		}},
	{Verb: "add-member", Action: cockpitapi.RoomOwnerAddMember, Summary: "put a seat in a room (also one removed before)",
		Required: []string{InRoom, InSeat},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Add seat %s to room %s.", r.Seat, r.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Added %s to %s.", in.Seat, in.Room)
		}},
	{Verb: "remove-member", Action: cockpitapi.RoomOwnerRemoveMember, Summary: "take a seat out of a room; it cannot rejoin by itself",
		Required: []string{InRoom, InSeat},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Remove seat %s from room %s; it cannot rejoin by itself.", r.Seat, r.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Removed %s from %s; it cannot rejoin by itself.", in.Seat, in.Room)
		}},
	{Verb: "send", Action: cockpitapi.RoomOwnerSend, Summary: "post as the owner; each @handle gets a turn",
		Required: []string{InRoom, InText}, Optional: []string{InID},
		check: func(r cockpitapi.RoomOwnerRequest) error {
			if !given(r, InID) {
				return errors.New("an id is required (NewOwnerMessageID makes one)")
			}
			return nil
		},
		done: func(in cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			if out.Duplicate {
				return fmt.Sprintf("Already sent to %s as #%d (id %s); nothing was posted twice.", in.Room, out.Seq, in.ID)
			}
			return fmt.Sprintf("Sent to %s as #%d (id %s).", in.Room, out.Seq, in.ID)
		}},
	{Verb: "force-turn", Action: cockpitapi.RoomOwnerForceTurn, Summary: "give a seat a turn now, without spending budget",
		Required: []string{InRoom, InSeat},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Give seat %s a turn in room %s now, without spending budget.", r.Seat, r.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Queued turn %d for %s in %s.", out.TurnID, in.Seat, in.Room)
		}},
	{Verb: "pause", Action: cockpitapi.RoomOwnerPause, Summary: "pause a room (--off resumes it)",
		Required: []string{InRoom}, Optional: []string{InOff},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return onOff(r, "Pause room "+r.Room+": no turn starts and queued turns are cancelled.", "Resume room "+r.Room+".")
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return onOff(in, "Paused "+in.Room+": no turn starts, queued turns are cancelled.", "Resumed "+in.Room+".")
		}},
	{Verb: "close", Action: cockpitapi.RoomOwnerClose, Summary: "close a room for good",
		Required: []string{InRoom},
		Warning: func(in cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Room %s will be closed for good: it takes no further message, turn or member. Its transcript and latest briefing stay readable.", in.Room)
		},
		planLine: func(r cockpitapi.RoomOwnerRequest) string { return fmt.Sprintf("Close room %s.", r.Room) },
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Closed %s; its transcript and latest briefing stay readable.", in.Room)
		}},
	{Verb: "mute", Action: cockpitapi.RoomOwnerMute, Summary: "mute a seat in a room (--off unmutes it)",
		Required: []string{InRoom, InSeat}, Optional: []string{InOff},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return onOff(r, fmt.Sprintf("Mute seat %s in room %s: it cannot post and gets no turn.", r.Seat, r.Room), fmt.Sprintf("Unmute seat %s in room %s.", r.Seat, r.Room))
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return onOff(in, fmt.Sprintf("Muted %s in %s.", in.Seat, in.Room), fmt.Sprintf("Unmuted %s in %s.", in.Seat, in.Room))
		}},
	{Verb: "delete-seat", Action: cockpitapi.RoomOwnerDeleteSeat, Summary: "delete a seat and its memberships",
		Required: []string{InSeat},
		Warning: func(in cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Seat %s will be deleted and taken out of every room. Its messages and turns stay.", in.Seat)
		},
		planLine: func(r cockpitapi.RoomOwnerRequest) string { return fmt.Sprintf("Delete seat %s.", r.Seat) },
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Deleted seat %s; its messages stay.", in.Seat)
		}},
	{Verb: "set-budget", Action: cockpitapi.RoomOwnerSetBudget, Summary: "set a room's seat-turn budget and start the count again",
		Required: []string{InRoom, InBudget},
		check:    func(r cockpitapi.RoomOwnerRequest) error { return budgetInRange(r.Budget) },
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Set the turn budget of room %s to %d and start the count again.", r.Room, *r.Budget)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("The turn budget of %s is %d; the count starts again.", in.Room, *in.Budget)
		}},
	{Verb: "dismiss", Action: cockpitapi.RoomOwnerDismiss, Summary: "dismiss an ask (--seq) or a failed turn (--turn)",
		Required: []string{InRoom}, Optional: []string{InSeq, InTurn},
		check: func(r cockpitapi.RoomOwnerRequest) error {
			if (r.Seq > 0) == (r.TurnID > 0) {
				return errors.New("give exactly one of --seq and --turn")
			}
			return nil
		},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			if r.TurnID > 0 {
				return fmt.Sprintf("Dismiss failed turn %d in room %s.", r.TurnID, r.Room)
			}
			return fmt.Sprintf("Dismiss the ask #%d in room %s.", r.Seq, r.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			if in.TurnID > 0 {
				return fmt.Sprintf("Dismissed failed turn %d in %s.", in.TurnID, in.Room)
			}
			return fmt.Sprintf("Dismissed the ask #%d in %s.", in.Seq, in.Room)
		}},
	{Verb: "confirm-request", Action: cockpitapi.RoomOwnerConfirmRequest, Summary: "approve a join or create request",
		Required: []string{InRequest},
		done: func(in cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Approved request %s: room %s.", in.Request, out.Room)
		}},
	{Verb: "deny-request", Action: cockpitapi.RoomOwnerDenyRequest, Summary: "deny a join or create request",
		Required: []string{InRequest}, Optional: []string{InReason},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Denied request %s.", in.Request)
		}},
	{Verb: "invite", Action: cockpitapi.RoomOwnerInvite, Summary: "invite a new session to a room; prints the line to paste into it",
		Required: []string{InRoom, InSeat}, Optional: []string{InBrief, InMachine, InRepo}, capability: cockpitapi.CapabilityRoomsInvites,
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			in := firstInvite(r)
			p := fmt.Sprintf("Invite @%s to room %s, on machine %s", in.Seat, r.Room, in.MachineID)
			if in.Repo != "" {
				p += ", repo " + in.Repo
			}
			p += ". The invite opens now; its line works once, for 24 hours."
			if in.Brief != "" {
				p += " Task: " + in.Brief
			}
			return p
		},
		done: func(in cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			if len(out.Invites) == 0 {
				return fmt.Sprintf("Invited @%s to %s; the Cockpit returned no invite: run show-invite.", firstInvite(in).Seat, in.Room)
			}
			return inviteDone(out.Invites[0])
		}},
	{Verb: "show-invite", Action: cockpitapi.RoomOwnerShowInvite, Summary: "show an invite and, while it is open, its line",
		Required: []string{InInvite}, capability: cockpitapi.CapabilityRoomsInvites,
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Show invite %s with its code.", r.Invite)
		},
		done: func(in cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			if len(out.Invites) == 0 {
				return fmt.Sprintf("The Cockpit returned no invite %s.", in.Invite)
			}
			return inviteDone(out.Invites[0])
		}},
	{Verb: "revoke-invite", Action: cockpitapi.RoomOwnerRevokeInvite, Summary: "revoke an invite: its line stops working",
		Required: []string{InInvite}, capability: cockpitapi.CapabilityRoomsInvites,
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Revoke invite %s: its line stops working and its handle is free again.", r.Invite)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Revoked invite %s.", in.Invite)
		}},
	{Verb: "set-lead", Action: cockpitapi.RoomOwnerSetLead, Summary: "make a member the room's lead (no --seat: you lead)",
		Required: []string{InRoom}, Optional: []string{InSeat}, capability: cockpitapi.CapabilityRoomsInvites,
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			if strings.TrimSpace(r.Seat) == "" {
				return fmt.Sprintf("Take the lead of room %s: no seat leads, and members' @owner questions reach you.", r.Room)
			}
			return fmt.Sprintf("Make @%s the lead of room %s: members' @owner questions go to it first.", r.Seat, r.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			if strings.TrimSpace(in.Seat) == "" {
				return fmt.Sprintf("You lead %s.", in.Room)
			}
			return fmt.Sprintf("@%s leads %s.", in.Seat, in.Room)
		}},
	{Verb: "discuss", Action: cockpitapi.RoomOwnerDiscuss, Summary: "end a room's discussion (--minutes 0); one starts in the browser only",
		Required: []string{InRoom, InMinutes}, capability: cockpitapi.CapabilityRoomsDiscussion,
		check: func(r cockpitapi.RoomOwnerRequest) error {
			switch m := *r.Minutes; {
			case m < 0 || m > cockpitapi.RoomMaxDiscussionMinutes:
				return fmt.Errorf("--minutes must be between 0 and %d", cockpitapi.RoomMaxDiscussionMinutes)
			case m > 0:
				return ErrDiscussInBrowser
			}
			return nil
		},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("End the discussion in room %s: a message wakes only the seats it mentions again, and the turn budget applies as it was.", r.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("No discussion is on in %s.", in.Room)
		}},
	{Verb: "set-alias", Action: cockpitapi.RoomOwnerSetAlias, Summary: "set the name others see for a seat (no --alias: clear it)",
		Required: []string{InSeat}, Optional: []string{InAlias}, capability: cockpitapi.CapabilityRoomsAlias,
		check: func(r cockpitapi.RoomOwnerRequest) error {
			if name := cockpitapi.AliasPassesFor(strings.TrimSpace(r.Alias), nil); name != "" {
				return fmt.Errorf("--alias %q looks like the reserved name @%s; pick another", strings.TrimSpace(r.Alias), name)
			}
			return nil
		},
		planLine: func(r cockpitapi.RoomOwnerRequest) string {
			if strings.TrimSpace(r.Alias) == "" {
				return fmt.Sprintf("Clear the shown name of @%s: it is shown by its handle again.", r.Seat)
			}
			return fmt.Sprintf("Show @%s as %q. Its handle stays @%s, and only @%s wakes it; each room it is in gets a line saying so.", r.Seat, strings.TrimSpace(r.Alias), r.Seat, r.Seat)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			if strings.TrimSpace(in.Alias) == "" {
				return fmt.Sprintf("@%s is shown by its handle.", in.Seat)
			}
			return fmt.Sprintf("@%s is shown as %q.", in.Seat, strings.TrimSpace(in.Alias))
		}},
}

// ErrDiscussInBrowser: a discussion starts or is extended only by a person
// signed in to the Cockpit (contract 1.8); the admin token can only end one.
var ErrDiscussInBrowser = errors.New("a discussion starts or is extended only in the Cockpit's browser page, signed in: the admin token cannot vouch that you are watching; --minutes 0 ends one")

// FindOwnerAction returns the row of a command-line verb.
func FindOwnerAction(verb string) (OwnerAction, bool) {
	for _, a := range OwnerActions {
		if a.Verb == verb {
			return a, true
		}
	}
	return OwnerAction{}, false
}

func budgetInRange(b *int) error {
	if b != nil && (*b < 0 || *b > cockpitapi.RoomMaxTurnBudget) {
		return fmt.Errorf("--budget must be between 0 and %d", cockpitapi.RoomMaxTurnBudget)
	}
	return nil
}

// given reports whether the request carries an input.
func given(r cockpitapi.RoomOwnerRequest, input string) bool {
	switch input {
	case InRoom:
		return strings.TrimSpace(r.Room) != ""
	case InSeat:
		return strings.TrimSpace(r.Seat) != ""
	case InName:
		return strings.TrimSpace(r.Name) != ""
	case InText:
		return strings.TrimSpace(r.Text) != ""
	case InRequest:
		return strings.TrimSpace(r.Request) != ""
	case InBudget:
		return r.Budget != nil
	case InID:
		return strings.TrimSpace(r.ID) != ""
	case InInvite:
		return strings.TrimSpace(r.Invite) != ""
	case InMinutes:
		return r.Minutes != nil
	}
	return true
}

// ErrOwnerInput is wrapped by the error of a request an action cannot send as it
// is (a missing or malformed input); nothing was sent.
var ErrOwnerInput = errors.New("owner action input")

// Check reports what is missing or malformed in a request for this action.
func (a OwnerAction) Check(req cockpitapi.RoomOwnerRequest) error {
	for _, in := range a.Required {
		if !given(req, in) {
			return fmt.Errorf("%w: %s needs --%s", ErrOwnerInput, a.Verb, in)
		}
	}
	if a.check != nil {
		if err := a.check(req); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrOwnerInput, a.Verb, err)
		}
	}
	return nil
}

// Done is the line that says what the action did.
func (a OwnerAction) Done(req cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
	return a.done(req, out)
}

// NewOwnerMessageID makes the idempotency id of an owner message. The caller
// shows it before sending, so that a send whose answer was lost is retried
// with the same id and cannot post twice.
func NewOwnerMessageID(now time.Time) string {
	return fmt.Sprintf("own-%d", now.UnixNano())
}

// ErrNotConfirmed: the person did not confirm the action; nothing was sent.
var ErrNotConfirmed = errors.New("not confirmed; nothing was sent")

// planTextLines is how many lines of a message the plan of a send shows.
const planTextLines = 20

var mentionRE = regexp.MustCompile(`@([A-Za-z0-9][A-Za-z0-9._-]*)`)

// mentioned is the distinct @handles of a text, in order, without the owner.
func mentioned(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range mentionRE.FindAllStringSubmatch(text, -1) {
		h := strings.ToLower(m[1])
		if h != cockpitapi.OwnerMention && !allMention(h) && !seen[h] {
			seen[h] = true
			out = append(out, "@"+h)
		}
	}
	return out
}

// allMention reports whether a lower-case mention is the owner's @all or @here
// (contract 1.8).
func allMention(h string) bool { return h == cockpitapi.AllMention || h == cockpitapi.HereMention }

// mentionsAll reports whether a text mentions @all or @here.
func mentionsAll(text string) bool {
	for _, m := range mentionRE.FindAllStringSubmatch(text, -1) {
		if allMention(strings.ToLower(m[1])) {
			return true
		}
	}
	return false
}

// Plan is what the action will do, shown before the person types yes. A send
// shows the room, the text and who is mentioned; a request decision shows the
// request (about, nil when it could not be read, with why in aboutErr); the
// others are one line. An action that cannot be undone adds its Warning. A
// send's @all is shown as a Cockpit that offers rooms.all treats it.
func (a OwnerAction) Plan(req cockpitapi.RoomOwnerRequest, about *cockpitapi.RoomRequestSummary, aboutErr error) []string {
	return a.plan(req, about, aboutErr, true)
}

// plan is Plan; all says whether the Cockpit offers @all (rooms.all).
func (a OwnerAction) plan(req cockpitapi.RoomOwnerRequest, about *cockpitapi.RoomRequestSummary, aboutErr error, all bool) []string {
	var lines []string
	switch a.Action {
	case cockpitapi.RoomOwnerSend:
		lines = append(lines, fmt.Sprintf("Post to room %s as the owner (id %s):", req.Room, req.ID))
		text := strings.Split(strings.TrimRight(req.Text, "\n"), "\n")
		for i, ln := range text {
			if i == planTextLines {
				lines = append(lines, fmt.Sprintf("  | … (%d more lines)", len(text)-i))
				break
			}
			lines = append(lines, "  | "+ln)
		}
		everyone := mentionsAll(req.Text)
		switch {
		case everyone && all:
			lines = append(lines, "It mentions @all: every member of the room that has a session and is not muted takes a turn.")
		case everyone:
			lines = append(lines, fmt.Sprintf("This Cockpit does not offer @all (capability %s): @all and @here wake no one.", cockpitapi.CapabilityRoomsAll))
		}
		if who := mentioned(req.Text); len(who) > 0 {
			lines = append(lines, fmt.Sprintf("It mentions %s: each one that is a member of the room takes a turn (at most %d).", strings.Join(who, ", "), cockpitapi.RoomMaxMentions))
		} else if !everyone || !all {
			lines = append(lines, "It mentions no seat: no turn starts.")
		}
		lines = append(lines, "The room's turn budget count starts again.")
	case cockpitapi.RoomOwnerConfirmRequest, cockpitapi.RoomOwnerDenyRequest:
		verb := "Approve"
		if a.Action == cockpitapi.RoomOwnerDenyRequest {
			verb = "Deny"
		}
		if about == nil {
			lines = append(lines, fmt.Sprintf("%s request %s. Its details could not be read: %s", verb, req.Request, redact.OneLine(aboutErr.Error())))
		} else {
			lines = append(lines, verb+" this request:")
			for _, ln := range strings.Split(FormatRequests([]cockpitapi.RoomRequestSummary{*about}), "\n") {
				lines = append(lines, "  "+ln)
			}
		}
		if req.Reason != "" {
			lines = append(lines, "Reason given to the seat: "+req.Reason)
		}
	default:
		lines = append(lines, a.planLine(req))
	}
	if a.Warning != nil {
		lines = append(lines, "This cannot be undone: "+a.Warning(req))
	}
	return lines
}

// findRequest reads the request an owner decision is about.
func findRequest(ctx context.Context, client *cockpit.Client, id string) (*cockpitapi.RoomRequestSummary, error) {
	reqs, err := client.ListRoomRequests(ctx, "")
	if err != nil {
		return nil, err
	}
	for i := range reqs {
		if reqs[i].ID == id {
			return &reqs[i], nil
		}
	}
	return nil, fmt.Errorf("the Cockpit lists no request %s", id)
}

// ErrApproveInBrowser: the request asks a daemon to start a session, which only
// a person signed in to the Cockpit may approve (ADR-0010); nothing was sent.
var ErrApproveInBrowser = errors.New("this request asks a machine's daemon to start a session: approve it in the browser, signed in to the Cockpit; the admin token cannot approve a daemon start")

// legacyMaxTurnBudget is the largest budget a Cockpit without rooms.invites
// accepts (contract 1.6).
const legacyMaxTurnBudget = 10

// Owner runs one owner action: it checks the request, refuses a Cockpit that
// does not offer the owner actions (cockpit.Advertises), or the capability an
// action of contract 1.7 or 1.8 needs, or rooms.invites for a budget above the
// old cap, shows confirm the plan (Plan) and sends the
// action with the admin token only when confirm says yes. A request that asks a
// daemon to start a session is refused before the plan: only the browser may
// approve it. A nil confirm refuses every action. The error of a refusal
// carries the server's error and hint.
func Owner(ctx context.Context, client *cockpit.Client, dataDir string, a OwnerAction, req cockpitapi.RoomOwnerRequest, confirm func(plan []string) bool) (cockpitapi.RoomOwnerResponse, error) {
	if err := a.Check(req); err != nil {
		return cockpitapi.RoomOwnerResponse{}, err
	}
	if err := cockpit.Advertises(ctx, client, dataDir, cockpitapi.CapabilityRoomsOwner); err != nil {
		return cockpitapi.RoomOwnerResponse{}, err
	}
	if a.capability != "" {
		if err := cockpit.Advertises(ctx, client, dataDir, a.capability); err != nil {
			return cockpitapi.RoomOwnerResponse{}, fmt.Errorf("%s needs a Cockpit that offers %s (capability %s): %w", a.Verb, capabilityOffers[a.capability], a.capability, err)
		}
	}
	// Asked only when the answer matters: the 1.7 actions, a budget above the
	// old cap, and an approval (who leads, and whether it holds a daemon start).
	invites := ErrNoInvites
	if a.capability == cockpitapi.CapabilityRoomsInvites {
		invites = nil
	} else if req.Budget != nil && *req.Budget > legacyMaxTurnBudget || a.Action == cockpitapi.RoomOwnerConfirmRequest {
		invites = cockpit.Advertises(ctx, client, dataDir, cockpitapi.CapabilityRoomsInvites)
	}
	// A send that mentions @all says what @all does on this Cockpit (contract 1.8).
	all := true
	if a.Action == cockpitapi.RoomOwnerSend && mentionsAll(req.Text) {
		all = cockpit.Advertises(ctx, client, dataDir, cockpitapi.CapabilityRoomsAll) == nil
	}
	if req.Budget != nil && *req.Budget > legacyMaxTurnBudget && invites != nil {
		return cockpitapi.RoomOwnerResponse{}, fmt.Errorf("%w: %s: this Cockpit takes a turn budget of at most %d; up to %d needs one that offers %s", ErrOwnerInput, a.Verb, legacyMaxTurnBudget, cockpitapi.RoomMaxTurnBudget, cockpitapi.CapabilityRoomsInvites)
	}
	var about *cockpitapi.RoomRequestSummary
	var aboutErr error
	if a.Action == cockpitapi.RoomOwnerConfirmRequest || a.Action == cockpitapi.RoomOwnerDenyRequest {
		about, aboutErr = findRequest(ctx, client, req.Request)
	}
	plan := a.plan(req, about, aboutErr, all)
	if a.Action == cockpitapi.RoomOwnerConfirmRequest && about != nil && invites == nil {
		for _, in := range about.Invites {
			if in.AutoStart {
				return cockpitapi.RoomOwnerResponse{}, ErrApproveInBrowser
			}
		}
		if about.Kind == cockpitapi.RequestKindCreate && about.Seat != "" {
			plan = append(plan, fmt.Sprintf("Approving makes @%s the room's lead: members' @owner questions go to it first.", redact.OneLine(about.Seat)))
		}
		if len(about.Invites) > 0 {
			plan = append(plan, "Each invite opens with a line that works once, for 24 hours; the seat that asked gets the lines.")
		}
	}
	if confirm == nil || !confirm(plan) {
		return cockpitapi.RoomOwnerResponse{}, ErrNotConfirmed
	}
	return client.RoomOwner(ctx, a.Action, req)
}
