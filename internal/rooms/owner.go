package rooms

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// The owner actions (ADR-0007 Decision 8): what the owner of a Cockpit's rooms
// does, through POST /v1/rooms/owner/<action> with the admin token. OwnerActions
// is the one list of them: `opskit room owner`, its help and its tests are made
// from it, and each row is the handler of its action (what it needs, what it
// says when done). Only a person may run them (the policy floor and the
// command's own terminal check); this package does not decide who calls.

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
	// Warning, when set, is what the action does that cannot be undone; the
	// command shows it and asks the person to type yes first.
	Warning func(cockpitapi.RoomOwnerRequest) string
	check   func(cockpitapi.RoomOwnerRequest) error
	done    func(cockpitapi.RoomOwnerRequest, cockpitapi.RoomOwnerResponse) string
}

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

// OwnerActions is every owner action of contract 1.5, one row each.
var OwnerActions = []OwnerAction{
	{Verb: "create", Action: cockpitapi.RoomOwnerCreate, Summary: "make a room",
		Required: []string{InName}, Optional: []string{InPurpose, InMember, InBudget, InListed},
		check: func(r cockpitapi.RoomOwnerRequest) error { return budgetInRange(r.Budget) },
		done: func(_ cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Created room %s.", out.Room)
		}},
	{Verb: "add-member", Action: cockpitapi.RoomOwnerAddMember, Summary: "put a seat in a room (also one removed before)",
		Required: []string{InRoom, InSeat},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Added %s to %s.", in.Seat, in.Room)
		}},
	{Verb: "remove-member", Action: cockpitapi.RoomOwnerRemoveMember, Summary: "take a seat out of a room; it cannot rejoin by itself",
		Required: []string{InRoom, InSeat},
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
		done: func(in cockpitapi.RoomOwnerRequest, out cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Queued turn %d for %s in %s.", out.TurnID, in.Seat, in.Room)
		}},
	{Verb: "pause", Action: cockpitapi.RoomOwnerPause, Summary: "pause a room (--off resumes it)",
		Required: []string{InRoom}, Optional: []string{InOff},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return onOff(in, "Paused "+in.Room+": no turn starts, queued turns are cancelled.", "Resumed "+in.Room+".")
		}},
	{Verb: "close", Action: cockpitapi.RoomOwnerClose, Summary: "close a room for good",
		Required: []string{InRoom},
		Warning: func(in cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Room %s will be closed for good: it takes no further message, turn or member. Its transcript and latest briefing stay readable.", in.Room)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Closed %s; its transcript and latest briefing stay readable.", in.Room)
		}},
	{Verb: "mute", Action: cockpitapi.RoomOwnerMute, Summary: "mute a seat in a room (--off unmutes it)",
		Required: []string{InRoom, InSeat}, Optional: []string{InOff},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return onOff(in, fmt.Sprintf("Muted %s in %s.", in.Seat, in.Room), fmt.Sprintf("Unmuted %s in %s.", in.Seat, in.Room))
		}},
	{Verb: "delete-seat", Action: cockpitapi.RoomOwnerDeleteSeat, Summary: "delete a seat and its memberships",
		Required: []string{InSeat},
		Warning: func(in cockpitapi.RoomOwnerRequest) string {
			return fmt.Sprintf("Seat %s will be deleted and taken out of every room. Its messages and turns stay.", in.Seat)
		},
		done: func(in cockpitapi.RoomOwnerRequest, _ cockpitapi.RoomOwnerResponse) string {
			return fmt.Sprintf("Deleted seat %s; its messages stay.", in.Seat)
		}},
	{Verb: "set-budget", Action: cockpitapi.RoomOwnerSetBudget, Summary: "set a room's seat-turn budget and start the count again",
		Required: []string{InRoom, InBudget},
		check:    func(r cockpitapi.RoomOwnerRequest) error { return budgetInRange(r.Budget) },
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
}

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

// OwnerGate refuses an owner action unless the Cockpit advertises
// CapabilityRoomsOwner (cockpit.Advertises): a server that has not said it
// serves the owner actions is not sent one.
func OwnerGate(ctx context.Context, client *cockpit.Client, dataDir string) error {
	ok, err := cockpit.Advertises(ctx, client, dataDir, cockpitapi.CapabilityRoomsOwner)
	switch {
	case err != nil:
		return fmt.Errorf("cannot tell whether this Cockpit offers the owner actions: %w", err)
	case !ok:
		return &cockpit.NotServedError{Capability: cockpitapi.CapabilityRoomsOwner,
			Reason: "this Cockpit does not offer the room owner actions (it does not advertise capability \"rooms.owner\")"}
	}
	return nil
}

// ErrNotConfirmed: an action that cannot be undone was not confirmed; nothing
// was sent.
var ErrNotConfirmed = errors.New("not confirmed; nothing was sent")

// Owner runs one owner action: it checks the request, refuses a Cockpit that
// does not offer the owner actions, asks confirm with the action's Warning when
// it has one (a nil confirm refuses such an action), and sends it with the
// admin token. The error of a refusal carries the server's error and hint.
func Owner(ctx context.Context, client *cockpit.Client, dataDir string, a OwnerAction, req cockpitapi.RoomOwnerRequest, confirm func(warning string) bool) (cockpitapi.RoomOwnerResponse, error) {
	if err := a.Check(req); err != nil {
		return cockpitapi.RoomOwnerResponse{}, err
	}
	if err := OwnerGate(ctx, client, dataDir); err != nil {
		return cockpitapi.RoomOwnerResponse{}, err
	}
	if a.Warning != nil && (confirm == nil || !confirm(a.Warning(req))) {
		return cockpitapi.RoomOwnerResponse{}, ErrNotConfirmed
	}
	return client.RoomOwner(ctx, a.Action, req)
}
