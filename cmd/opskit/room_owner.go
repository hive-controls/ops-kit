package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// ownerFlagHelp is the help of each input of an owner action (rooms.In*), with
// the value it takes ("" for a switch).
var ownerFlagHelp = map[string][2]string{
	rooms.InRoom:    {"<room>", "the room id"},
	rooms.InSeat:    {"<handle>", "the seat handle"},
	rooms.InName:    {"<name>", "the room's name (its id is made from it)"},
	rooms.InPurpose: {"<text>", "what the room is for"},
	rooms.InMember:  {"<handle>", "a seat to put in the room (repeat it)"},
	rooms.InBudget:  {"<n>", fmt.Sprintf("seat-started turns allowed since you last spoke, 0-%d", cockpitapi.RoomMaxTurnBudget)},
	rooms.InListed:  {"", "offer the room to join requests"},
	rooms.InText:    {"<text>", "the message (or --text-file <path>)"},
	rooms.InID:      {"<id>", "the id of the message: repeat a send whose answer was lost with the id it printed"},
	rooms.InOff:     {"", "undo it (resume, unmute)"},
	rooms.InSeq:     {"<n>", "the seq of the ask"},
	rooms.InTurn:    {"<n>", "the id of the failed turn"},
	rooms.InRequest: {"<id>", "the request id (opskit room requests)"},
	rooms.InReason:  {"<text>", "why, shown to the seat"},
}

// ownerSynopsis is one action's inputs as a usage line: required ones bare,
// optional ones in brackets.
func ownerSynopsis(a rooms.OwnerAction) string {
	part := func(in string) string {
		s := "--" + in
		if v := ownerFlagHelp[in][0]; v != "" {
			s += " " + v
		}
		if in == rooms.InText {
			s = "--text <text> | --text-file <path>"
		}
		return s
	}
	var parts []string
	for _, in := range a.Required {
		parts = append(parts, part(in))
	}
	for _, in := range a.Optional {
		s := "[" + part(in) + "]"
		if in == rooms.InMember {
			s += "..."
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// roomOwnerUsage is made from rooms.OwnerActions, the one list of the actions.
func roomOwnerUsage() string {
	var sb strings.Builder
	sb.WriteString("Usage:\n  opskit room owner <action> [flags] [--json]\n\n")
	sb.WriteString("Acts as the owner of the Cockpit's rooms, with the admin token\n")
	sb.WriteString("(cockpit.admin_token_ref in profile.yaml). Only a person may run it, at\n")
	sb.WriteString("their own terminal: agent tool calls are refused. The Cockpit must offer\n")
	sb.WriteString("the owner actions (capability rooms.owner). close and delete-seat cannot\n")
	sb.WriteString("be undone and ask you to type yes.\n\nActions:\n")
	for _, a := range rooms.OwnerActions {
		fmt.Fprintf(&sb, "  %-16s %s\n  %-16s   %s\n", a.Verb, a.Summary, "", ownerSynopsis(a))
	}
	sb.WriteString("\nFlags:\n")
	for _, in := range []string{rooms.InRoom, rooms.InSeat, rooms.InName, rooms.InPurpose, rooms.InMember, rooms.InBudget, rooms.InListed,
		rooms.InText, rooms.InID, rooms.InOff, rooms.InSeq, rooms.InTurn, rooms.InRequest, rooms.InReason} {
		fmt.Fprintf(&sb, "  --%-10s %s\n", in, ownerFlagHelp[in][1])
	}
	return strings.TrimRight(sb.String(), "\n")
}

// roomOwnerResult is the --json payload: the action, the id of a send (so a
// caller can retry it) and the Cockpit's own answer.
type roomOwnerResult struct {
	Action   string                       `json:"action"`
	ID       string                       `json:"id,omitempty"`
	Response cockpitapi.RoomOwnerResponse `json:"response"`
}

func runRoomOwner(res paths.Resolver, args []string, stdout, stderr io.Writer, envLookup func(string) (string, bool), httpClient *http.Client) int {
	return runRoomOwnerWithDeps(res, args, stdout, stderr, envLookup, httpClient, stdinGate(os.Stdin), time.Now, os.ReadFile)
}

// runRoomOwnerWithDeps is `opskit room owner <action>`. The order is fixed: the
// arguments are read (a usage error needs no terminal), the person is checked
// (a terminal, no agent among the parent processes), the Cockpit must offer the
// owner actions, an action that cannot be undone needs a typed yes, and only
// then is it sent.
func runRoomOwnerWithDeps(
	res paths.Resolver,
	args []string,
	stdout, stderr io.Writer,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
	gate humanGate,
	now func() time.Time,
	readFile func(string) ([]byte, error),
) (code int) {
	if len(args) == 0 {
		fmt.Fprintln(stderr, roomOwnerUsage())
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, roomOwnerUsage())
		return 0
	}
	var action rooms.OwnerAction
	if !strings.HasPrefix(args[0], "-") {
		a, ok := rooms.FindOwnerAction(args[0])
		if !ok {
			fmt.Fprintf(stderr, "opskit room owner: unknown action %q\n", args[0])
			fmt.Fprintln(stderr, roomOwnerUsage())
			return 2
		}
		action, args = a, args[1:]
	}
	verb := "room owner " + action.Verb
	env, stderr := beginEnvelope(args, kindRoomOwner, stdout, terminalSafe(stderr))
	defer env.finish(&code)

	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var members stringSliceFlag
	room := fs.String("room", "", ownerFlagHelp[rooms.InRoom][1])
	seat := fs.String("seat", "", ownerFlagHelp[rooms.InSeat][1])
	name := fs.String("name", "", ownerFlagHelp[rooms.InName][1])
	purpose := fs.String("purpose", "", ownerFlagHelp[rooms.InPurpose][1])
	fs.Var(&members, "member", ownerFlagHelp[rooms.InMember][1])
	budget := fs.Int("budget", 0, ownerFlagHelp[rooms.InBudget][1])
	listed := fs.Bool("listed", false, ownerFlagHelp[rooms.InListed][1])
	text := fs.String("text", "", ownerFlagHelp[rooms.InText][1])
	textFile := fs.String("text-file", "", "read the message from this file")
	id := fs.String("id", "", ownerFlagHelp[rooms.InID][1])
	off := fs.Bool("off", false, ownerFlagHelp[rooms.InOff][1])
	seq := fs.Int("seq", 0, ownerFlagHelp[rooms.InSeq][1])
	turn := fs.Int64("turn", 0, ownerFlagHelp[rooms.InTurn][1])
	request := fs.String("request", "", ownerFlagHelp[rooms.InRequest][1])
	reason := fs.String("reason", "", ownerFlagHelp[rooms.InReason][1])
	jsonFlag := fs.Bool("json", false, "output JSON: {action, id, response} (response is the Cockpit's own answer)")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run `opskit room owner --help` for the actions and their flags")
	}
	env.bind(*jsonFlag)
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "opskit %s: %s\n", strings.TrimSpace(verb), msg)
		return env.fail(2, errCodeUsage, msg, "run `opskit room owner --help` for the actions and their flags")
	}
	if action.Verb == "" {
		return usage("an action is required")
	}
	if len(positional) > 0 {
		return usage(fmt.Sprintf("unexpected argument %q (every input is a flag)", positional[0]))
	}
	var misplaced string
	fs.Visit(func(f *flag.Flag) {
		in := f.Name
		if in == "text-file" {
			in = rooms.InText
		}
		if misplaced == "" && in != "json" && !action.Takes(in) {
			misplaced = f.Name
		}
	})
	if misplaced != "" {
		return usage(fmt.Sprintf("--%s is not an input of %s", misplaced, action.Verb))
	}
	if name, val, bad := flagLikeValue(fs, "room", "seat", "name", "purpose", "text", "text-file", "id", "request", "reason"); bad {
		return usage(fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, val))
	}

	req := cockpitapi.RoomOwnerRequest{
		Room: strings.TrimSpace(*room), Seat: strings.TrimSpace(*seat), Name: strings.TrimSpace(*name), Purpose: *purpose,
		Members: members, Listed: *listed, ID: strings.TrimSpace(*id), Seq: *seq, TurnID: *turn,
		Request: strings.TrimSpace(*request), Reason: *reason, Text: *text,
	}
	if flagGiven(fs, "budget") {
		req.Budget = budget
	}
	if action.Takes(rooms.InOff) {
		on := !*off
		req.On = &on
	}
	if flagGiven(fs, "text-file") {
		if flagGiven(fs, "text") {
			return usage("--text and --text-file are mutually exclusive")
		}
		raw, err := readFile(*textFile)
		if err != nil {
			return usage(fmt.Sprintf("--text-file: %v", err))
		}
		if len(raw) > cockpitapi.RoomMaxTextBytes {
			return usage(fmt.Sprintf("--text-file: %d bytes, more than a message may hold (%d)", len(raw), cockpitapi.RoomMaxTextBytes))
		}
		req.Text = string(raw)
	}
	if action.Action == cockpitapi.RoomOwnerSend && req.ID == "" {
		req.ID = rooms.NewOwnerMessageID(now())
	}
	if err := action.Check(req); err != nil {
		return usage(strings.TrimPrefix(err.Error(), rooms.ErrOwnerInput.Error()+": "))
	}

	if !gate.admit(strings.TrimSpace(verb), stderr) {
		return 1
	}
	client, dataDir, exit, ok := roomClient(res, verb, stderr, envLookup, httpClient)
	if !ok {
		return exit
	}
	ctx, cancel := context.WithTimeout(context.Background(), roomCallTimeout)
	defer cancel()
	confirm := func(warning string) bool {
		fmt.Fprintln(stderr, termText(warning))
		if !gate.typedYes("Type yes to go on: ", stderr) {
			fmt.Fprintln(stderr)
			return false
		}
		return true
	}
	out, err := rooms.Owner(ctx, client, dataDir, action, req, confirm)
	if err != nil {
		if req.ID != "" {
			// The send may have been stored and only its answer lost: the same id cannot post twice.
			fmt.Fprintf(stderr, "The message id is %s: to retry, run the same send with --id %s.\n", termText(req.ID), termText(req.ID))
		}
		return ownerFailure(env, stderr, verb, err)
	}
	if *jsonFlag {
		env.payload(kindRoomOwner, roomOwnerResult{Action: action.Action, ID: req.ID, Response: out})
		return 0
	}
	fmt.Fprintln(stdout, termText(action.Done(req, out)))
	return 0
}

// ownerFailure reports a failed owner action like the other room verbs, except
// that a missing or refused credential names the admin token, the one the owner
// actions use.
func ownerFailure(env *envelopeRun, stderr io.Writer, verb string, err error) int {
	var apiErr *cockpit.APIError
	authRefused := errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden)
	switch {
	case errors.Is(err, rooms.ErrNotConfirmed):
		msg := fmt.Sprintf("%s: %v", verb, err)
		fmt.Fprintln(stderr, msg)
		return env.fail(1, errCodeCommandFailed, msg, "")
	case errors.Is(err, cockpit.ErrNoToken) || authRefused:
		msg := redact.Terminal(fmt.Sprintf("%s: %v", verb, err), redact.TerminalOptions{MaxRunes: maxErrorMessageBytes, Ellipsis: true})
		hint := "the owner actions need the Cockpit's admin token: set cockpit.admin_token_ref in profile.yaml on the machine you run them from"
		fmt.Fprintln(stderr, msg)
		fmt.Fprintf(stderr, "hint: %s\n", hint)
		return env.fail(1, errCodeCockpitAuth, msg, hint)
	}
	return readFailure(env, stderr, verb, err)
}
