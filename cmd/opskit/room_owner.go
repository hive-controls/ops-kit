package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// ownerFlag is one input flag of the owner actions: its name (a rooms.In*
// input, or text-file), the value it takes ("" for a switch) and its help.
type ownerFlag struct{ name, value, help string }

// ownerFlags is every input flag, in help order: the one list the flag set, the
// synopses and the help are made from.
var ownerFlags = []ownerFlag{
	{rooms.InRoom, "<room>", "the room id"},
	{rooms.InSeat, "<handle>", "the seat handle"},
	{rooms.InName, "<name>", "the room's name (its id is made from it)"},
	{rooms.InPurpose, "<text>", "what the room is for"},
	{rooms.InMember, "<handle>", "a seat to put in the room (repeat it)"},
	{rooms.InBudget, "<n>", fmt.Sprintf("seat-started turns allowed since you last spoke, 0-%d", cockpitapi.RoomMaxTurnBudget)},
	{rooms.InListed, "", "offer the room to join requests"},
	{rooms.InText, "<text>", "the message (or --text-file <path>)"},
	{"text-file", "<path>", "read the message from this file"},
	{rooms.InID, "<id>", "the id of the message: repeat a send whose answer was lost with the id it printed"},
	{rooms.InOff, "", "undo it (resume, unmute)"},
	{rooms.InSeq, "<n>", "the seq of the ask"},
	{rooms.InTurn, "<n>", "the id of the failed turn"},
	{rooms.InRequest, "<id>", "the request id (opskit room requests)"},
	{rooms.InReason, "<text>", "why, shown to the seat"},
	{rooms.InBrief, "<text>", "the invited seat's task"},
	{rooms.InMachine, "<id>", "the machine the invited session runs on (default: this one)"},
	{rooms.InRepo, "<key>", "the repo the invited session works in"},
	{rooms.InInvite, "<id>", "the invite id (opskit room read <room>)"},
	{rooms.InMinutes, "<n>", "0 ends the room's discussion (one starts in the browser only)"},
	{rooms.InAlias, "<name>", "the name others see for the seat; its handle stays"},
}

func ownerFlagOf(name string) ownerFlag {
	for _, f := range ownerFlags {
		if f.name == name {
			return f
		}
	}
	return ownerFlag{name: name}
}

// ownerSynopsis is one action's inputs as a usage line: required ones bare,
// optional ones in brackets.
func ownerSynopsis(a rooms.OwnerAction) string {
	part := func(in string) string {
		s := "--" + in
		if v := ownerFlagOf(in).value; v != "" {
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

// ownerCapabilityHint says which actions need a capability besides rooms.owner,
// built from the rows of rooms.OwnerActions: "a and b need x; c needs y."
func ownerCapabilityHint() string {
	var order []string
	verbs := map[string][]string{}
	for _, a := range rooms.OwnerActions {
		c := a.Capability()
		if c == "" {
			continue
		}
		if verbs[c] == nil {
			order = append(order, c)
		}
		verbs[c] = append(verbs[c], a.Verb)
	}
	parts := make([]string, 0, len(order))
	for _, c := range order {
		v, need := verbs[c], "needs"
		list := v[0]
		if len(v) > 1 {
			list, need = strings.Join(v[:len(v)-1], ", ")+" and "+v[len(v)-1], "need"
		}
		parts = append(parts, list+" "+need+" "+c)
	}
	return strings.Join(parts, "; ") + "."
}

// wrapWords breaks text into lines of at most width bytes, at spaces.
func wrapWords(text string, width int) string {
	var sb strings.Builder
	n := 0
	for _, w := range strings.Fields(text) {
		switch {
		case n == 0:
		case n+1+len(w) > width:
			sb.WriteString("\n")
			n = 0
		default:
			sb.WriteString(" ")
			n++
		}
		sb.WriteString(w)
		n += len(w)
	}
	return sb.String()
}

// roomOwnerUsage is made from rooms.OwnerActions, the one list of the actions.
func roomOwnerUsage() string {
	var sb strings.Builder
	sb.WriteString("Usage:\n  opskit room owner <action> [flags] [--json]\n\n")
	sb.WriteString("Acts as the owner of the Cockpit's rooms, with the admin token\n")
	sb.WriteString("(cockpit.admin_token_ref in profile.yaml). Only a person may run it, at\n")
	sb.WriteString("their own terminal: agent tool calls are refused. The Cockpit must offer\n")
	sb.WriteString("the owner actions (capability rooms.owner). Every action shows what it\n")
	sb.WriteString("will do and asks you to type yes; close and delete-seat cannot be undone.\n")
	sb.WriteString(wrapWords(ownerCapabilityHint()+" A request that asks a daemon to start a session is "+
		"approved in the browser only. A discussion starts in the browser only, so discuss here only "+
		"ends one (--minutes 0).", 78))
	sb.WriteString("\n\nActions:\n")
	for _, a := range rooms.OwnerActions {
		fmt.Fprintf(&sb, "  %-16s %s\n  %-16s   %s\n", a.Verb, a.Summary, "", ownerSynopsis(a))
	}
	sb.WriteString("\nFlags:\n")
	for _, f := range ownerFlags {
		fmt.Fprintf(&sb, "  --%-10s %s\n", f.name, f.help)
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
// owner actions, the person reads what the action will do and types yes, and
// only then is it sent. No action skips the typed yes.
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
	var listed, off *bool
	val := map[string]*string{}
	for _, f := range ownerFlags {
		switch f.name {
		case rooms.InMember:
			fs.Var(&members, f.name, f.help)
		case rooms.InListed:
			listed = fs.Bool("listed", false, f.help)
		case rooms.InOff:
			off = fs.Bool("off", false, f.help)
		default:
			val[f.name] = fs.String(f.name, "", f.help)
		}
	}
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
	if name, v, bad := flagLikeValue(fs, "room", "seat", "name", "purpose", "text", "text-file", "id", "request", "reason", "brief", "machine", "repo", "invite", "alias"); bad {
		return usage(fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, v))
	}
	nums := map[string]int64{}
	for _, in := range []string{rooms.InBudget, rooms.InSeq, rooms.InTurn, rooms.InMinutes} {
		if !flagGiven(fs, in) {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(*val[in]), 10, 64)
		if err != nil || n < 0 || n > math.MaxInt32 && in != rooms.InTurn {
			return usage(fmt.Sprintf("--%s needs a whole number, got %q", in, *val[in]))
		}
		nums[in] = n
	}
	str := func(in string) string { return strings.TrimSpace(*val[in]) }
	req := cockpitapi.RoomOwnerRequest{
		Room: str(rooms.InRoom), Seat: str(rooms.InSeat), Name: str(rooms.InName), Purpose: *val[rooms.InPurpose],
		Members: members, Listed: *listed, ID: str(rooms.InID), Seq: int(nums[rooms.InSeq]), TurnID: nums[rooms.InTurn],
		Request: str(rooms.InRequest), Reason: *val[rooms.InReason], Text: *val[rooms.InText],
		Invite: str(rooms.InInvite), Alias: str(rooms.InAlias),
	}
	if action.Action == cockpitapi.RoomOwnerInvite {
		req.Invites = []cockpitapi.InviteSpec{{Seat: req.Seat, Brief: *val[rooms.InBrief], MachineID: str(rooms.InMachine), Repo: str(rooms.InRepo)}}
	}
	if flagGiven(fs, rooms.InBudget) {
		b := int(nums[rooms.InBudget])
		req.Budget = &b
	}
	if flagGiven(fs, rooms.InMinutes) {
		m := int(nums[rooms.InMinutes])
		req.Minutes = &m
	}
	if action.Takes(rooms.InOff) {
		on := !*off
		req.On = &on
	}
	if flagGiven(fs, "text-file") {
		if flagGiven(fs, "text") {
			return usage("--text and --text-file are mutually exclusive")
		}
		raw, err := readFile(*val["text-file"])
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
	if len(req.Invites) == 1 && req.Invites[0].MachineID == "" {
		if req.Invites[0].MachineID = client.MachineID(); req.Invites[0].MachineID == "" {
			return usage("--machine is required: this machine has no cockpit.machine_id in profile.yaml")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), roomCallTimeout)
	defer cancel()
	confirm := func(plan []string) bool {
		return gate.ask(strings.TrimSpace(verb), "will", plan, "do it", "nothing was sent", stderr)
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
	fmt.Fprintln(stdout, redact.OneLine(action.Done(req, out)))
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
