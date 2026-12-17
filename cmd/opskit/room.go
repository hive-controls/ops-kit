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
	"github.com/hive-controls/ops-kit/internal/rooms"
)

const roomUsage = `Usage:
  opskit room list [--seat <handle> | --listed | --closed] [--json]
  opskit room read <room> [--since-seq N | --before-seq N] [--limit N] [--json]
  opskit room requests [--seat <handle>] [--json]
  opskit room owner <action> [flags]   (run "opskit room owner --help")

list, read and requests read what a Cockpit's rooms hold, as a person
watching them: they change nothing, and "room read"
never moves a seat's read cursor. owner is the one that changes rooms.

list      the rooms (of one seat, the joinable ones, or the closed ones)
read      one room: who is in it, what waits on the owner, and its transcript
          (the newest messages; --before-seq pages back, --since-seq forward)
requests  the join and create requests of rooms
owner     act as the owner: make rooms, send, moderate, decide requests
          (a person only, at their own terminal; needs the admin token)`

// roomCallTimeout bounds one room verb; the Cockpit client applies its own,
// tighter read deadline to each request.
const roomCallTimeout = 10 * time.Second

func runRoom(args []string, stdout, stderr io.Writer) int {
	return runRoomWithDeps(args, stdout, stderr, paths.Default(), os.LookupEnv, nil)
}

func runRoomWithDeps(
	args []string,
	stdout, stderr io.Writer,
	res paths.Resolver,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) int {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, roomUsage)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, roomUsage)
		return 0
	case "list":
		return runRoomList(res, args[1:], stdout, stderr, envLookup, httpClient)
	case "read":
		return runRoomRead(res, args[1:], stdout, stderr, envLookup, httpClient)
	case "requests":
		return runRoomRequests(res, args[1:], stdout, stderr, envLookup, httpClient)
	case "owner":
		return runRoomOwner(res, args[1:], stdout, stderr, envLookup, httpClient)
	default:
		fmt.Fprintf(stderr, "opskit room: unknown subcommand %q\n", args[0])
		fmt.Fprintln(stderr, roomUsage)
		return 2
	}
}

// roomClient loads the Cockpit client and data directory every room verb needs.
// A failure is already reported; the exit code is returned with ok false.
func roomClient(res paths.Resolver, verb string, stderr io.Writer, envLookup func(string) (string, bool), httpClient *http.Client) (client *cockpit.Client, dataDir string, code int, ok bool) {
	client, _, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: res, EnvLookup: envLookup, HTTPClient: httpClient})
	if err != nil {
		fmt.Fprintf(stderr, "%s: load cockpit client: %v\n", verb, err)
		return nil, "", 1, false
	}
	dataDir, err = res.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", verb, err)
		return nil, "", 1, false
	}
	return client, dataDir, 0, true
}

func runRoomList(
	res paths.Resolver,
	args []string,
	stdout, stderr io.Writer,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindRoomList, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("room list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seatFlag := fs.String("seat", "", "List the rooms this seat handle is in")
	listedFlag := fs.Bool("listed", false, "List the rooms a seat may ask to join")
	closedFlag := fs.Bool("closed", false, "List the closed rooms")
	jsonFlag := fs.Bool("json", false, "output JSON: {rooms:[...]} (the Cockpit's own shape)")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if name, val, bad := flagLikeValue(fs, "seat"); bad {
		env.bind(argsRequestJSON(args))
		msg := fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, val)
		fmt.Fprintln(stderr, "room list: "+msg)
		return env.fail(2, errCodeUsage, msg, "")
	}
	if len(positional) > 0 {
		fmt.Fprintln(stderr, roomUsage)
		return env.fail(2, errCodeUsage, "room list takes no arguments", roomUsage)
	}
	in := rooms.ListInput{Seat: *seatFlag, Listed: *listedFlag, Closed: *closedFlag}
	client, dataDir, exit, ok := roomClient(res, "room list", stderr, envLookup, httpClient)
	if !ok {
		return exit
	}
	ctx, cancel := context.WithTimeout(context.Background(), roomCallTimeout)
	defer cancel()
	list, err := rooms.List(ctx, client, dataDir, in)
	if errors.Is(err, rooms.ErrConflictingFilters) {
		fmt.Fprintf(stderr, "room list: %v\n", err)
		return env.fail(2, errCodeUsage, err.Error(), "")
	}
	if err != nil {
		return readFailure(env, stderr, "room list", err)
	}
	if *jsonFlag {
		env.payload(kindRoomList, cockpitapi.RoomListResponse{Rooms: list})
		return 0
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "No rooms.")
		return 0
	}
	fmt.Fprint(stdout, termText(rooms.FormatList(list, in.Listed)))
	return 0
}

func runRoomRead(
	res paths.Resolver,
	args []string,
	stdout, stderr io.Writer,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindRoomRead, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("room read", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sinceFlag := fs.Int("since-seq", 0, "Show the messages after this seq, oldest first")
	beforeFlag := fs.Int("before-seq", 0, "Show the messages before this seq, the newest of them")
	limitFlag := fs.Int("limit", 0, fmt.Sprintf("Most messages to show (1-%d; the Cockpit's default is %d)", cockpitapi.RoomMessagesMaxLimit, cockpitapi.RoomMessagesDefaultLimit))
	jsonFlag := fs.Bool("json", false, "output JSON: {room:{...},transcript:{...}} (the Cockpit's own shapes)")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	usage := func(msg string) int {
		fmt.Fprintln(stderr, "room read: "+msg)
		return env.fail(2, errCodeUsage, msg, "usage: opskit room read <room> [--since-seq N | --before-seq N] [--limit N] [--json]")
	}
	if len(positional) != 1 || strings.TrimSpace(positional[0]) == "" {
		return usage("exactly one room id is required")
	}
	in := rooms.TranscriptInput{Room: strings.TrimSpace(positional[0])}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "since-seq":
			in.SinceSeq = sinceFlag
		case "before-seq":
			in.BeforeSeq = beforeFlag
		case "limit":
			in.Limit = *limitFlag
		}
	})
	if in.SinceSeq != nil && in.BeforeSeq != nil {
		return usage("--since-seq and --before-seq are mutually exclusive")
	}
	if (in.SinceSeq != nil && *in.SinceSeq < 0) || (in.BeforeSeq != nil && *in.BeforeSeq < 0) {
		return usage("--since-seq and --before-seq must be 0 or more")
	}
	if flagGiven(fs, "limit") && (*limitFlag < 1 || *limitFlag > cockpitapi.RoomMessagesMaxLimit) {
		return usage(fmt.Sprintf("--limit must be between 1 and %d", cockpitapi.RoomMessagesMaxLimit))
	}
	client, dataDir, exit, ok := roomClient(res, "room read", stderr, envLookup, httpClient)
	if !ok {
		return exit
	}
	ctx, cancel := context.WithTimeout(context.Background(), roomCallTimeout)
	defer cancel()
	t, err := rooms.ReadTranscript(ctx, client, dataDir, in)
	if err != nil {
		return readFailure(env, stderr, "room read", err)
	}
	if *jsonFlag {
		env.payload(kindRoomRead, t)
		return 0
	}
	fmt.Fprintln(stdout, termText(rooms.FormatTranscript(t)))
	if t.Page.HasMoreBefore && len(t.Page.Messages) > 0 {
		fmt.Fprintf(stdout, "Older: opskit room read %s --before-seq %d\n", termText(in.Room), t.Page.Messages[0].Seq)
	}
	if n := len(t.Page.Messages); n > 0 && t.Page.Messages[n-1].Seq < t.Page.LastSeq {
		fmt.Fprintf(stdout, "Newer: opskit room read %s --since-seq %d\n", termText(in.Room), t.Page.Messages[n-1].Seq)
	}
	return 0
}

// flagGiven reports whether the flag was set on the command line.
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			given = true
		}
	})
	return given
}

func runRoomRequests(
	res paths.Resolver,
	args []string,
	stdout, stderr io.Writer,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindRoomRequests, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("room requests", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seatFlag := fs.String("seat", "", "Only the requests of this seat handle")
	jsonFlag := fs.Bool("json", false, "output JSON: {requests:[...]} (the Cockpit's own shape)")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if name, val, bad := flagLikeValue(fs, "seat"); bad {
		env.bind(argsRequestJSON(args))
		msg := fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, val)
		fmt.Fprintln(stderr, "room requests: "+msg)
		return env.fail(2, errCodeUsage, msg, "")
	}
	if len(positional) > 0 {
		fmt.Fprintln(stderr, roomUsage)
		return env.fail(2, errCodeUsage, "room requests takes no arguments", roomUsage)
	}
	client, dataDir, exit, ok := roomClient(res, "room requests", stderr, envLookup, httpClient)
	if !ok {
		return exit
	}
	ctx, cancel := context.WithTimeout(context.Background(), roomCallTimeout)
	defer cancel()
	reqs, err := rooms.Requests(ctx, client, dataDir, strings.TrimSpace(*seatFlag))
	if err != nil {
		return readFailure(env, stderr, "room requests", err)
	}
	if *jsonFlag {
		env.payload(kindRoomRequests, cockpitapi.RoomRequestListResponse{Requests: reqs})
		return 0
	}
	if len(reqs) == 0 {
		fmt.Fprintln(stdout, "No requests.")
		return 0
	}
	fmt.Fprintln(stdout, termText(rooms.FormatRequests(reqs)))
	return 0
}
