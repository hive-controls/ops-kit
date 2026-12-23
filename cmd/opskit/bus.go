package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/store"
)

func runBus(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runBusWithDeps(args, stdin, stdout, stderr, paths.Default(), os.LookupEnv, os.Getwd, nil)
}

func runBusWithDeps(
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	getwd func() (string, error),
	httpClient *http.Client,
) int {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	if getwd == nil {
		getwd = os.Getwd
	}
	if len(args) == 0 {
		printBusHelp(stderr)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		printBusHelp(stdout)
		return 0
	case "send":
		return runBusSend(args[1:], stdin, stdout, stderr, resolver, envLookup, getwd, httpClient)
	case "inbox":
		return runBusInbox(args[1:], stdout, stderr, resolver, envLookup, getwd, httpClient)
	case "get":
		return runBusGet(args[1:], stdout, stderr, resolver, envLookup, getwd, httpClient)
	default:
		fmt.Fprintf(stderr, "opskit bus: unknown subcommand %q\n", args[0])
		printBusHelp(stderr)
		return 2
	}
}

func printBusHelp(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  opskit bus send --to-project <slug> --subject <text> [--body <text> | --body-file <path|->] [--require-fleet] [flags]
  opskit bus inbox [flags] [--cursor <next_cursor of the previous page>]
  opskit bus get <id> [--project <slug>] [--json]`)
}

// maxBusBodyFileBytes is the bus body limit: one number for a message with or
// without a Cockpit (see bus.Send), so --body-file and stdin are read no further.
const maxBusBodyFileBytes = cockpitapi.BusMaxBodyBytes

func runBusSend(
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	getwd func() (string, error),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindBusSend, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("bus send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	toProjectFlag := fs.String("to-project", "", "Recipient project slug")
	toAliasFlag := fs.String("to", "", "Alias for --to-project")
	fromProjectFlag := fs.String("from-project", "", "Sender project slug override")
	repoFlag := fs.String("repo", "", "Repository path used to derive from-project slug")
	subjectFlag := fs.String("subject", "", "Message subject")
	bodyFlag := fs.String("body", "", "Message body")
	bodyFileFlag := fs.String("body-file", "", "Read message body from file path (or '-' for stdin)")
	requireFleetFlag := fs.Bool("require-fleet", false, "Exit 3 if Cockpit fleet delivery fails (message remains in local outbox)")
	kindFlag := fs.String("kind", "note", "Message kind (note|handoff|decision|alert|ack)")
	toAgentFlag := fs.String("to-agent", "", "Target agent handle")
	fromAgentFlag := fs.String("from-agent", "", "Sender agent handle")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonFlag)

	var sawBody, sawBodyFile bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "body":
			sawBody = true
		case "body-file":
			sawBodyFile = true
		}
	})
	if sawBody && sawBodyFile {
		fmt.Fprintln(stderr, "bus send: --body and --body-file are mutually exclusive")
		return 2
	}

	bodyText := *bodyFlag
	if sawBodyFile {
		bodySpec := strings.TrimSpace(*bodyFileFlag)
		if bodySpec == "" {
			fmt.Fprintln(stderr, "bus send: --body-file path cannot be empty")
			return 2
		}
		var r io.Reader
		if bodySpec == "-" {
			if stdin == nil {
				stdin = os.Stdin
			}
			r = stdin
		} else {
			f, err := os.Open(bodySpec)
			if err != nil {
				fmt.Fprintf(stderr, "bus send: read --body-file %q: %v\n", bodySpec, err)
				return 1
			}
			defer f.Close()
			r = f
		}
		raw, err := io.ReadAll(io.LimitReader(r, maxBusBodyFileBytes+1))
		if err != nil {
			fmt.Fprintf(stderr, "bus send: read --body-file %q: %v\n", bodySpec, err)
			return 1
		}
		if len(raw) > maxBusBodyFileBytes {
			fmt.Fprintf(stderr, "bus send: --body-file %q is over the bus message body limit of %d bytes (cockpitapi.BusMaxBodyBytes); send a shorter message\n", bodySpec, maxBusBodyFileBytes)
			return 1
		}
		bodyText = string(raw)
	}

	toProj := strings.TrimSpace(*toProjectFlag)
	toAlias := strings.TrimSpace(*toAliasFlag)
	if toProj != "" && toAlias != "" && toProj != toAlias {
		fmt.Fprintln(stderr, "bus send: --to-project and --to specify different values")
		return 2
	}
	if toProj == "" {
		toProj = toAlias
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fromProj, err := resolveBusDefaultProject(ctx, strings.TrimSpace(*fromProjectFlag), strings.TrimSpace(*repoFlag), envLookup, getwd)
	if err != nil {
		fmt.Fprintf(stderr, "bus send: %v\n", err)
		return 1
	}

	msgPath, err := resolver.MessagesDBPath()
	if err != nil {
		fmt.Fprintf(stderr, "bus send: %v\n", err)
		return 1
	}
	msgStore, err := store.OpenMessageStore(msgPath)
	if err != nil {
		fmt.Fprintf(stderr, "bus send: %v\n", err)
		return 1
	}
	defer func() { _ = msgStore.Close() }()

	client, _, err := cockpit.LoadClient(cockpit.LoadOptions{
		Resolver:   resolver,
		EnvLookup:  envLookup,
		HTTPClient: httpClient,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bus send: load cockpit client: %v\n", err)
		return 1
	}

	machineID := "unknown-host"
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		machineID = formats.SanitizeSafeID(h, "unknown-host")
	}

	fromAgent := strings.TrimSpace(*fromAgentFlag)
	if fromAgent == "" {
		fromAgent = fromProj
	}

	res, err := bus.Send(ctx, msgStore, client, bus.SendInput{
		FromProject: fromProj,
		ToProject:   toProj,
		FromSession: fmt.Sprintf("cli@%s:%d", machineID, os.Getpid()),
		MachineID:   machineID,
		Kind:        *kindFlag,
		Subject:     *subjectFlag,
		Body:        bodyText,
		ToAgent:     *toAgentFlag,
		FromAgent:   fromAgent,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bus send: %v\n", err)
		return 1
	}

	if *jsonFlag {
		env.payload(kindBusSend, res)
	} else {
		fmt.Fprintln(stdout, res.FormatText())
	}
	if *requireFleetFlag && !res.Synced {
		if !*jsonFlag {
			fmt.Fprintln(stderr, "bus send: --require-fleet set and Cockpit fleet delivery did not succeed (stored locally in outbox)")
		}
		return env.fail(3, errCodeFleetDeliveryFailed, "--require-fleet set and Cockpit fleet delivery did not succeed (stored locally in outbox)", "check cockpit settings, then retry; the message is in the local outbox")
	}
	return 0
}

// busReadContext is what bus inbox and bus get run under: parent, the context
// the read runs on, which only the person's cancellation ends, and prep, the
// bound of the work before the read (finding the project). The read is never
// bounded by the time that work took. A test in this package cancels parent or
// shortens prep.
var busReadContext = struct {
	parent func() context.Context
	prep   time.Duration
}{context.Background, 10 * time.Second}

func runBusInbox(
	args []string,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	getwd func() (string, error),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindBusInbox, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("bus inbox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectFlag := fs.String("project", "", "Filter messages for target project slug (empty string shows all)")
	repoFlag := fs.String("repo", "", "Repository path used to derive default project slug")
	agentFlag := fs.String("agent", "", "Filter messages addressed to agent handle (or broadcasts)")
	statusFlag := fs.String("status", "", "Status filter (unread|in_progress|done|failed|open|all)")
	includeReadFlag := fs.Bool("include-read", false, "Include read/completed messages")
	limitFlag := fs.Int("limit", 50, "Maximum headers to return")
	cursorFlag := fs.String("cursor", "", "Continue from the next_cursor of a previous page (older Cockpit messages only; needs a Cockpit that serves a paged bus)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonFlag)
	if name, val, bad := flagLikeValue(fs, "cursor"); bad {
		env.bind(argsRequestJSON(args)) // the parser may have swallowed --json as the value
		msg := fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, val)
		fmt.Fprintln(stderr, "bus inbox: "+msg)
		return env.fail(2, errCodeUsage, msg, "pass the next_cursor of the previous page as --cursor <value>")
	}

	explicitProjectSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "project" {
			explicitProjectSet = true
		}
	})

	parent := busReadContext.parent()
	prepCtx, cancel := context.WithTimeout(parent, busReadContext.prep)
	defer cancel()

	project := strings.TrimSpace(*projectFlag)
	if !explicitProjectSet {
		resolved, err := resolveBusDefaultProject(prepCtx, "", strings.TrimSpace(*repoFlag), envLookup, getwd)
		if err != nil {
			fmt.Fprintf(stderr, "bus inbox: %v\n", err)
			return 1
		}
		project = resolved
	}

	msgPath, err := resolver.MessagesDBPath()
	if err != nil {
		fmt.Fprintf(stderr, "bus inbox: %v\n", err)
		return 1
	}
	msgStore, err := store.OpenMessageStore(msgPath)
	if err != nil {
		fmt.Fprintf(stderr, "bus inbox: %v\n", err)
		return 1
	}
	defer func() { _ = msgStore.Close() }()

	client, _, err := cockpit.LoadClient(cockpit.LoadOptions{
		Resolver:   resolver,
		EnvLookup:  envLookup,
		HTTPClient: httpClient,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bus inbox: load cockpit client: %v\n", err)
		return 1
	}

	cursor := strings.TrimSpace(*cursorFlag)
	dataDir := ""
	if cursor != "" {
		if dataDir, err = resolver.DataDir(); err != nil {
			fmt.Fprintf(stderr, "bus inbox: %v\n", err)
			return 1
		}
	}

	res, err := bus.Inbox(parent, msgStore, client, bus.InboxFilter{
		Project:     project,
		IncludeRead: *includeReadFlag,
		Status:      *statusFlag,
		Agent:       *agentFlag,
		Limit:       *limitFlag,
		Cursor:      cursor,
		DataDir:     dataDir,
	})
	if err != nil {
		if cursor != "" {
			return readFailure(env, stderr, "bus inbox --cursor", err)
		}
		fmt.Fprintf(stderr, "bus inbox: %v\n", err)
		return 1
	}

	if *jsonFlag {
		env.payload(kindBusInbox, res)
		return 0
	}
	fmt.Fprintln(stdout, termText(res.FormatText()))
	if res.NextCursor != "" {
		fmt.Fprintf(stdout, "More: opskit bus inbox --cursor %s\n", redact.OneLine(res.NextCursor))
	}
	return 0
}

func runBusGet(
	args []string,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	getwd func() (string, error),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindBusGet, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("bus get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectFlag := fs.String("project", "", "Project slug used to resolve a short id prefix on the Cockpit")
	repoFlag := fs.String("repo", "", "Repository path used to derive the default project slug")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if name, val, bad := flagLikeValue(fs, "project", "repo"); bad {
		env.bind(argsRequestJSON(args)) // the parser may have swallowed --json as the value
		msg := fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, val)
		fmt.Fprintln(stderr, "bus get: "+msg)
		return env.fail(2, errCodeUsage, msg, "")
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "usage: opskit bus get <id> [--project <slug>] [--json]")
		return env.fail(2, errCodeUsage, "exactly one message id is required", "usage: opskit bus get <id> [--project <slug>] [--json]")
	}

	parent := busReadContext.parent()
	prepCtx, cancel := context.WithTimeout(parent, busReadContext.prep)
	defer cancel()
	project, err := resolveBusDefaultProject(prepCtx, strings.TrimSpace(*projectFlag), strings.TrimSpace(*repoFlag), envLookup, getwd)
	if err != nil {
		fmt.Fprintf(stderr, "bus get: %v\n", err)
		return 1
	}
	msgPath, err := resolver.MessagesDBPath()
	if err != nil {
		fmt.Fprintf(stderr, "bus get: %v\n", err)
		return 1
	}
	msgStore, err := store.OpenMessageStore(msgPath)
	if err != nil {
		fmt.Fprintf(stderr, "bus get: %v\n", err)
		return 1
	}
	defer func() { _ = msgStore.Close() }()
	client, _, err := cockpit.LoadClient(cockpit.LoadOptions{
		Resolver:   resolver,
		EnvLookup:  envLookup,
		HTTPClient: httpClient,
	})
	if err != nil {
		fmt.Fprintf(stderr, "bus get: load cockpit client: %v\n", err)
		return 1
	}

	// The Cockpit calls share one read deadline; the local read has its own context.
	res, err := bus.Get(parent, msgStore, client, project, positional[0], bus.WithFleetTimeout(client.ReadDeadline()), bus.WithBestEffortFleet())
	if err != nil {
		return readFailure(env, stderr, "bus get", bus.FleetMiss(res, err))
	}
	if res.FleetErr != nil {
		// A local id is answered locally; say that the Cockpit was not consulted successfully.
		note := "showing the local copy; the Cockpit " + cockpitSaid(res.FleetErr) + ": " + res.FleetErr.Error()
		env.warn(note)
		if !*jsonFlag {
			fmt.Fprintln(stderr, "bus get: "+note)
		}
	}
	if *jsonFlag {
		env.payload(kindBusGet, res)
		return 0
	}
	fmt.Fprintln(stdout, termText(res.FormatText()))
	return 0
}

func resolveBusDefaultProject(
	ctx context.Context,
	explicitSlug, repoFlag string,
	envLookup func(string) (string, bool),
	getwd func() (string, error),
) (string, error) {
	if explicitSlug != "" {
		return explicitSlug, nil
	}
	if override, ok := envLookup("OPSKIT_PROJECT_SLUG"); ok && strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override), nil
	}
	if repoFlag != "" {
		info, err := os.Stat(repoFlag)
		if err != nil {
			return "", fmt.Errorf("invalid --repo %q: %w", repoFlag, err)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("invalid --repo %q: not a directory", repoFlag)
		}
		return repos.ResolveProjectSlug(ctx, repoFlag, "")
	}
	if wd, err := getwd(); err == nil && strings.TrimSpace(wd) != "" {
		return repos.ResolveGitProjectSlug(ctx, wd)
	}
	return "", nil
}
