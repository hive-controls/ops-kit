package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/hive-controls/ops-kit/internal/outbox"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const outboxUsage = `Usage:
  opskit outbox list [--pending] [--limit N] [--json]
  opskit outbox requeue <id>... | --all [--json]

The outbox is what this machine sends to the Cockpit: bus messages and memory
entries. When the Cockpit refuses a row for good (a 4xx that is about the row, or
a row over a contract limit), the row is kept locally in a refused state and is
not retried. list shows those refused rows with the status and reason (the
default); list --pending shows instead the rows still waiting to be sent (not
synced, not refused), oldest first, which is the count opskit doctor reports as
waiting. requeue returns refused rows (exact ids, or --all) to be sent again on
the daemon's next pass. Requeue
helps when the cause was on this machine; an id the Cockpit already holds under
another machine id is refused again.`

const outboxTimeout = 10 * time.Second

func runOutbox(args []string, stdout, stderr io.Writer) int {
	return runOutboxWithDeps(args, stdout, stderr, paths.Default())
}

func runOutboxWithDeps(args []string, stdout, stderr io.Writer, resolver paths.Resolver) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, outboxUsage)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, outboxUsage)
		return 0
	case "list":
		return runOutboxList(args[1:], stdout, stderr, resolver)
	case "requeue":
		return runOutboxRequeue(args[1:], stdout, stderr, resolver)
	default:
		fmt.Fprintf(stderr, "opskit outbox: unknown subcommand %q\n%s\n", args[0], outboxUsage)
		return 2
	}
}

func runOutboxList(args []string, stdout, stderr io.Writer, resolver paths.Resolver) (code int) {
	listKind := kindOutboxList
	if slices.ContainsFunc(args, func(a string) bool { return a == "--pending" || a == "-pending" }) {
		listKind = kindOutboxPending
	}
	env, stderr := beginEnvelope(args, listKind, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("outbox list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	limit := fs.Int("limit", 50, "Maximum rows listed, across both queues (1-500); the total counts them all")
	pending := fs.Bool("pending", false, "List rows waiting to be sent instead of rows the Cockpit refused")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if len(positional) != 0 || *limit < 1 || *limit > 500 {
		fmt.Fprintln(stderr, "usage: opskit outbox list [--pending] [--limit 1-500] [--json]")
		return env.fail(2, errCodeUsage, "usage: opskit outbox list [--pending] [--limit 1-500] [--json]", outboxUsage)
	}
	mem, msgs, err := openDataStores(resolver)
	if err != nil {
		fmt.Fprintf(stderr, "outbox list: %v\n", err)
		return env.fail(1, errCodeCommandFailed, err.Error(), "")
	}
	defer func() { _ = mem.Close(); _ = msgs.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), outboxTimeout)
	defer cancel()
	if *pending {
		res, err := outbox.Pending(ctx, msgs, mem, *limit)
		if err != nil {
			fmt.Fprintf(stderr, "outbox list: %v\n", err)
			return env.fail(1, errCodeCommandFailed, err.Error(), "")
		}
		if *jsonFlag {
			env.payload(kindOutboxPending, res)
			return 0
		}
		fmt.Fprintln(stdout, termText(res.FormatText()))
		return 0
	}
	res, err := outbox.List(ctx, msgs, mem, *limit)
	if err != nil {
		fmt.Fprintf(stderr, "outbox list: %v\n", err)
		return env.fail(1, errCodeCommandFailed, err.Error(), "")
	}
	if *jsonFlag {
		if res.Rows == nil {
			res.Rows = []outbox.Row{}
		}
		env.payload(kindOutboxList, res)
		return 0
	}
	fmt.Fprintln(stdout, termText(res.FormatText()))
	return 0
}

func runOutboxRequeue(args []string, stdout, stderr io.Writer, resolver paths.Resolver) (code int) {
	env, stderr := beginEnvelope(args, kindOutboxRequeue, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("outbox requeue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	all := fs.Bool("all", false, "Requeue every refused row")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	ids, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if (*all && len(ids) > 0) || (!*all && len(ids) == 0) {
		fmt.Fprintln(stderr, "usage: opskit outbox requeue <id>... | --all")
		return env.fail(2, errCodeUsage, "give row ids or --all, not both and not neither", outboxUsage)
	}
	mem, msgs, err := openDataStores(resolver)
	if err != nil {
		fmt.Fprintf(stderr, "outbox requeue: %v\n", err)
		return env.fail(1, errCodeCommandFailed, err.Error(), "")
	}
	defer func() { _ = mem.Close(); _ = msgs.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), outboxTimeout)
	defer cancel()
	res, err := outbox.Requeue(ctx, msgs, mem, ids, *all)
	if err != nil {
		fmt.Fprintf(stderr, "outbox requeue: %v\n", err)
		return env.fail(1, errCodeCommandFailed, err.Error(), "")
	}
	if res.Requeued == nil {
		res.Requeued = []outbox.Row{}
	}
	if *jsonFlag {
		env.payload(kindOutboxRequeue, res)
	} else {
		fmt.Fprintln(stdout, termText(res.FormatText()))
	}
	if len(res.NotFound) > 0 {
		return env.fail(1, errCodeNotFound, "no refused row has that id", "list the refused rows with `opskit outbox list`")
	}
	return 0
}
