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

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/memory"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/store"
)

const memoryUsage = `Usage:
  opskit memory search <query> [--limit N] [--project P] [--thread T] [--tag T] [--fleet[=false]] [--json]
  opskit memory show <id> [--fleet] [--json]

search reads the local curated memory store; --fleet adds the Cockpit's hits
(--fleet=false turns off a fleet_search_default profile setting). A Cockpit that
does not answer leaves the local results with a note.
show reads one local entry by id or unique prefix; --fleet reads the entry from
the Cockpit instead (exact id).`

// memoryCallTimeout bounds one memory verb, store read and Cockpit call included.
const memoryCallTimeout = 10 * time.Second

func runMemory(args []string, stdout, stderr io.Writer) int {
	return runMemoryWithDeps(args, stdout, stderr, paths.Default(), os.LookupEnv, nil)
}

func runMemoryWithDeps(
	args []string,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) int {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, memoryUsage)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, memoryUsage)
		return 0
	case "search":
		return runMemorySearch(args[1:], stdout, stderr, resolver, envLookup, httpClient)
	case "show":
		return runMemoryShow(args[1:], stdout, stderr, resolver, envLookup, httpClient)
	default:
		fmt.Fprintf(stderr, "opskit memory: unknown subcommand %q\n", args[0])
		fmt.Fprintln(stderr, memoryUsage)
		return 2
	}
}

func openMemoryForCLI(resolver paths.Resolver) (*store.MemoryStore, error) {
	dbPath, err := resolver.MemoryDBPath()
	if err != nil {
		return nil, err
	}
	return store.OpenMemoryStore(dbPath)
}

func runMemorySearch(
	args []string,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindMemorySearch, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("memory search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	limitFlag := fs.Int("limit", 10, "Maximum results (1-100)")
	projectFlag := fs.String("project", "", "Restrict to one project")
	threadFlag := fs.String("thread", "", "Restrict local results to one thread id")
	tagFlag := fs.String("tag", "", "Restrict local results to one tag")
	fleetFlag := fs.Bool("fleet", false, "Add the Cockpit's hits (default: the profile's fleet_search_default)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	var fleetSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "fleet" {
			fleetSet = true
		}
	})
	if name, val, bad := flagLikeValue(fs, "project", "thread", "tag"); bad {
		env.bind(argsRequestJSON(args)) // the parser may have swallowed --json as the value
		msg := fmt.Sprintf("--%s needs a value, got %q (another flag?)", name, val)
		fmt.Fprintln(stderr, "memory search: "+msg)
		return env.fail(2, errCodeUsage, msg, "")
	}
	query := strings.TrimSpace(strings.Join(positional, " "))
	if query == "" {
		fmt.Fprintln(stderr, "usage: opskit memory search <query> [flags]")
		return env.fail(2, errCodeUsage, "a query is required", "usage: opskit memory search <query> [flags]")
	}
	if *limitFlag < 1 || *limitFlag > 100 {
		fmt.Fprintln(stderr, "memory search: --limit must be between 1 and 100")
		return env.fail(2, errCodeUsage, "--limit must be between 1 and 100", "")
	}

	mem, err := openMemoryForCLI(resolver)
	if err != nil {
		fmt.Fprintf(stderr, "memory search: %v\n", err)
		return 1
	}
	defer func() { _ = mem.Close() }()
	// No Cockpit configured is not an error here: search is local without one.
	client, _, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: envLookup, HTTPClient: httpClient})
	if err != nil {
		fmt.Fprintf(stderr, "memory search: load cockpit client: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), memoryCallTimeout)
	defer cancel()
	in := memory.SearchInput{
		Query:   query,
		Limit:   *limitFlag,
		Thread:  *threadFlag,
		Tag:     *tagFlag,
		Project: *projectFlag,
		// The Cockpit arm is one read, under the client's read deadline.
		FleetTimeout: client.ReadDeadline(),
	}
	if fleetSet {
		in.Fleet = fleetFlag
	}
	res, err := memory.Search(ctx, mem, client, in)
	if err != nil {
		fmt.Fprintf(stderr, "memory search: %v\n", err)
		return 1
	}
	if res.FleetRequested && (client == nil || !client.Configured()) {
		env.warn("fleet search requested but no Cockpit is configured; local results only")
		if !*jsonFlag {
			fmt.Fprintln(stderr, "memory search: fleet search requested but no Cockpit is configured; local results only")
		}
	}
	if res.Note != "" {
		env.warn(res.Note)
	}
	if *jsonFlag {
		if res.Rows == nil {
			res.Rows = []memory.Row{}
		}
		env.payload(kindMemorySearch, res)
		return 0
	}
	fmt.Fprintln(stdout, termText(res.FormatWith(memory.TextOptions{
		Header:  "Memory search results (use `opskit memory show <id>` for the full entry):",
		FullIDs: true,
	})))
	return 0
}

func runMemoryShow(
	args []string,
	stdout, stderr io.Writer,
	resolver paths.Resolver,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindMemoryShow, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("memory show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fleetFlag := fs.Bool("fleet", false, "Read the entry from the Cockpit instead of the local store (exact id)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "usage: opskit memory show <id> [--fleet] [--json]")
		return env.fail(2, errCodeUsage, "exactly one entry id is required", "usage: opskit memory show <id> [--fleet] [--json]")
	}

	in := memory.ShowInput{ID: positional[0], FleetOnly: *fleetFlag}
	if *fleetFlag {
		client, _, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: envLookup, HTTPClient: httpClient})
		if err != nil {
			fmt.Fprintf(stderr, "memory show: load cockpit client: %v\n", err)
			return 1
		}
		dataDir, err := resolver.DataDir()
		if err != nil {
			fmt.Fprintf(stderr, "memory show: %v\n", err)
			return 1
		}
		in.Fleet = memory.FleetSource(client, dataDir, true)
	} else {
		mem, err := openMemoryForCLI(resolver)
		if err != nil {
			fmt.Fprintf(stderr, "memory show: %v\n", err)
			return 1
		}
		defer func() { _ = mem.Close() }()
		in.Memory = mem
	}

	ctx, cancel := context.WithTimeout(context.Background(), memoryCallTimeout)
	defer cancel()
	res, err := memory.Show(ctx, in)
	if err != nil {
		return readFailure(env, stderr, "memory show", err)
	}
	if *jsonFlag {
		env.payload(kindMemoryShow, res)
		return 0
	}
	fmt.Fprintln(stdout, termText(res.FormatText()))
	return 0
}
