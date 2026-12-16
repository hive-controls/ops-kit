package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/fleetnodes"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const fleetNodesUsage = `usage: opskit fleet nodes [<machine_id>] [--json]

Lists the MACHINES a Cockpit knows (not overlay repositories: see fleet status).
With a machine id, shows that machine's repos, overlays and doctor checks.
"Last contact" is liveness only, never health. An inventory older than two
push intervals is marked STALE; ages are measured against this machine's clock.`

// fleetNodesTimeout bounds one fleet nodes verb. The Cockpit client applies its
// own, tighter read deadline to each request.
const fleetNodesTimeout = 10 * time.Second

func runFleetNodes(
	res paths.Resolver,
	args []string,
	stdout, stderr io.Writer,
	envLookup func(string) (string, bool),
	httpClient *http.Client,
) (code int) {
	env, stderr := beginEnvelope(args, kindFleetNodes, stdout, terminalSafe(stderr))
	defer env.finish(&code)
	fs := flag.NewFlagSet("fleet nodes", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonFlag := fs.Bool("json", false, "output JSON: {nodes:[...]} or one node (the Cockpit's own shape)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, fleetNodesUsage)
		fs.PrintDefaults()
	}
	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if len(positional) > 1 {
		fmt.Fprintln(stderr, fleetNodesUsage)
		return env.fail(2, errCodeUsage, "at most one machine id", fleetNodesUsage)
	}

	client, _, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: res, EnvLookup: envLookup, HTTPClient: httpClient})
	if err != nil {
		fmt.Fprintf(stderr, "fleet nodes: load cockpit client: %v\n", err)
		return 1
	}
	dataDir, err := res.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "fleet nodes: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), fleetNodesTimeout)
	defer cancel()

	now := time.Now().UTC()
	if len(positional) == 1 {
		node, err := fleetnodes.Get(ctx, client, dataDir, positional[0], true)
		if err != nil {
			return readFailure(env, stderr, "fleet nodes", err)
		}
		for _, w := range fleetnodes.Warnings([]cockpitapi.Node{node}, now) {
			env.warn(w)
		}
		if *jsonFlag {
			env.payload(kindFleetNodes, node)
			return 0
		}
		fleetnodes.FormatNode(stdout, node, now)
		return 0
	}
	nodes, err := fleetnodes.List(ctx, client, dataDir)
	if err != nil {
		return readFailure(env, stderr, "fleet nodes", err)
	}
	for _, w := range fleetnodes.Warnings(nodes, now) {
		env.warn(w)
	}
	if *jsonFlag {
		env.payload(kindFleetNodes, cockpitapi.NodeListResponse{Nodes: nodes})
		return 0
	}
	fleetnodes.FormatList(stdout, nodes, now)
	return 0
}
