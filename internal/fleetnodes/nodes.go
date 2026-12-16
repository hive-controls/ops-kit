// Package fleetnodes reads the machines a Cockpit knows (GET /v1/fleet/nodes)
// and renders them for `opskit fleet nodes`. "Fleet" here means machines, not
// the overlay repositories `opskit fleet init|join|update` manage.
package fleetnodes

import (
	"context"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// List reads every machine the Cockpit knows. A Cockpit known not to advertise
// fleet.nodes (or a legacy or incompatible one) fails fast with a
// *cockpit.NotServedError, from the cached handshake alone; with no usable
// cache the call is attempted under the client's read deadline and a 404
// becomes the same error (cockpit.Gate).
func List(ctx context.Context, client *cockpit.Client, dataDir string) ([]cockpitapi.Node, error) {
	g, err := cockpit.NewGate(ctx, client, dataDir, cockpitapi.CapabilityFleetNodes, false)
	if err != nil {
		return nil, err
	}
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return nil, g.Interpret(ctx, err, "")
	}
	if nodes == nil {
		nodes = []cockpitapi.Node{}
	}
	return nodes, nil
}

// Get reads one machine. Gating is as for List. A 404 means "no such machine"
// or "not served" as cockpit.Gate decides; probe lets it make one handshake
// call to tell the two apart when the cache cannot.
func Get(ctx context.Context, client *cockpit.Client, dataDir, machineID string, probe bool) (cockpitapi.Node, error) {
	g, err := cockpit.NewGate(ctx, client, dataDir, cockpitapi.CapabilityFleetNodes, probe)
	if err != nil {
		return cockpitapi.Node{}, err
	}
	node, err := client.GetNode(ctx, machineID)
	if err != nil {
		return cockpitapi.Node{}, g.Interpret(ctx, err, "machine "+strings.TrimSpace(machineID))
	}
	return node, nil
}
