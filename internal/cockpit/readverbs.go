package cockpit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// DefaultReadTimeout is the deadline of one GetMemoryEntry, ListNodes or
// GetNode request, the same tight bound as a node inventory push.
const DefaultReadTimeout = 5 * time.Second

// ReadDeadline is the deadline of one read request: Config.ReadTimeout, or
// DefaultReadTimeout. A caller that makes several reads in one verb wraps them
// in one context of this length.
func (c *Client) ReadDeadline() time.Duration {
	if c != nil && c.cfg.ReadTimeout > 0 {
		return c.cfg.ReadTimeout
	}
	return DefaultReadTimeout
}

func (c *Client) readContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.ReadDeadline())
}

// GetMemoryEntry reads one stored entry from GET /v1/memory/{id} on the API
// base URL with the read credential. A 404 is an *APIError: the route may not
// be served (legacy server) or the entry may not exist; see NotServedFrom404.
func (c *Client) GetMemoryEntry(ctx context.Context, id string) (cockpitapi.MemoryEntry, error) {
	id = strings.TrimSpace(id)
	// "search" is the search route, never an entry id (cockpitapi.RouteMemory).
	if id == "" || id == "search" {
		return cockpitapi.MemoryEntry{}, &APIError{StatusCode: http.StatusNotFound, Method: http.MethodGet, Path: cockpitapi.RouteMemory, ErrMsg: "no such memory entry"}
	}
	ctx, cancel := c.readContext(ctx)
	defer cancel()
	var out cockpitapi.MemoryEntry
	err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteMemory+"/"+url.PathEscape(id), nil, &out)
	return out, err
}

// ListNodes reads GET /v1/fleet/nodes: every machine the server knows, not paged.
func (c *Client) ListNodes(ctx context.Context) ([]cockpitapi.Node, error) {
	ctx, cancel := c.readContext(ctx)
	defer cancel()
	var out cockpitapi.NodeListResponse
	if err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteFleetNodes, nil, &out); err != nil {
		return nil, err
	}
	return out.Nodes, nil
}

// GetNode reads GET /v1/fleet/nodes/{machine_id}. A 404 is an *APIError.
func (c *Client) GetNode(ctx context.Context, machineID string) (cockpitapi.Node, error) {
	machineID = strings.TrimSpace(machineID)
	if machineID == "" {
		return cockpitapi.Node{}, errors.New("machine id is required")
	}
	ctx, cancel := c.readContext(ctx)
	defer cancel()
	var out cockpitapi.Node
	err := c.doAPIJSON(ctx, http.MethodGet, cockpitapi.RouteFleetNodes+"/"+url.PathEscape(machineID), nil, &out)
	return out, err
}
