package cockpit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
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

// RoomMessagesQuery selects a page of a room's transcript (GET
// /v1/rooms/{id}/messages). A non-nil SinceSeq or BeforeSeq is always sent,
// zero and negative values included (the server decides what it accepts); Limit
// is sent when positive. SinceSeq and BeforeSeq exclude each other.
type RoomMessagesQuery struct {
	SinceSeq  *int
	BeforeSeq *int
	Limit     int
}

// GetRoomMessages reads GET /v1/rooms/{id}/messages on the API base URL with the
// read credential: the transcript of one room, for a person watching it. It never
// moves a read cursor. A 404 is an *APIError: the Cockpit may not serve the route
// (a server older than contract 1.5) or the room may not exist; see Gate.
func (c *Client) GetRoomMessages(ctx context.Context, roomID string, q RoomMessagesQuery) (cockpitapi.RoomMessagesResponse, error) {
	roomID = strings.TrimSpace(roomID)
	if roomID == "" {
		return cockpitapi.RoomMessagesResponse{}, errors.New("room id is required")
	}
	if q.SinceSeq != nil && q.BeforeSeq != nil {
		return cockpitapi.RoomMessagesResponse{}, errors.New("since_seq and before_seq are mutually exclusive")
	}
	params := url.Values{}
	if q.SinceSeq != nil {
		params.Set(cockpitapi.QuerySinceSeq, strconv.Itoa(*q.SinceSeq))
	}
	if q.BeforeSeq != nil {
		params.Set(cockpitapi.QueryBeforeSeq, strconv.Itoa(*q.BeforeSeq))
	}
	if q.Limit > 0 {
		params.Set(cockpitapi.QueryLimit, strconv.Itoa(q.Limit))
	}
	route := cockpitapi.RouteRooms + "/" + url.PathEscape(roomID) + cockpitapi.RoomsMessagesSuffix
	if len(params) > 0 {
		route += "?" + params.Encode()
	}
	ctx, cancel := c.readContext(ctx)
	defer cancel()
	var out cockpitapi.RoomMessagesResponse
	err := c.doAPIJSON(ctx, http.MethodGet, route, nil, &out)
	return out, err
}
