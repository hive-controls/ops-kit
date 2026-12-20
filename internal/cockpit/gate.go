package cockpit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/store"
)

// ErrNotServed is matched (errors.Is) by every *NotServedError: the Cockpit
// this machine is configured for does not serve a route a verb needs.
var ErrNotServed = errors.New("not served by this Cockpit")

// NotServedError says which capability a Cockpit lacks and why the kit knows.
// Reason never carries a server-supplied string.
type NotServedError struct {
	Capability string
	Reason     string
}

func (e *NotServedError) Error() string { return ErrNotServed.Error() + ": " + e.Reason }

// Is makes errors.Is(err, ErrNotServed) true.
func (e *NotServedError) Is(target error) bool { return target == ErrNotServed }

// Serves reports whether the handshake allows a call that needs capability. It
// returns a *NotServedError only when the handshake proves the call cannot
// work: a legacy server, an incompatible contract MAJOR, or a full-form meta
// that does not advertise the capability. An unknown handshake (no usable
// cache) and the short meta form say nothing about capabilities, so the call
// is attempted. It never touches the network.
func (h Handshake) Serves(capability string) error {
	switch h.Status {
	case HandshakeLegacy:
		return legacyNotServed(capability)
	case HandshakeIncompatible:
		return &NotServedError{Capability: capability, Reason: fmt.Sprintf("this Cockpit's contract %q is incompatible with kit contract %s", h.Meta.ContractVersion, cockpitapi.ContractVersion)}
	case HandshakeCompatible:
		if h.FullForm() && !h.Capable(capability) {
			return &NotServedError{Capability: capability, Reason: fmt.Sprintf("this Cockpit does not advertise capability %q", capability)}
		}
	}
	return nil
}

// Offers is the one decision "may this kit call the route family behind
// capability": false only when the handshake proves the server does not offer it,
// that is, a compatible server's full-form meta that lacks the capability. With
// no usable cache (first start), the short meta form (which says nothing about
// capabilities), a legacy server (404 on meta; it served bus, rooms, memory and
// the fleet index before capabilities existed) or an incompatible contract, the
// call is attempted as it always was. Serves is the stricter reading the verbs
// that need a V2-only route use. It never touches the network.
func (h Handshake) Offers(capability string) bool {
	return !(h.FullForm() && !h.Capable(capability))
}

// capabilityOfRoute is the capability whose routes a request path belongs to, ""
// for a route outside any gated family (meta, session, events, the stream).
func capabilityOfRoute(route string) string {
	p := route
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	switch {
	case p == cockpitapi.RouteBusMessages || strings.HasPrefix(p, "/v1/bus/"):
		return cockpitapi.CapabilityBus
	case p == cockpitapi.RouteRoomsOwner || strings.HasPrefix(p, cockpitapi.RouteRoomsOwner+"/"):
		return cockpitapi.CapabilityRoomsOwner
	case p == cockpitapi.RouteRooms || strings.HasPrefix(p, cockpitapi.RouteRooms+"/"):
		return cockpitapi.CapabilityRooms
	case p == cockpitapi.RouteMemory || strings.HasPrefix(p, cockpitapi.RouteMemory+"/"):
		return cockpitapi.CapabilityMemory
	case p == cockpitapi.RouteFleetNodes || strings.HasPrefix(p, cockpitapi.RouteFleetNodes+"/"):
		return cockpitapi.CapabilityFleetNodes
	case p == cockpitapi.RouteFleetIndex:
		return cockpitapi.CapabilityFleetIndex
	case p == cockpitapi.RouteApprovals || strings.HasPrefix(p, cockpitapi.RouteApprovals+"/"),
		p == cockpitapi.RouteApprovalEnrolments || strings.HasPrefix(p, cockpitapi.RouteApprovalEnrolments+"/"):
		return cockpitapi.CapabilityApprovals
	}
	return ""
}

// HandshakeRefreshInterval is how old the cached handshake may get before it is
// fetched again: the daemon's node pusher refreshes it this often, and a call the
// gate is about to refuse re-checks a cache older than this once. One number for
// both, so a CLI-only machine and a daemon machine learn of a server upgrade on
// the same schedule.
const HandshakeRefreshInterval = cockpitapi.InventoryMaxPushInterval

// gateRoute is the single choke point behind every request the client makes: a
// route whose family the cached handshake says the server does not offer is not
// called, and the caller gets a *NotServedError. It needs Config.DataDir (where
// the daemon caches the handshake); a client built without one is not gated.
func (c *Client) gateRoute(ctx context.Context, route string) error {
	capability := capabilityOfRoute(route)
	if capability == "" || strings.TrimSpace(c.cfg.DataDir) == "" {
		return nil
	}
	return c.decideWithRefresh(ctx, c.cfg.DataDir, func(hs Handshake) error {
		if hs.Offers(capability) {
			return nil
		}
		return &NotServedError{Capability: capability, Reason: fmt.Sprintf("this Cockpit does not advertise capability %q", capability)}
	})
}

// decideWithRefresh is the one place a refusal from the cached handshake is
// re-checked. decide maps a handshake to nil (allowed) or a *NotServedError. The
// cache is only as new as its last refresh, and on a machine with no daemon
// nothing else refreshes it, so when decide is about to refuse and the cache is
// older than HandshakeRefreshInterval the client fetches the handshake once (under
// HandshakeProbeTimeout, writing the cache) and decides again. That happens at
// most once per process per interval, never when the call is allowed, and a failed
// fetch refuses as before. The refusal says how old the cache is and how it
// refreshes.
func (c *Client) decideWithRefresh(ctx context.Context, dataDir string, decide func(Handshake) error) error {
	hs := ReadMetaCache(dataDir, c.cfg.APIURL)
	err := decide(hs)
	var ns *NotServedError
	if err == nil || !errors.As(err, &ns) {
		return err
	}
	now := time.Now()
	age := now.Sub(hs.FetchedAt)
	note := fmt.Sprintf("the handshake was cached %s ago; a refused call re-fetches a cache older than %s, and the daemon refreshes it that often", formatHandshakeAge(age), HandshakeRefreshInterval)
	if age >= HandshakeRefreshInterval && c.refreshDue(now) {
		pctx, cancel := context.WithTimeout(ctx, HandshakeProbeTimeout)
		fresh, _, ferr := FetchHandshake(pctx, c, dataDir, now)
		cancel()
		if ferr != nil {
			note = fmt.Sprintf("the handshake was cached %s ago and the Cockpit did not answer a refresh just now", formatHandshakeAge(age))
		} else {
			if again := decide(fresh); again == nil {
				return nil
			} else if errors.As(again, &ns) {
				err = again
			}
			note = "the handshake was just refreshed"
		}
	}
	var out *NotServedError
	if errors.As(err, &out) {
		return &NotServedError{Capability: out.Capability, Reason: out.Reason + " (" + note + ")"}
	}
	return err
}

// refreshDue reports whether this process may refetch the handshake now, and
// records the attempt: one per HandshakeRefreshInterval, successful or not.
func (c *Client) refreshDue(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lastHandshakeRefresh.IsZero() && now.Sub(c.lastHandshakeRefresh) < HandshakeRefreshInterval {
		return false
	}
	c.lastHandshakeRefresh = now
	return true
}

func formatHandshakeAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

// Advertises is the strict reading of the handshake, for a feature that is used
// only when the Cockpit has said it serves it (Offers is the lenient one, for a
// route every older server served too): nil only when the full-form meta lists
// capability, otherwise a *NotServedError. It reads the cache under dataDir and
// re-checks a refusal the way every gate does (decideWithRefresh): a cache that
// is missing or older than HandshakeRefreshInterval is fetched once, under
// HandshakeProbeTimeout and ctx, and a failed fetch refuses.
func Advertises(ctx context.Context, c *Client, dataDir, capability string) error {
	if c == nil || !c.Configured() {
		return ErrUnconfigured
	}
	return c.decideWithRefresh(ctx, dataDir, func(hs Handshake) error {
		if hs.Capable(capability) {
			return nil
		}
		return &NotServedError{Capability: capability, Reason: fmt.Sprintf("this Cockpit does not advertise capability %q", capability)}
	})
}

// HandshakeProbeTimeout bounds the one live GET /v1/meta a probe makes. It is
// the deadline doctor uses for the same call.
const HandshakeProbeTimeout = 2 * time.Second

// Gate is the one place the "gate on the cached handshake, then read a 404"
// rule lives, for every verb that calls a route only a V2 server serves. Build
// it with NewGate before the call and pass the call's error to Interpret.
type Gate struct {
	// Capability is the capability the call needs.
	Capability string
	client     *Client
	hs         Handshake
	probe      bool
}

// NewGate reads the cached handshake for the client's API URL under dataDir and
// refuses the call when that proves it cannot work: ErrUnconfigured with no
// Cockpit, or the *NotServedError of Handshake.Serves. With no usable cache the
// call is allowed. It touches the network only to re-read a cache older than
// HandshakeRefreshInterval that it is about to refuse on (decideWithRefresh). probe lets Interpret make one live
// handshake call to explain a 404 on an item route (the CLI opts in; the MCP
// server never does).
func NewGate(ctx context.Context, client *Client, dataDir, capability string, probe bool) (*Gate, error) {
	if client == nil || !client.Configured() {
		return nil, ErrUnconfigured
	}
	if err := client.decideWithRefresh(ctx, dataDir, func(hs Handshake) error { return hs.Serves(capability) }); err != nil {
		return nil, err
	}
	return &Gate{Capability: capability, client: client, hs: ReadMetaCache(dataDir, client.Config().APIURL), probe: probe}, nil
}

// Interpret turns the error of the gated call into what it means. An error
// that is not a 404 is returned as is. A 404 on a route (item == "") is
// *NotServedError. A 404 on an item route (item names the item) is "no such
// item" (an error wrapping store.ErrNotFound) when the cached handshake proves
// the Cockpit serves the capability, and otherwise *NotServedError, unless the
// gate probes: then one GET /v1/meta under HandshakeProbeTimeout tells a server
// that does not serve the route from one that has no such item. A probe that
// fails leaves *NotServedError. The probe never writes the handshake cache.
func (g *Gate) Interpret(ctx context.Context, err error, item string) error {
	var apiErr *APIError
	if err == nil || !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		return err
	}
	if item == "" {
		return g.notServed()
	}
	switch {
	case g.hs.Capable(g.Capability):
		return noSuchItem(item)
	case !g.probe:
		return g.notServed()
	}
	pctx, cancel := context.WithTimeout(ctx, HandshakeProbeTimeout)
	defer cancel()
	meta, merr := g.client.GetMeta(pctx)
	switch {
	case errors.Is(merr, ErrLegacyServer):
		return legacyNotServed(g.Capability)
	case merr != nil:
		return g.notServed()
	}
	probed := EvaluateMeta(meta, time.Now())
	if sErr := probed.Serves(g.Capability); sErr != nil {
		return sErr
	}
	// A server that answered the handshake is a V2 server; with a compatible
	// contract it either advertises the capability (the item is missing) or,
	// answering in the short form, says nothing against it. Only a full-form
	// meta that lacks the capability was refused above.
	return noSuchItem(item)
}

func noSuchItem(item string) error { return fmt.Errorf("%w: %s", store.ErrNotFound, item) }

func (g *Gate) notServed() error { return RouteNotServed(g.Capability) }

func legacyNotServed(capability string) *NotServedError {
	return &NotServedError{Capability: capability, Reason: fmt.Sprintf("this Cockpit is legacy (unversioned) and does not advertise capability %q", capability)}
}

// RouteNotServed is the one reading of a 404 on a route a capability needs: the
// Cockpit does not serve it (or, on an item route, the item does not exist).
// Callers that meet such a 404 outside a Gate use it instead of deciding "not
// served" themselves.
func RouteNotServed(capability string) error {
	return &NotServedError{Capability: capability, Reason: fmt.Sprintf("this Cockpit answered 404; it may not serve capability %q (or the item does not exist)", capability)}
}
