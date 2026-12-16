package bus

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// Message sources.
const (
	SourceFleet = "fleet"
	SourceLocal = "local"
)

// ErrStoreUnavailable: the local store is unavailable and the Cockpit did not
// answer for the id.
var ErrStoreUnavailable = errors.New("messages store unavailable")

// GetResult is one message read without changing its state. Message is the
// Cockpit's envelope shape for either source.
type GetResult struct {
	Source  string                 `json:"source"`
	Message cockpitapi.BusEnvelope `json:"message"`
	// FleetErr is why the Cockpit did not answer (a transport or server
	// failure); it is set also on a failed Get so a caller can say that a local
	// "not found" is not the whole story. See FleetMiss.
	FleetErr error `json:"-"`
}

// GetOption tunes Get.
type GetOption func(*getOptions)

type getOptions struct {
	fleetTimeout time.Duration
	bestEffort   bool
}

// WithBestEffortFleet makes every Cockpit failure advisory, a 4xx answer
// included: the local store is then always consulted, so an id this machine has
// is answered whatever the Cockpit says. An ambiguous prefix on the Cockpit is
// still returned. Without it a Cockpit 4xx is returned as the error, as the MCP
// tool has always done.
func WithBestEffortFleet() GetOption { return func(o *getOptions) { o.bestEffort = true } }

// WithFleetTimeout bounds all Cockpit calls of one Get together with their own
// deadline, derived from the caller's context. The local read runs on the
// caller's context, not on the Cockpit's, so a slow Cockpit cannot use up the
// time a local id needs. Without it the Cockpit calls run under the caller's
// context, as the MCP tool has always done.
func WithFleetTimeout(d time.Duration) GetOption { return func(o *getOptions) { o.fleetTimeout = d } }

// ErrFleetUnanswered: the id is not in the local store and the Cockpit, the
// only other place it could be, did not answer.
var ErrFleetUnanswered = errors.New("not found locally and the Cockpit did not answer")

// FleetMiss explains a failed Get for a caller that wants the cause: when the
// local lookup missed while the Cockpit failed to answer, it returns an error
// that wraps ErrFleetUnanswered and the Cockpit's error (so "not found" is not
// claimed); when the Cockpit answered 404 for the bus route it returns
// cockpit.RouteNotServed; otherwise err is returned unchanged.
func FleetMiss(res GetResult, err error) error {
	if err == nil || res.FleetErr == nil || !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var apiErr *cockpit.APIError
	if errors.As(res.FleetErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return cockpit.RouteNotServed(cockpitapi.CapabilityBus)
	}
	return fmt.Errorf("%w: %w", ErrFleetUnanswered, res.FleetErr)
}

// Get reads one message by exact id or unique prefix: the Cockpit first (the id
// is resolved against project, which may be empty), then the local store. A
// Cockpit client error (4xx) or an ambiguous prefix is returned as is; a
// transport or server failure falls through to the local store.
func Get(ctx context.Context, msgStore *store.MessageStore, client *cockpit.Client, project, id string, opts ...GetOption) (GetResult, error) {
	var o getOptions
	for _, opt := range opts {
		opt(&o)
	}
	msgID := strings.TrimSpace(id)
	if err := formats.SafeID(msgID); err != nil {
		return GetResult{}, err
	}
	var fleetErr error
	if client != nil && client.Configured() {
		fleetCtx := ctx
		if o.fleetTimeout > 0 {
			var cancel context.CancelFunc
			fleetCtx, cancel = context.WithTimeout(ctx, o.fleetTimeout)
			defer cancel()
		}
		fullID, rErr := client.ResolveBusMessageID(fleetCtx, msgID, project)
		if rErr == nil {
			env, err := client.GetBusMessage(fleetCtx, fullID)
			if err == nil && env != nil {
				return GetResult{Source: SourceFleet, Message: *env}, nil
			} else if cockpit.IsClientError(err) && !o.bestEffort {
				return GetResult{FleetErr: err}, err
			} else if err != nil {
				fleetErr = err
			}
		} else if errors.Is(rErr, store.ErrAmbiguousPrefix) || (cockpit.IsClientError(rErr) && !o.bestEffort) {
			return GetResult{FleetErr: rErr}, rErr
		} else if !errors.Is(rErr, store.ErrNotFound) {
			fleetErr = rErr
		}
	}
	if msgStore == nil {
		return GetResult{FleetErr: fleetErr}, ErrStoreUnavailable
	}
	m, err := msgStore.Get(ctx, msgID)
	if err != nil {
		return GetResult{FleetErr: fleetErr}, err
	}
	return GetResult{Source: SourceLocal, FleetErr: fleetErr, Message: cockpitapi.BusEnvelope{
		ID:          m.ID,
		FromProject: m.FromProject,
		ToProject:   m.ToProject,
		FromSession: m.FromSession,
		MachineID:   m.MachineID,
		Kind:        m.Kind,
		Subject:     m.Subject,
		Body:        m.Body,
		CreatedAt:   m.CreatedAt,
		ReadAt:      m.ReadAt,
		Status:      m.Status,
		ToAgent:     m.ToAgent,
		FromAgent:   m.FromAgent,
		ClaimedBy:   m.ClaimedBy,
		ClaimedAt:   m.ClaimedAt,
		LeaseUntil:  m.LeaseUntil,
		CompletedAt: m.CompletedAt,
		Attempts:    m.Attempts,
		LastError:   m.LastError,
	}}, nil
}

func orDefault(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}

// FormatText renders the message in the form shared by the MCP bus_manage get
// action and the CLI. A Cockpit message with no kind or status shows the
// defaults the bus assumes (note, unread); a local row is shown as stored.
func (r GetResult) FormatText() string {
	m := r.Message
	kind, status := m.Kind, m.Status
	if r.Source == SourceFleet {
		kind, status = orDefault(m.Kind, "note"), orDefault(m.Status, "unread")
	}
	var sb strings.Builder
	// Every header is one line, so none can start a line of its own; only the body spans lines.
	fmt.Fprintf(&sb, "Message %s [%s/%s] from:%s -> %s (%s)\nSubject: %s",
		redact.OneLine(m.ID), redact.OneLine(kind), redact.OneLine(status), redact.OneLine(orDefault(m.FromProject, "?")),
		redact.OneLine(m.ToProject), redact.OneLine(m.CreatedAt), redact.OneLine(m.Subject))
	if strings.TrimSpace(m.ReadAt) != "" {
		fmt.Fprintf(&sb, "\nRead-At: %s", redact.OneLine(m.ReadAt))
	}
	// The claim, lease and completion fields --json and the web view show, each
	// only when the message carries it.
	for _, f := range []struct{ label, val string }{
		{"From-Agent", m.FromAgent}, {"To-Agent", m.ToAgent},
		{"Claimed-By", m.ClaimedBy}, {"Claimed-At", m.ClaimedAt}, {"Lease-Until", m.LeaseUntil},
		{"Completed-At", m.CompletedAt},
	} {
		if strings.TrimSpace(f.val) != "" {
			fmt.Fprintf(&sb, "\n%s: %s", f.label, redact.OneLine(f.val))
		}
	}
	if m.Attempts > 0 {
		fmt.Fprintf(&sb, "\nAttempts: %d", m.Attempts)
	}
	if strings.TrimSpace(m.LastError) != "" {
		fmt.Fprintf(&sb, "\nLast-Error: %s", redact.OneLine(m.LastError))
	}
	fmt.Fprintf(&sb, "\n\n%s", m.Body)
	return sb.String()
}
