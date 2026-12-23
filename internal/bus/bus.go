// Package bus implements shared Bus v2 messaging operations (local outbox +
// Cockpit fleet relay) used consistently by both MCP tools and `opskit bus` CLI.
package bus

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/store"
)

// SendInput configures a Bus v2 send operation across local storage and Cockpit.
type SendInput struct {
	FromProject string
	ToProject   string
	FromSession string
	MachineID   string
	Kind        string
	Subject     string
	Body        string
	ToAgent     string
	FromAgent   string
}

// SendResult describes the persisted message and Cockpit fleet delivery outcome.
type SendResult struct {
	Message  store.Message `json:"message"`
	Synced   bool          `json:"synced"`
	Delivery string        `json:"delivery"`
	FleetErr error         `json:"-"`
}

// DeliverySummary returns a concise delivery status string matching MCP output.
func (r SendResult) DeliverySummary() string {
	if r.Synced {
		return "FLEET-OK"
	}
	if r.FleetErr != nil {
		return fmt.Sprintf("LOCAL-ONLY (fleet send failed: %v)", r.FleetErr)
	}
	return "LOCAL-ONLY"
}

// FormatText formats a single-line human summary for CLI and MCP responses.
func (r SendResult) FormatText() string {
	return fmt.Sprintf("Sent message %s to %s [%s]: %s (%s)",
		r.Message.ID, r.Message.ToProject, r.Message.Kind, r.Message.Subject, r.DeliverySummary())
}

// Send validates Bus v2 envelope identity and target fields fail-closed, writes to
// local messages.db first, and best-effort pushes to Cockpit when configured.
func Send(ctx context.Context, msgStore *store.MessageStore, client *cockpit.Client, in SendInput) (SendResult, error) {
	if msgStore == nil {
		return SendResult{}, fmt.Errorf("messages store unavailable")
	}
	fromProj := strings.TrimSpace(in.FromProject)
	if fromProj == "" || !repos.IsSafeSlug(fromProj) || formats.SafeID(fromProj) != nil {
		return SendResult{}, fmt.Errorf("invalid or missing from_project %q: run inside a git repo or specify explicit from_project", fromProj)
	}
	toProj := strings.TrimSpace(in.ToProject)
	if !repos.IsSafeSlug(toProj) {
		return SendResult{}, fmt.Errorf("invalid to_project %q: unsafe slug", in.ToProject)
	}
	if err := formats.SafeID(toProj); err != nil {
		return SendResult{}, fmt.Errorf("invalid to_project: %w", err)
	}
	if strings.TrimSpace(in.Subject) == "" {
		return SendResult{}, fmt.Errorf("subject is required")
	}
	toAgent := strings.TrimSpace(in.ToAgent)
	if toAgent != "" {
		if err := formats.SafeID(toAgent); err != nil {
			return SendResult{}, fmt.Errorf("invalid to_agent: %w", err)
		}
	}
	fromAgent := strings.TrimSpace(in.FromAgent)
	if fromAgent != "" {
		if err := formats.SafeID(fromAgent); err != nil {
			return SendResult{}, fmt.Errorf("invalid from_agent: %w", err)
		}
	}

	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = "note"
	}

	// One limit for every message, with or without a Cockpit: a message the fleet
	// would refuse is refused here, at send time, rather than stored locally and
	// left in the outbox as a row that can never be delivered. A bus message is a
	// coordination note, not a file transfer.
	machineID := strings.TrimSpace(in.MachineID)
	if own := client.MachineID(); own != "" {
		machineID = own
	}
	candidate := store.Message{
		FromProject: fromProj,
		ToProject:   toProj,
		FromSession: strings.TrimSpace(in.FromSession),
		MachineID:   machineID,
		Kind:        kind,
		Subject:     in.Subject,
		Body:        in.Body,
		ToAgent:     toAgent,
		FromAgent:   fromAgent,
	}
	if err := cockpit.CheckBusEnvelope(client.BusEnvelopeOf(candidate)); err != nil {
		return SendResult{}, fmt.Errorf("message not sent: %w", err)
	}

	msg, err := msgStore.Send(ctx, candidate)
	if err != nil {
		return SendResult{}, err
	}

	res := SendResult{
		Message:  msg,
		Delivery: "LOCAL-ONLY",
	}
	if client != nil && client.Configured() {
		err := client.SendBusMessages(ctx, []cockpitapi.BusEnvelope{client.BusEnvelopeOf(msg)})
		if err == nil {
			_ = msgStore.MarkSynced(ctx, msg.ID, "")
			res.Synced = true
			res.Delivery = "FLEET-OK"
		} else {
			res.FleetErr = err
			res.Delivery = fmt.Sprintf("LOCAL-ONLY (fleet send failed: %v)", err)
		}
	}
	return res, nil
}

// InboxFilter scopes read-only Bus v2 inbox queries.
type InboxFilter struct {
	Project     string
	IncludeRead bool
	Status      string
	Agent       string
	Limit       int
	// Cursor, when set, continues a previous page: it is the NextCursor of an
	// earlier InboxResult. A continuation lists only the Cockpit's older
	// messages (the local outbox was merged into the first page) and does not
	// redeliver the outbox.
	Cursor string
	// DataDir is where the cached Cockpit handshake lives; Inbox reads it, and
	// never the network, to refuse a Cursor a Cockpit cannot serve. It is read
	// only when Cursor is set.
	DataDir string
}

// InboxResult holds merged local outbox + Cockpit inbox headers without mutating read/claim state.
type InboxResult struct {
	Project string                `json:"project,omitempty"`
	Headers []store.MessageHeader `json:"messages"`
	// NextCursor is the Cockpit's cursor for the next (older) page. It is empty
	// when the Cockpit has no further page, did not answer, or when this page
	// had to drop any row to honour Limit (the continuation lists only the
	// Cockpit, so a dropped row would never be shown; raise Limit).
	NextCursor   string          `json:"next_cursor,omitempty"`
	LocalOnly    map[string]bool `json:"-"`
	FleetErr     string          `json:"fleet_error,omitempty"`
	RedeliverErr string          `json:"redeliver_error,omitempty"`
}

// inboxFleetWindow is how long each Cockpit step of Inbox may take: the outbox
// redelivery, and the list. Each step's window starts when that step starts, so
// local work before it (the handshake gate, the local read) does not use up
// the time the Cockpit call needs.
const inboxFleetWindow = 2 * time.Second

// Inbox merges local messages.db headers with live Cockpit messages, each
// Cockpit step under its own inboxFleetWindow.
func Inbox(ctx context.Context, msgStore *store.MessageStore, client *cockpit.Client, filter InboxFilter) (InboxResult, error) {
	if msgStore == nil {
		return InboxResult{}, fmt.Errorf("messages store unavailable")
	}
	project := strings.TrimSpace(filter.Project)
	if project != "" {
		if !repos.IsSafeSlug(project) || formats.SafeID(project) != nil {
			return InboxResult{}, fmt.Errorf("invalid project %q", filter.Project)
		}
	}
	agent := strings.TrimSpace(filter.Agent)
	if agent != "" {
		if err := formats.SafeID(agent); err != nil {
			return InboxResult{}, fmt.Errorf("invalid agent %q: %w", filter.Agent, err)
		}
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}

	cursor := strings.TrimSpace(filter.Cursor)
	paging := cursor != ""
	var gate *cockpit.Gate
	if paging {
		// Older pages exist only on a Cockpit that pages the bus: there is
		// nothing local to fall back to.
		var gerr error
		if gate, gerr = cockpit.NewGate(ctx, client, filter.DataDir, cockpitapi.CapabilityBus, false); gerr != nil {
			return InboxResult{}, gerr
		}
	}

	var redeliverErr string
	if client != nil && client.Configured() && !paging {
		// The budget bounds each Cockpit call of the redelivery; its local
		// queries and marks run on ctx.
		if _, rerr := client.RedeliverLocalOutbox(ctx, msgStore, inboxFleetWindow); rerr != nil {
			redeliverErr = rerr.Error()
		}
	}

	reqStatus := strings.TrimSpace(filter.Status)
	var localHeaders []store.MessageHeader
	if !paging {
		var err error
		localHeaders, err = msgStore.Inbox(ctx, store.InboxFilter{
			Project:     project,
			IncludeRead: filter.IncludeRead,
			Status:      reqStatus,
			Agent:       agent,
			Limit:       limit,
		})
		if err != nil {
			return InboxResult{}, err
		}
	}

	merged := make(map[string]store.MessageHeader, len(localHeaders))
	localOnly := make(map[string]bool)
	for _, h := range localHeaders {
		merged[h.ID] = h
		if h.SyncedAt == "" && h.RefusedAt == "" {
			localOnly[h.ID] = true
		}
	}

	var fleetErr string
	fleetComplete := false
	seenOnFleet := map[string]bool{}
	cockpitAgentFiltered := false
	var nextCursor string
	if client != nil && client.Configured() {
		listParams := cockpitapi.BusListParams{
			Project:     project,
			IncludeRead: filter.IncludeRead,
			Status:      reqStatus,
			Limit:       limit,
		}
		// Cockpit's status=unread|open parameter bypasses its read_at IS NULL default;
		// omit status on the wire when !IncludeRead and apply read_at + status filtering after merge.
		// A continuation keeps the caller's limit: a larger fetch would hide rows
		// behind the cursor it returns.
		if !filter.IncludeRead && (reqStatus == "unread" || reqStatus == "open") {
			listParams.Status = ""
			if !paging && listParams.Limit < 100 {
				listParams.Limit = 100
			}
		}
		// Preserve unaddressed broadcasts (to_agent IS NULL) when filtering by agent inside a project.
		if agent != "" {
			if project == "" {
				listParams.Agent = agent
				cockpitAgentFiltered = true
			} else if !paging && listParams.Limit < 100 {
				listParams.Limit = 100
			}
		}
		listCtx, listCancel := context.WithTimeout(ctx, inboxFleetWindow)
		page, ferr := client.ListBusMessagesPage(listCtx, listParams, cursor)
		listCancel()
		fEnvs := page.Messages
		if ferr != nil && paging {
			// A continuation cannot degrade to local rows, so the failure is the result.
			// Interpret reads a route error (item "") without a network call.
			return InboxResult{}, gate.Interpret(ctx, ferr, "")
		}
		if ferr != nil {
			fleetErr = ferr.Error()
		} else {
			nextCursor = page.NextCursor
			// The fleet list is complete only when the server has no further page: a
			// server may cut a page by size and return fewer rows than the limit
			// together with a next_cursor, and a synced local row missing from such
			// a page is not gone from the fleet. A reply that fills the limit is not
			// known to be complete either (a server that does not page sets no cursor).
			fleetComplete = page.NextCursor == "" && (listParams.Limit <= 0 || len(fEnvs) < listParams.Limit)
			for _, e := range fEnvs {
				seenOnFleet[e.ID] = true
				if agent != "" && e.ToAgent != "" && e.ToAgent != agent {
					continue
				}
				delete(localOnly, e.ID)
				kind := strings.TrimSpace(e.Kind)
				if kind == "" {
					kind = "note"
				}
				status := strings.TrimSpace(e.Status)
				if status == "" {
					status = "unread"
				}
				merged[e.ID] = store.MessageHeader{
					ID:          e.ID,
					FromProject: e.FromProject,
					ToProject:   e.ToProject,
					MachineID:   e.MachineID,
					Kind:        kind,
					Subject:     e.Subject,
					CreatedAt:   e.CreatedAt,
					ReadAt:      e.ReadAt,
					SyncedAt:    "fleet",
					Status:      status,
					ToAgent:     e.ToAgent,
					FromAgent:   e.FromAgent,
					ClaimedBy:   e.ClaimedBy,
					LeaseUntil:  e.LeaseUntil,
					Attempts:    e.Attempts,
					Poison:      e.Attempts >= store.PoisonAttemptThreshold,
				}
			}
		}
	}

	rows := make([]store.MessageHeader, 0, len(merged))
	for _, h := range merged {
		// When Cockpit returned a non-truncated unread view (!IncludeRead), exclude
		// already-synced local rows omitted by Cockpit (marked read/closed remotely),
		// while preserving unsynced local-only rows (SyncedAt == "") for offline safety.
		if fleetComplete && !filter.IncludeRead && h.SyncedAt != "" && !seenOnFleet[h.ID] && !(cockpitAgentFiltered && h.ToAgent == "") {
			delete(localOnly, h.ID)
			continue
		}
		if !inboxHeaderMatches(h, reqStatus, filter.IncludeRead) {
			delete(localOnly, h.ID)
			continue
		}
		rows = append(rows, h)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].CreatedAt != rows[j].CreatedAt {
			return rows[i].CreatedAt > rows[j].CreatedAt
		}
		return rows[i].ID < rows[j].ID
	})
	if len(rows) > limit {
		for _, dropped := range rows[limit:] {
			delete(localOnly, dropped.ID)
		}
		// A continuation lists only the Cockpit, so any row this page drops (a
		// Cockpit row or a local outbox row) would never be shown.
		nextCursor = ""
		rows = rows[:limit]
	}

	return InboxResult{
		Project:      project,
		Headers:      rows,
		NextCursor:   nextCursor,
		LocalOnly:    localOnly,
		FleetErr:     fleetErr,
		RedeliverErr: redeliverErr,
	}, nil
}

func inboxHeaderMatches(h store.MessageHeader, reqStatus string, includeRead bool) bool {
	isRead := strings.TrimSpace(h.ReadAt) != ""
	switch reqStatus {
	case "":
		if !includeRead {
			return (h.Status == "unread" || h.Status == "in_progress") && !isRead
		}
		return true
	case "all":
		return true
	case "open":
		if h.Status != "unread" && h.Status != "in_progress" {
			return false
		}
		return includeRead || !isRead
	case "unread":
		if h.Status != "unread" {
			return false
		}
		return includeRead || !isRead
	case "in_progress", "done", "failed":
		return h.Status == reqStatus
	default:
		return false
	}
}

// FormatText renders InboxResult in the concise format shared by MCP and CLI text output.
func (r InboxResult) FormatText() string {
	projLabel := redact.OneLine(r.Project)
	if projLabel == "" {
		projLabel = "all"
	}
	var notes []string
	if r.FleetErr != "" {
		notes = append(notes, fmt.Sprintf("fleet unreachable: %s", redact.OneLine(r.FleetErr)))
	}
	if r.RedeliverErr != "" {
		notes = append(notes, fmt.Sprintf("outbox redeliver failed: %s", redact.OneLine(r.RedeliverErr)))
	}
	fleetNote := ""
	if len(notes) > 0 {
		fleetNote = " (" + strings.Join(notes, "; ") + ")"
	}
	if len(r.Headers) == 0 {
		return fmt.Sprintf("No messages for %s.%s", projLabel, fleetNote)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Messages for %s%s:\n", projLabel, fleetNote)
	for _, h := range r.Headers {
		shortID := redact.OneLine(h.ID)
		if len(shortID) > 8 {
			shortID = shortID[:8]
		}
		var badges []string
		if h.StaleLease {
			badges = append(badges, "STALE")
		}
		if h.Poison {
			badges = append(badges, fmt.Sprintf("attempt %d/%d", h.Attempts, store.PoisonAttemptThreshold))
		}
		if h.RefusedAt != "" {
			// Terminal: the Cockpit refused it for good and it is no longer retried.
			badges = append(badges, "refused: "+redact.Terminal(h.RefusedReason, redact.TerminalOptions{MaxRunes: 120, Ellipsis: true}))
		} else if r.LocalOnly[h.ID] {
			badges = append(badges, "local-only")
		}
		if strings.TrimSpace(h.ReadAt) != "" && h.Status != "done" && h.Status != "failed" {
			badges = append(badges, "read")
		}
		badgeText := ""
		if len(badges) > 0 {
			badgeText = " [" + strings.Join(badges, ", ") + "]"
		}
		fromProj := redact.OneLine(h.FromProject)
		if fromProj == "" {
			fromProj = "?"
		}
		// One row per message: a field cannot carry a newline that starts a forged row.
		fmt.Fprintf(&sb, "- %s (%s) from:%s [%s/%s] %s%s\n",
			shortID, redact.OneLine(h.CreatedAt), fromProj, redact.OneLine(h.Kind), redact.OneLine(h.Status), redact.OneLine(h.Subject), badgeText)
	}
	return strings.TrimRight(sb.String(), "\n")
}
