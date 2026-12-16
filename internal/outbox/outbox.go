// Package outbox is the shared handler behind `opskit outbox`: it lists the rows
// the Cockpit refused for good and the rows still waiting to be sent (bus
// messages and memory entries, the two local queues that feed it) and requeues
// refused ones. One implementation, one verb, both queues. No MCP tool lists the
// outbox, so there is no second front end to share it with.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// Queue names a row's queue.
const (
	QueueMessage = "message"
	QueueMemory  = "memory"
)

// Row is one refused row. Status is the HTTP status, 0 when the kit itself would
// not send the row (a contract limit, an entry from another machine).
type Row struct {
	Queue     string `json:"queue"`
	ID        string `json:"id"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Reason    string `json:"reason"`
	RefusedAt string `json:"refused_at"`
}

// ListResult is the refused rows, newest first, and the true total (Rows may be
// capped by the limit).
type ListResult struct {
	Rows  []Row `json:"refused"`
	Total int   `json:"total"`
}

// List returns the refused rows of both queues. Either store may be nil.
func List(ctx context.Context, msgs *store.MessageStore, mem *store.MemoryStore, limit int) (ListResult, error) {
	var out ListResult
	if msgs != nil {
		rows, total, err := msgs.Refused(ctx, limit)
		if err != nil {
			return ListResult{}, fmt.Errorf("list refused messages: %w", err)
		}
		out.Total += total
		for _, r := range rows {
			out.Rows = append(out.Rows, Row{Queue: QueueMessage, ID: r.ID, Title: r.Subject, Status: r.Status, Reason: r.Reason, RefusedAt: r.RefusedAt})
		}
	}
	if mem != nil {
		rows, total, err := mem.RefusedEntries(ctx, limit)
		if err != nil {
			return ListResult{}, fmt.Errorf("list refused memory entries: %w", err)
		}
		out.Total += total
		for _, r := range rows {
			out.Rows = append(out.Rows, Row{Queue: QueueMemory, ID: r.ID, Title: r.Title, Status: r.Status, Reason: r.Reason, RefusedAt: r.RefusedAt})
		}
	}
	// Newest refusal first across both queues, then by queue and id.
	for i := 1; i < len(out.Rows); i++ {
		for j := i; j > 0 && less(out.Rows[j], out.Rows[j-1]); j-- {
			out.Rows[j], out.Rows[j-1] = out.Rows[j-1], out.Rows[j]
		}
	}
	if limit > 0 && len(out.Rows) > limit {
		out.Rows = out.Rows[:limit]
	}
	return out, nil
}

// PendingRow is one row waiting to be sent to the Cockpit.
type PendingRow struct {
	Queue     string `json:"queue"`
	ID        string `json:"id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
}

// PendingResult is the rows waiting to be sent, oldest first, and the true total
// (Rows may be capped by the limit). Total is the number `opskit doctor` reports
// as waiting.
type PendingResult struct {
	Rows  []PendingRow `json:"pending"`
	Total int          `json:"total"`
}

// Pending returns the rows of both queues that are not yet synced and not
// refused. Either store may be nil.
func Pending(ctx context.Context, msgs *store.MessageStore, mem *store.MemoryStore, limit int) (PendingResult, error) {
	out := PendingResult{Rows: []PendingRow{}}
	if msgs != nil {
		rows, total, err := msgs.Pending(ctx, limit)
		if err != nil {
			return PendingResult{}, fmt.Errorf("list pending messages: %w", err)
		}
		out.Total += total
		for _, r := range rows {
			out.Rows = append(out.Rows, PendingRow{Queue: QueueMessage, ID: r.ID, Title: r.Subject, CreatedAt: r.CreatedAt})
		}
	}
	if mem != nil {
		rows, total, err := mem.PendingEntries(ctx, limit)
		if err != nil {
			return PendingResult{}, fmt.Errorf("list pending memory entries: %w", err)
		}
		out.Total += total
		for _, r := range rows {
			out.Rows = append(out.Rows, PendingRow{Queue: QueueMemory, ID: r.ID, Title: r.Title, CreatedAt: r.CreatedAt})
		}
	}
	// Oldest first across both queues, then by queue and id.
	sort.SliceStable(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		if a.Queue != b.Queue {
			return a.Queue < b.Queue
		}
		return a.ID < b.ID
	})
	if limit > 0 && len(out.Rows) > limit {
		out.Rows = out.Rows[:limit]
	}
	return out, nil
}

// FormatText renders the rows one line each, every free-text field through
// redact.OneLine.
func (r PendingResult) FormatText() string {
	if r.Total == 0 {
		return "Nothing is waiting to be sent to the Cockpit."
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d row(s) waiting to be sent to the Cockpit (oldest first):\n", r.Total)
	for _, row := range r.Rows {
		fmt.Fprintf(&sb, "- %s %s [%s] %s\n", row.Queue, redact.OneLine(row.ID), redact.OneLine(row.CreatedAt), redact.OneLine(row.Title))
	}
	if r.Total > len(r.Rows) {
		fmt.Fprintf(&sb, "... %d more (raise --limit)\n", r.Total-len(r.Rows))
	}
	sb.WriteString("The daemon sends them on its delivery passes; `opskit doctor` (cockpit.delivery) says whether delivery is running.")
	return sb.String()
}

func less(a, b Row) bool {
	if a.RefusedAt != b.RefusedAt {
		return a.RefusedAt > b.RefusedAt
	}
	if a.Queue != b.Queue {
		return a.Queue < b.Queue
	}
	return a.ID < b.ID
}

// FormatText renders the rows one line each, every free-text field through
// redact.OneLine (a subject, title or server reason can carry anything).
func (r ListResult) FormatText() string {
	if r.Total == 0 {
		return "No rows were refused by the Cockpit."
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d row(s) refused by the Cockpit (kept locally, not retried):\n", r.Total)
	for _, row := range r.Rows {
		status := "local"
		if row.Status != 0 {
			status = fmt.Sprintf("HTTP %d", row.Status)
		}
		fmt.Fprintf(&sb, "- %s %s [%s] %s: %s\n", row.Queue, redact.OneLine(row.ID), status, redact.OneLine(row.Title), redact.OneLine(row.Reason))
	}
	if r.Total > len(r.Rows) {
		fmt.Fprintf(&sb, "... %d more (raise --limit)\n", r.Total-len(r.Rows))
	}
	sb.WriteString("`opskit outbox requeue <id>...` (or --all) sends them again; that helps only when the cause was on this machine.")
	return sb.String()
}

// requeueListCap bounds the rows Requeue names; the counts are always complete.
const requeueListCap = 100

// RequeueResult is what Requeue did. The counts are what the stores report and
// are always complete; Requeued names the rows (for --all, at most
// requeueListCap of them, and ListCapped says it was cut).
type RequeueResult struct {
	Requeued   []Row    `json:"requeued"`
	Total      int      `json:"requeued_total"`
	Messages   int      `json:"requeued_messages"`
	Memory     int      `json:"requeued_memory"`
	ListCapped bool     `json:"requeued_list_capped,omitempty"`
	NotFound   []string `json:"not_found,omitempty"`
}

// Requeue returns refused rows to their queues by exact id, or every refused row
// with all. An id is looked up in both queues and requeued in each that has it
// refused; an id that is in neither is reported in NotFound.
func Requeue(ctx context.Context, msgs *store.MessageStore, mem *store.MemoryStore, ids []string, all bool) (RequeueResult, error) {
	var out RequeueResult
	if all {
		list, err := List(ctx, msgs, mem, requeueListCap)
		if err != nil {
			return out, err
		}
		if msgs != nil {
			n, err := msgs.RequeueRefused(ctx)
			if err != nil {
				return out, err
			}
			out.Messages = int(n)
		}
		if mem != nil {
			n, err := mem.RequeueRefusedEntries(ctx)
			if err != nil {
				return out, err
			}
			out.Memory = int(n)
		}
		out.Requeued = list.Rows
		out.Total = out.Messages + out.Memory
		out.ListCapped = out.Total > len(out.Requeued)
		return out, nil
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		done := false
		if msgs != nil {
			err := msgs.Requeue(ctx, id)
			if err == nil {
				out.Requeued = append(out.Requeued, Row{Queue: QueueMessage, ID: id})
				out.Messages++
				done = true
			} else if !errors.Is(err, store.ErrNotFound) {
				return out, err
			}
		}
		if mem != nil {
			err := mem.RequeueEntry(ctx, id)
			if err == nil {
				out.Requeued = append(out.Requeued, Row{Queue: QueueMemory, ID: id})
				out.Memory++
				done = true
			} else if !errors.Is(err, store.ErrNotFound) {
				return out, err
			}
		}
		if !done {
			out.NotFound = append(out.NotFound, id)
		}
	}
	out.Total = out.Messages + out.Memory
	return out, nil
}

// FormatText renders the result.
func (r RequeueResult) FormatText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Requeued %d row(s) (%d message(s), %d memory entr(ies)); they are sent on the daemon's next delivery pass.", r.Total, r.Messages, r.Memory)
	for _, row := range r.Requeued {
		fmt.Fprintf(&sb, "\n- %s %s", row.Queue, redact.OneLine(row.ID))
	}
	if r.ListCapped {
		fmt.Fprintf(&sb, "\n... %d more not listed", r.Total-len(r.Requeued))
	}
	for _, id := range r.NotFound {
		fmt.Fprintf(&sb, "\nNo refused row has id %s.", redact.OneLine(id))
	}
	return sb.String()
}
