package cockpit

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Refusal is one row the Cockpit (or the kit's own limits) refused for good.
type Refusal struct {
	ID     string
	Status int // HTTP status; 0 when the kit would not send it
	Reason string
}

// QueueResult is the outcome of one RowQueue.Run.
type QueueResult struct {
	// Synced is the number of rows delivered and stamped synced.
	Synced int
	// Refused are the rows moved to their terminal refused state by this run.
	Refused []Refusal
	// Conflicts are rows the Cockpit already held in a state that wins over the
	// local one (a complete answered 409): stamped synced, reported once.
	Conflicts []string
	// StopClass is why the run stopped before the queue was empty (a Stop*
	// class); "" when it ran to the end or to its budget.
	StopClass string
	// Refusal is what the Cockpit said when StopClass is StopCredential: the
	// status, and the machine id a 403 names. Zero for every other stop.
	Refusal CredentialRefusal
	// RetryAfter is the server's Retry-After (429 or 503) that stopped the run,
	// uncapped; zero otherwise.
	RetryAfter time.Duration
}

// RowQueue is the one delivery loop of the local queues that feed the Cockpit
// (the bus outbox and the memory push). It takes the oldest Batch unsynced rows,
// delivers each, and decides every attempt by ClassifyRow: a delivered row is
// stamped synced; a permanent refusal moves the row to its terminal state and the
// loop goes on, so refused rows never starve newer ones; anything else stops the
// run with no row marked. Rows that leave the queue make room for the next batch;
// a batch that moved no row, an exhausted budget or a stop ends the run.
type RowQueue[T any] struct {
	// Batch is how many of the oldest unsynced rows Fetch returns.
	Batch int
	// Fetch returns up to limit unsynced, unrefused rows, oldest first.
	Fetch func(ctx context.Context, limit int) ([]T, error)
	// ID names a row in errors and results.
	ID func(T) string
	// Deliver sends one row and returns the verdict of the leg that did not
	// deliver (RowDelivered when every leg did) with the error behind it. It
	// reports a complete-leg conflict through the returned conflict flag.
	Deliver func(ctx context.Context, row T) (o RowOutcome, conflict bool, err error)
	// MarkSynced stamps the row delivered; MarkRefused moves it to the refused state.
	MarkSynced  func(ctx context.Context, row T) error
	MarkRefused func(ctx context.Context, row T, o RowOutcome) error
	// Name labels the queue in errors ("outbox", "memory").
	Name string
}

// Run delivers within budget (each Deliver call is cut off at the deadline) and returns the error that stopped it, joined with
// any failure to mark a row.
func (q RowQueue[T]) Run(ctx context.Context, budget time.Duration) (QueueResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var res QueueResult
	deadline := time.Now().Add(budget)
	var errs []error
	for stopped := false; !stopped; {
		rows, err := q.Fetch(ctx, q.Batch)
		if err != nil {
			res.StopClass = StopLocal
			return res, errors.Join(append(errs, err)...)
		}
		if len(rows) == 0 {
			break
		}
		moved := 0
		for _, row := range rows {
			if ctx.Err() != nil {
				errs = append(errs, ctx.Err())
				stopped = true
				break
			}
			if time.Now().After(deadline) {
				stopped = true
				break
			}
			// One call cannot outlast the budget: a route that hangs is a stop
			// ("unreachable") when the budget runs out, not a 20 s wait that holds
			// up every queue behind this one on the same tick.
			dctx, cancel := context.WithDeadline(ctx, deadline)
			o, conflict, derr := q.Deliver(dctx, row)
			cancel()
			switch o.Verdict {
			case RowStop:
				errs = append(errs, fmt.Errorf("send %s %s: %w", q.Name, q.ID(row), derr))
				res.StopClass = StopClass(derr)
				if res.StopClass == StopCredential {
					res.Refusal = RefusalOf(derr)
				}
				res.RetryAfter = o.RetryAfter
				stopped = true
			case RowRefused:
				if err := q.MarkRefused(ctx, row, o); err != nil {
					errs = append(errs, fmt.Errorf("mark %s %s refused: %w", q.Name, q.ID(row), err))
					continue
				}
				res.Refused = append(res.Refused, Refusal{ID: q.ID(row), Status: o.Status, Reason: o.Reason})
				moved++
			default:
				if err := q.MarkSynced(ctx, row); err != nil {
					errs = append(errs, fmt.Errorf("mark %s %s synced: %w", q.Name, q.ID(row), err))
					continue
				}
				if conflict {
					res.Conflicts = append(res.Conflicts, q.ID(row))
				}
				res.Synced++
				moved++
			}
			if stopped {
				break
			}
		}
		if moved == 0 {
			break
		}
	}
	err := errors.Join(errs...)
	if err != nil && res.StopClass == "" {
		res.StopClass = StopLocal
	}
	return res, err
}
