package daemon

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

// hangGuard is how long a test waits for something it expects before it fails and says the code hung. It is long
// enough that a slow machine never reaches it, so a test fails by it only when the code under test hangs; a test that
// passes never waits for it.
const hangGuard = time.Minute

// deadlineLog is a server that never answers: each request it holds waits until its own context ends and fails with
// that context's error. It records each request's deadline, when it was sent and what ended it, and fails at once a
// request that has no deadline, so a call without a deadline of its own fails the test instead of hanging it. A test
// reads the deadline the code set, not how long the machine took.
type deadlineLog struct {
	mu        sync.Mutex
	deadlines []time.Time
	sent      []time.Time
	reasons   []error
}

// hang holds r as a server that never answers would.
func (l *deadlineLog) hang(r *http.Request) (*http.Response, error) {
	sent := time.Now()
	ctx := r.Context()
	d, ok := ctx.Deadline()
	if !ok {
		l.record(d, sent, errors.New("no deadline"))
		return nil, errors.New("the request carried no deadline")
	}
	<-ctx.Done()
	l.record(d, sent, ctx.Err())
	return nil, ctx.Err()
}

func (l *deadlineLog) record(d, sent time.Time, reason error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.deadlines = append(l.deadlines, d)
	l.sent = append(l.sent, sent)
	l.reasons = append(l.reasons, reason)
}

// count is how many requests were held.
func (l *deadlineLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.deadlines)
}

// wantDeadline fails the test unless a request was held and each one was ended by its deadline, which the code set
// once the call began (before) and before the request went out: timeout after a moment in between.
func (l *deadlineLog) wantDeadline(t *testing.T, what string, before time.Time, timeout time.Duration) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.deadlines) == 0 {
		t.Fatalf("%s: no request was made", what)
	}
	for i, d := range l.deadlines {
		if !errors.Is(l.reasons[i], context.DeadlineExceeded) {
			t.Fatalf("%s: request %d was ended by %v, want its deadline", what, i, l.reasons[i])
		}
		if lo, hi := before.Add(timeout), l.sent[i].Add(timeout); d.Before(lo) || d.After(hi) {
			t.Fatalf("%s: request %d's deadline %v is not %s after the call began (between %v and %v)", what, i, d, timeout, lo, hi)
		}
	}
}
