package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

const (
	maxStreamBackoff = 30 * time.Second

	// streamLivenessWindow is how long the stream may stay silent before the
	// daemon drops it and reconnects: the stream is live only if some event,
	// ping included, arrived within twice the server's ping interval
	// (ADR-0007 Decision 5.2).
	streamLivenessWindow = 2 * cockpitapi.StreamPingInterval

	// streamStateWriteMin bounds how often an event rewrites stream-state.json.
	streamStateWriteMin = 5 * time.Second
)

// streamWake is what an event asks of the daemon. An event is a wake only: its
// data is never read, so a forged or replayed event can at worst cause one extra pull.
type streamWake int

const (
	streamWakeNone       streamWake = iota // keep-alive, another consumer's type, or unknown
	streamWakeTick                         // run the tick that calls relay/claim
	streamWakeFleetIndex                   // refetch the fleet index, ignoring its sweep interval
	streamWakeApprovals                    // pull the decided phone-approval requests at once
)

// classifyStreamEvent maps an SSE event type to the daemon's reaction. The
// daemon acts only on its own types, relay, fleet-index and approvals (ADR-0007
// Decision 5.2; approvals, ADR-0008, carries a request id only and wakes a pull). Every other event is ignored: the legacy server's session_pause,
// session_resume, hum and memory, an event with no type, ping, and the types
// that belong to other consumers. A daemon that is connected to a legacy server
// therefore uses the stream as liveness only, and its poll timer does the work.
func classifyStreamEvent(eventType string) streamWake {
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case cockpitapi.StreamEventRelay:
		return streamWakeTick
	case cockpitapi.StreamEventFleetIndex:
		return streamWakeFleetIndex
	case cockpitapi.StreamEventApprovals:
		return streamWakeApprovals
	}
	return streamWakeNone
}

func (d *Daemon) handleStreamEvent(eventType string) {
	switch classifyStreamEvent(eventType) {
	case streamWakeTick:
		d.signalWake()
	case streamWakeFleetIndex:
		d.signalFleetIndex()
	case streamWakeApprovals:
		d.signalApprovals()
	}
}

// streamWatch drops a connection that stays silent. Its one goroutine belongs
// to the connection: end stops it and waits for it, so nothing outlives the
// connection handler, which the stream loop's owner (Daemon.Run) waits for.
type streamWatch struct {
	cancel context.CancelFunc
	kick   chan struct{}
	stop   chan struct{}
	wg     sync.WaitGroup

	mu    sync.Mutex
	body  io.Closer
	fired bool
}

func startStreamWatch(ctx context.Context, window time.Duration, cancel context.CancelFunc) *streamWatch {
	w := &streamWatch{cancel: cancel, kick: make(chan struct{}, 1), stop: make(chan struct{})}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		timer := time.NewTimer(window)
		defer timer.Stop()
		for {
			select {
			case <-w.kick:
				timer.Reset(window)
			case <-timer.C:
				w.fire()
				return
			case <-w.stop:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return w
}

func (w *streamWatch) fire() {
	w.mu.Lock()
	w.fired = true
	body := w.body
	w.mu.Unlock()
	w.cancel()
	if body != nil {
		_ = body.Close()
	}
}

// attach registers the response body, closed if the watch fires: a body that
// does not observe context cancellation would otherwise keep Read blocked.
func (w *streamWatch) attach(body io.Closer) {
	w.mu.Lock()
	w.body = body
	fired := w.fired
	w.mu.Unlock()
	if fired {
		_ = body.Close()
	}
}

func (w *streamWatch) alive() {
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// end stops the watch, waits for its goroutine, and reports whether it fired.
func (w *streamWatch) end() (timedOut bool) {
	close(w.stop)
	w.wg.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fired
}

// streamRecorder keeps stream-state.json, which doctor reads: the closed
// outcome, the credential kind and timestamps, never a URL query, token or
// event data.
type streamRecorder struct {
	d         *Daemon
	url       string
	st        cockpit.StreamState
	lastWrite time.Time
	warned    bool
}

func (r *streamRecorder) write(force bool) {
	if r.d.dataDir == "" {
		return
	}
	now := r.d.now().UTC()
	if !force && !r.lastWrite.IsZero() && now.Sub(r.lastWrite) < streamStateWriteMin {
		return
	}
	r.st.UpdatedAt, r.lastWrite = now, now
	if err := cockpit.WriteStreamState(r.d.dataDir, r.st); err != nil && !r.warned {
		r.warned = true
		r.d.logf("warn: record wake stream state: %v", err)
	}
}

// attempt records the credential about to be tried, so the state names the
// credential in use even if the stream never connects.
func (r *streamRecorder) attempt(credential string) {
	if r.st.Outcome != "" && r.st.Credential == credential {
		return
	}
	if r.st.Outcome == "" {
		r.st.Outcome = cockpit.StreamConnecting
	}
	r.st.ServerURL, r.st.Credential = r.url, credential
	r.write(true)
}

func (r *streamRecorder) connected() {
	now := r.d.now().UTC()
	r.st.ServerURL, r.st.Outcome, r.st.ConnectedAt, r.st.LastSeenAt = r.url, cockpit.StreamConnected, now, time.Time{}
	r.write(true)
}

// seen records a line of any kind, a comment keep-alive included, from the server.
func (r *streamRecorder) seen() {
	if r.st.Outcome != cockpit.StreamConnected {
		return
	}
	r.st.LastSeenAt = r.d.now().UTC()
	r.write(false)
}

func (r *streamRecorder) ended(outcome string) {
	r.st.ServerURL, r.st.Outcome, r.st.ConnectedAt = r.url, outcome, time.Time{}
	r.write(true)
}

// streamErr renders err for the log without the request URL's query or userinfo,
// which a *url.Error would carry.
func streamErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + " " + cockpit.SanitizeStreamURL(ue.URL) + ": " + ue.Err.Error()
	}
	return err.Error()
}

func (d *Daemon) logNotice(auth cockpit.StreamAuth) {
	if n := auth.Notice(); n != "" {
		d.logf("%s", n)
	}
}

func (d *Daemon) runStreamLoop(ctx context.Context) {
	if d.cockpit == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := d.cockpit.Config()
	streamURL, err := cockpit.StreamURL(cfg)
	if err != nil {
		d.logf("info: SSE wake stream disabled (invalid stream url): %s", streamErr(err))
		return
	}
	if streamURL == "" {
		d.logf("info: SSE wake stream disabled (no cockpit_url, api_url or stream_url configured); using polling")
		return
	}
	if cfg.TestMode && !cockpit.IsLoopbackURL(streamURL) {
		d.logf("warn: SSE wake stream disabled in test mode for non-loopback URL")
		return
	}

	auth := cockpit.NewStreamAuth(d.cockpit)
	_, _, probeErr := auth.Current(ctx)
	d.logNotice(auth)
	if probeErr != nil && !auth.Configured() {
		d.logf("info: SSE wake stream disabled (no machine token configured: %s); using polling", cockpit.MachineTokenSetting)
		return
	}

	sseClient := d.cockpit.StreamHTTPClient()
	rec := &streamRecorder{d: d, url: streamURL}

	var lastEventID string
	backoff := time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		kind, tok, credErr := auth.Current(ctx)
		d.logNotice(auth)
		if credErr != nil {
			d.logf("warn: SSE wake stream waiting for a credential (%v); retrying in %s", credErr, backoff)
			if !sleepWithContext(ctx, backoff) {
				return
			}
			backoff = nextStreamBackoff(backoff)
			continue
		}
		rec.attempt(kind)

		connCtx, cancel := context.WithCancel(ctx)
		req, reqErr := cockpit.NewStreamRequest(connCtx, streamURL, tok, lastEventID)
		if reqErr != nil {
			cancel()
			d.logf("warn: SSE wake stream request error: %s", streamErr(reqErr))
			return
		}

		attemptStart := time.Now()
		watch := startStreamWatch(connCtx, streamLivenessWindow, cancel)
		resp, doErr := sseClient.Do(req)
		if doErr != nil {
			timedOut := watch.end()
			cancel()
			if ctx.Err() != nil {
				return
			}
			if timedOut {
				d.logf("warn: SSE wake stream: no response within %s; reconnecting", streamLivenessWindow)
			} else {
				d.logf("warn: SSE wake stream connect failed: %s", streamErr(doErr))
			}
			rec.ended(cockpit.StreamUnreachable)
			if !sleepWithContext(ctx, backoff) {
				return
			}
			backoff = nextStreamBackoff(backoff)
			continue
		}

		if code := resp.StatusCode; code < 200 || code >= 300 {
			_ = resp.Body.Close()
			watch.end()
			cancel()
			switch {
			case code == http.StatusUnauthorized || code == http.StatusForbidden:
				if auth.Rejected(ctx, code) == cockpit.StreamAuthRetry {
					continue
				}
				d.logf("info: SSE wake stream returned HTTP %d; disabling SSE stream and falling back to polling", code)
				rec.st.Refusal = cockpit.CredentialRefusal{Status: code}
				rec.ended(cockpit.StreamRefusedAuth)
				return
			case code == http.StatusNotFound || (code >= 300 && code < 400):
				d.logf("info: SSE wake stream returned HTTP %d (redirects are not followed); disabling SSE stream and falling back to polling", code)
				rec.ended(cockpit.StreamNotServed)
				return
			}
			d.logf("warn: SSE wake stream returned HTTP %d; retrying", code)
			rec.ended(cockpit.StreamUnreachable)
			if !sleepWithContext(ctx, backoff) {
				return
			}
			backoff = nextStreamBackoff(backoff)
			continue
		}

		auth.Accepted()
		watch.attach(resp.Body)
		rec.connected()
		scanErr := cockpit.ParseSSEStream(connCtx, resp.Body, &lastEventID, func() {
			watch.alive()
			rec.seen()
		}, func(ev cockpit.SSEEvent) { d.handleStreamEvent(ev.Type) })
		_ = resp.Body.Close()
		timedOut := watch.end()
		cancel()

		if ctx.Err() != nil {
			return
		}
		if timedOut {
			d.logf("warn: SSE wake stream: no event within %s; reconnecting", streamLivenessWindow)
		} else if scanErr != nil {
			d.logf("warn: SSE wake stream disconnected: %v", scanErr)
		}
		rec.ended(cockpit.StreamUnreachable)
		// Only a connection that stayed up for the liveness window starts the backoff
		// over. One that ends sooner, for any reason (a reset, an oversized line, a
		// close), continues the sequence, however much it sent.
		if time.Since(attemptStart) >= streamLivenessWindow {
			backoff = time.Second
		}
		if !sleepWithContext(ctx, backoff) {
			return
		}
		backoff = nextStreamBackoff(backoff)
	}
}

func nextStreamBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return time.Second
	}
	next := cur * 2
	if next > maxStreamBackoff {
		return maxStreamBackoff
	}
	return next
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
