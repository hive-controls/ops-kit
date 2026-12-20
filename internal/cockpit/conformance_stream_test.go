package cockpit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// sseEvent is one event of the wake stream, as the client's own parser
// (cockpit.ParseSSEStream, the only code that reads frames, the daemon's too)
// yields it: Event is the type, ID and HasID the frame's own id: field, Data its
// data, and Cursor the last event id the stream holds after it.
type sseEvent struct {
	Event  string
	Cursor string
	ID     string
	HasID  bool
	Data   string
}

// streamConn is an open wake stream.
type streamConn struct {
	status  int
	header  http.Header
	events  chan sseEvent
	cancel  context.CancelFunc
	body    io.Closer
	done    chan struct{}
	readErr error
}

// isKeepalive is true for the event names a server may send only to show it is
// alive (cockpitapi stream.go).
func isKeepalive(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case cockpitapi.StreamEventPing, cockpitapi.StreamEventHeartbeat, cockpitapi.StreamEventKeepalive:
		return true
	}
	return false
}

// dialStream opens the wake stream as the daemon does: the URL from the client's
// configuration (cockpit.StreamURL), the credential from its stream auth
// (cockpit.NewStreamAuth: the machine token), the request from
// cockpit.NewStreamRequest, the client's own stream HTTP client. token overrides
// the credential when set ("-" sends none).
func (s *suite) dialStream(t *testing.T, c *cockpit.Client, token, lastEventID string) (*streamConn, []byte) {
	return s.dialStreamWith(t, c, token, lastEventID, nil)
}

// dialStreamWith is dialStream with extra request headers (a session cookie).
func (s *suite) dialStreamWith(t *testing.T, c *cockpit.Client, token, lastEventID string, extra map[string]string) (*streamConn, []byte) {
	t.Helper()
	streamURL, err := cockpit.StreamURL(c.Config())
	if err != nil || streamURL == "" {
		t.Fatalf("StreamURL: %q, %v", streamURL, err)
	}
	if err := requireLoopback(streamURL); err != nil {
		t.Fatal(err)
	}
	if token == "" {
		kind, tok, err := cockpit.NewStreamAuth(c).Current(s.ctx(t))
		if err != nil {
			t.Fatalf("the client has no stream credential: %v", err)
		}
		if kind != cockpit.StreamCredentialMachine {
			t.Fatalf("stream credential kind = %q, want %q (Decision 5.3: the machine token)", kind, cockpit.StreamCredentialMachine)
		}
		token = tok
	}
	if token == "-" {
		token = ""
	}
	conn, body, err := openStream(c.StreamHTTPClient(), streamURL, token, lastEventID, extra)
	if err != nil {
		t.Fatalf("connect to the wake stream: %v", err)
	}
	if conn.cancel != nil {
		t.Cleanup(func() { conn.close(t) })
	}
	return conn, body
}

// openStream makes the request cockpit.NewStreamRequest describes and, on 200,
// starts the client's parser on the body. Any other status is returned with its
// body, read whole.
func openStream(hc *http.Client, streamURL, token, lastEventID string, extra map[string]string) (*streamConn, []byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	req, err := cockpit.NewStreamRequest(ctx, streamURL, token, lastEventID)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		cancel()
		return &streamConn{status: resp.StatusCode, header: resp.Header}, raw, nil
	}
	conn := &streamConn{status: resp.StatusCode, header: resp.Header, events: make(chan sseEvent, 512), cancel: cancel, body: resp.Body, done: make(chan struct{})}
	go conn.read(ctx, resp.Body)
	return conn, nil, nil
}

// read runs the client's parser over the body.
func (c *streamConn) read(ctx context.Context, r io.Reader) {
	defer close(c.done)
	defer close(c.events)
	var last string
	c.readErr = cockpit.ParseSSEStream(ctx, r, &last, nil, func(ev cockpit.SSEEvent) {
		c.events <- sseEvent{Event: ev.Type, Cursor: last, ID: ev.ID, HasID: ev.HasID, Data: ev.Data}
	})
}

// close ends the connection and waits for the reader.
func (c *streamConn) close(t *testing.T) {
	if c == nil || c.cancel == nil {
		return
	}
	c.cancel()
	_ = c.body.Close()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Errorf("the stream reader did not stop after the connection was closed")
	}
	c.cancel = nil
}

// next returns the next event that is not a keep-alive, or false at the deadline
// or when the stream ended. Keep-alives are returned to onKeepalive when given.
func (c *streamConn) next(deadline time.Time) (sseEvent, bool) {
	for {
		wait := time.Until(deadline)
		if wait <= 0 {
			return sseEvent{}, false
		}
		select {
		case ev, ok := <-c.events:
			if !ok {
				return sseEvent{}, false
			}
			if isKeepalive(ev.Event) {
				continue
			}
			return ev, true
		case <-time.After(wait):
			return sseEvent{}, false
		}
	}
}

// waitFor reads events until one satisfies match, within d. It returns every
// non-keep-alive event read, the matching one last.
func (c *streamConn) waitFor(t *testing.T, d time.Duration, what string, match func(sseEvent) bool) (sseEvent, []sseEvent) {
	t.Helper()
	deadline := time.Now().Add(d)
	var seen []sseEvent
	for {
		ev, ok := c.next(deadline)
		if !ok {
			t.Fatalf("no %s within %s (read %d other event(s): %v)", what, d, len(seen), eventNames(seen))
		}
		seen = append(seen, ev)
		if match(ev) {
			return ev, seen
		}
	}
}

func eventNames(evs []sseEvent) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.Event + ":" + e.Data
	}
	return out
}

// settle waits until the stream has had a chance to register this subscriber: it
// reads the immediate first ping a server sends, and does not insist on one.
func (c *streamConn) settle() {
	deadline := time.Now().Add(time.Second)
	for {
		wait := time.Until(deadline)
		if wait <= 0 {
			return
		}
		select {
		case ev, ok := <-c.events:
			if !ok {
				return
			}
			if isKeepalive(ev.Event) {
				return
			}
			// A real event first: put nothing back; the cases look only for their own.
		case <-time.After(wait):
			return
		}
	}
}

// eventData reads the data field of a typed wake event as the contract defines
// it: a JSON object with at most the key "id" (cockpitapi.StreamEventData).
func eventData(t *testing.T, ev sseEvent) cockpitapi.StreamEventData {
	t.Helper()
	var d cockpitapi.StreamEventData
	dec := json.NewDecoder(strings.NewReader(ev.Data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		t.Errorf("%s event data %q is not a cockpitapi.StreamEventData ({} or {\"id\": ...}): %v", ev.Event, ev.Data, err)
	}
	return d
}

// typedEvents is every event name a step-3 server may send besides keep-alives.
var typedEvents = map[string]bool{
	cockpitapi.StreamEventRelay:      true,
	cockpitapi.StreamEventFleetIndex: true,
	cockpitapi.StreamEventFleetNodes: true,
	cockpitapi.StreamEventBus:        true,
	cockpitapi.StreamEventRooms:      true,
	cockpitapi.StreamEventApprovals:  true,
}

// wakeOnly checks the wake-only rule on one event (ADR-0007 Decision 5.1): a
// known type, a resource id at most, never content, and the SSE id (the resume
// cursor) is not a resource id.
func wakeOnly(t *testing.T, ev sseEvent, content ...string) {
	t.Helper()
	if !typedEvents[strings.ToLower(strings.TrimSpace(ev.Event))] {
		t.Errorf("event type %q is not one of the typed wake events", ev.Event)
	}
	d := eventData(t, ev)
	for _, c := range content {
		if c != "" && strings.Contains(ev.Data, c) {
			t.Errorf("a %s event carries content (%q): an event is a type and at most an id", ev.Event, clipStr(c))
		}
	}
	if d.ID != "" && ev.ID == d.ID {
		t.Errorf("the SSE id %q is a resource id; it is the stream's resume cursor and never carries one", ev.ID)
	}
}

func (s *suite) streamFamily(t *testing.T) {
	c := s.machineClient()

	s.sub(t, "connects-on-the-machine-token", func(t *testing.T) {
		conn, _ := s.dialStream(t, c, "", "")
		if conn.status != http.StatusOK {
			t.Fatalf("status = %d, want 200", conn.status)
		}
		if ct := conn.header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "text/event-stream") {
			t.Errorf("Content-Type = %q, want text/event-stream", ct)
		}
		// A first ping may arrive at once; it is a keep-alive and carries no wake.
		deadline := time.Now().Add(time.Second)
		select {
		case ev, ok := <-conn.events:
			if ok && !isKeepalive(ev.Event) {
				wakeOnly(t, ev)
			}
		case <-time.After(time.Until(deadline)):
		}
	})

	s.sub(t, "accepts-the-read-and-admin-tiers", func(t *testing.T) {
		// The stream "accepts the machine tier (or read tier)" (Decision 5.3); a higher
		// tier satisfies a lower requirement.
		for name, tok := range map[string]string{"read": s.read, "admin": s.admin} {
			conn, body := s.dialStream(t, c, tok, "")
			if conn.status != http.StatusOK {
				t.Errorf("%s token: status %d, want 200: %s", name, conn.status, clip(body))
			}
			conn.close(t)
		}
	})

	s.sub(t, "refuses-a-missing-or-unknown-credential", func(t *testing.T) {
		garbage := "conf-" + s.run + "-garbage-stream-token-0123456789"
		for name, tok := range map[string]string{"none": "-", "unknown": garbage} {
			conn, body := s.dialStream(t, c, tok, "")
			if conn.status != http.StatusUnauthorized {
				t.Errorf("%s credential: status %d, want 401", name, conn.status)
				continue
			}
			s.errorBody(t, rawResp{Status: conn.status, Header: conn.header, Body: body}, garbage)
		}
		// A token the server refuses with 401 is refreshed once and then the client
		// gives up on the stream (it polls instead): StreamAuth.Rejected.
		bad := s.client(clientSpec{tag: "stream-bad", read: s.read, ingest: garbage, machineID: s.machineID})
		auth := cockpit.NewStreamAuth(bad)
		if _, _, err := auth.Current(s.ctx(t)); err != nil {
			t.Fatal(err)
		}
		if got := auth.Rejected(s.ctx(t), http.StatusUnauthorized); got != cockpit.StreamAuthGiveUp {
			t.Errorf("Rejected(401) with an unchanged token = %v, want StreamAuthGiveUp", got)
		}
	})

	s.sub(t, "wakes-on-a-bus-message", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityBus) {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		conn, _ := s.dialStream(t, c, "", "")
		conn.settle()
		m := s.newMessage(s.uniq("wake"), s.uniq("proj"))
		m.Subject, m.Body = "subject-secret-"+s.run, "body-secret-"+s.run
		s.send(t, c, m)
		ev, seen := conn.waitFor(t, 5*time.Second, "bus event for the message sent", func(e sseEvent) bool {
			return e.Event == cockpitapi.StreamEventBus && eventDataID(e) == m.ID
		})
		for _, e := range seen {
			wakeOnly(t, e, m.Subject, m.Body)
		}
		if !ev.HasID || ev.ID == "" {
			t.Errorf("a live event has no SSE id: a client could not resume with Last-Event-ID")
		}
	})

	s.sub(t, "wakes-on-a-bus-state-change", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityBus) {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		m := s.newMessage(s.uniq("wake"), s.uniq("proj"))
		s.send(t, c, m)
		conn, _ := s.dialStream(t, c, "", "")
		conn.settle()
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, s.uniq("agent"), 0); err != nil {
			t.Fatal(err)
		}
		// "a bus message changed; the id is the message id" (stream.go StreamEventBus).
		conn.waitFor(t, 5*time.Second, "bus event for the claimed message", func(e sseEvent) bool {
			return e.Event == cockpitapi.StreamEventBus && eventDataID(e) == m.ID
		})
	})

	s.sub(t, "a-batch-wakes-once-per-message", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityBus) {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		// A batch of n stored messages is n bus events, one per message with that
		// message's id (cockpitapi.StreamEventBus).
		conn, _ := s.dialStream(t, c, "", "")
		conn.settle()
		proj := s.uniq("proj")
		var batch []cockpitapi.BusEnvelope
		want := map[string]int{}
		for i := 0; i < 3; i++ {
			m := s.newMessage(s.uniq("batch"+strconv.Itoa(i)), proj)
			batch = append(batch, c.BusEnvelopeOf(m))
			want[m.ID] = 0
		}
		if err := c.SendBusMessages(s.ctx(t), batch); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for done := false; !done; {
			ev, ok := conn.next(deadline)
			if !ok {
				break
			}
			if ev.Event == cockpitapi.StreamEventBus {
				if _, mine := want[eventDataID(ev)]; mine {
					want[eventDataID(ev)]++
				}
			}
			done = true
			for _, n := range want {
				if n == 0 {
					done = false
				}
			}
		}
		// Anything more that is already on its way counts too.
		for {
			ev, ok := conn.next(time.Now().Add(250 * time.Millisecond))
			if !ok {
				break
			}
			if _, mine := want[eventDataID(ev)]; mine && ev.Event == cockpitapi.StreamEventBus {
				want[eventDataID(ev)]++
			}
		}
		for id, n := range want {
			if n != 1 {
				t.Errorf("message %s of a batch of %d: %d bus events, want one per message", id, len(batch), n)
			}
		}
	})

	s.sub(t, "accepts-a-human-session-cookie", func(t *testing.T) {
		cookieOnly, _ := s.signedIn(t)
		// A session satisfies the read tier on a GET route (Decision 7.1), and the
		// stream is one.
		conn, body := s.dialStreamWith(t, c, "-", "", cookieOnly)
		if conn.status != http.StatusOK {
			t.Fatalf("the stream with a session cookie: status %d, want 200: %s", conn.status, clip(body))
		}
		if ct := conn.header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "text/event-stream") {
			t.Errorf("Content-Type = %q, want text/event-stream", ct)
		}
	})

	s.sub(t, "wakes-on-a-node-push", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityFleetNodes) {
			s.skip(t, needs(cockpitapi.CapabilityFleetNodes))
		}
		conn, _ := s.dialStream(t, c, "", "")
		conn.settle()
		req := s.nodeRequest(s.uniq("wake"), []string{"wake-repo-" + s.run}, true)
		if err := c.PushNode(s.ctx(t), req); err != nil {
			t.Fatal(err)
		}
		_, seen := conn.waitFor(t, 5*time.Second, "fleet-nodes event for this machine", func(e sseEvent) bool {
			return e.Event == cockpitapi.StreamEventFleetNodes && eventDataID(e) == s.machineID
		})
		for _, e := range seen {
			wakeOnly(t, e, "wake-repo-"+s.run, req.Label)
		}
	})

	s.sub(t, "resumes-after-last-event-id", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityBus) {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		first := s.newMessage(s.uniq("res1"), s.uniq("proj"))
		second := s.newMessage(s.uniq("res2"), s.uniq("proj"))
		conn, _ := s.dialStream(t, c, "", "")
		conn.settle()
		s.send(t, c, first)
		ev1, _ := conn.waitFor(t, 5*time.Second, "bus event for the first message", func(e sseEvent) bool {
			return e.Event == cockpitapi.StreamEventBus && eventDataID(e) == first.ID
		})
		if ev1.Cursor == "" || ev1.ID != ev1.Cursor {
			t.Fatalf("the first event has id %q and the client holds cursor %q: a consumer could not resume from it", ev1.ID, ev1.Cursor)
		}
		conn.close(t)

		// A message that arrives while the consumer is away must wake it when it comes
		// back with Last-Event-ID, and what it already saw is not repeated. The wake
		// may name the new message or carry no id (a wake with "{}" means "refetch");
		// the contract does not promise a replay of the missed event itself.
		s.send(t, c, second)
		again, _ := s.dialStream(t, c, "", ev1.Cursor)
		_, seen := again.waitFor(t, 5*time.Second, "bus wake after resuming", func(e sseEvent) bool {
			id := eventDataID(e)
			return e.Event == cockpitapi.StreamEventBus && (id == second.ID || id == "")
		})
		for _, e := range seen {
			if e.Event == cockpitapi.StreamEventBus && eventDataID(e) == first.ID {
				t.Errorf("the event the consumer had already seen was sent again")
			}
		}
	})

	// A stale or foreign Last-Event-ID (cockpitapi stream.go; ADR-0007 Decision 5):
	// one synthetic wake for each event type the server can publish to this
	// consumer, and it may send one for any other event type the contract defines;
	// no type twice; each with {} data; exactly one of them carries the stream's
	// current cursor in its id: field; a consumer that read them all resumes from now.
	staleIDs := []string{"99999999999999999999-99999", "conformance-" + s.run + "-foreign-cursor"}
	// answer reads the burst a stale Last-Event-ID is answered with.
	answer := func(t *testing.T, last string) []sseEvent {
		t.Helper()
		conn, body := s.dialStream(t, c, "", last)
		if conn.status != http.StatusOK {
			t.Fatalf("Last-Event-ID %q: status %d, want 200: %s", last, conn.status, clip(body))
		}
		want := s.publishedEvents()
		got := map[string]int{}
		var all []sseEvent
		deadline := time.Now().Add(5 * time.Second)
		for !allSeen(got, want) {
			ev, ok := conn.next(deadline)
			if !ok {
				break
			}
			got[ev.Event]++
			all = append(all, ev)
		}
		// What the server sends at once after the wanted types is read too: it counts
		// toward "no type twice" and "exactly one id".
		for {
			ev, ok := conn.next(time.Now().Add(250 * time.Millisecond))
			if !ok {
				break
			}
			got[ev.Event]++
			all = append(all, ev)
		}
		for typ := range want {
			if got[typ] == 0 {
				t.Errorf("Last-Event-ID %q: no %q wake", last, typ)
			}
		}
		return all
	}
	s.sub(t, "a-stale-or-foreign-last-event-id-gets-one-wake-per-type", func(t *testing.T) {
		for _, last := range staleIDs {
			all := answer(t, last)
			for _, p := range staleAnswerProblems(all, s.publishedEvents()) {
				t.Errorf("Last-Event-ID %q: %s", last, p)
			}
		}
	})
	s.sub(t, "the-cursor-of-a-stale-answer-resumes-from-now", func(t *testing.T) {
		for _, last := range staleIDs {
			all := answer(t, last)
			cursor := ""
			if len(all) > 0 {
				cursor = all[len(all)-1].Cursor
			}
			if cursor == "" || cursor == last {
				t.Fatalf("Last-Event-ID %q: the consumer holds cursor %q after the answer", last, cursor)
			}
			again, body := s.dialStream(t, c, "", cursor)
			if again.status != http.StatusOK {
				t.Fatalf("resume from %q: status %d: %s", cursor, again.status, clip(body))
			}
			// Nothing happened since: no synthetic wake (keep-alives are skipped).
			if ev, ok := again.next(time.Now().Add(300 * time.Millisecond)); ok {
				t.Errorf("resuming from the cursor of the stale answer was answered with a %s wake", ev.Event)
			}
			// And the cursor stays usable: an event after it is delivered.
			if s.has(cockpitapi.CapabilityBus) {
				m := s.newMessage(s.uniq("after-cursor"), s.uniq("proj"))
				s.send(t, c, m)
				again.waitFor(t, 5*time.Second, "bus wake after resuming from the cursor", func(e sseEvent) bool {
					return e.Event == cockpitapi.StreamEventBus && eventDataID(e) == m.ID
				})
			}
		}
	})

	s.sub(t, "closes-cleanly-and-the-server-carries-on", func(t *testing.T) {
		conn, _ := s.dialStream(t, c, "", "")
		conn.settle()
		conn.close(t)
		if conn.readErr != nil && !strings.Contains(conn.readErr.Error(), "context canceled") && !strings.Contains(conn.readErr.Error(), "closed") {
			t.Logf("reader ended with %v", conn.readErr)
		}
		// The server still answers, and a new stream connects.
		if _, err := c.GetMeta(s.ctx(t)); err != nil {
			t.Errorf("the server stopped answering after a stream closed: %v", err)
		}
		again, _ := s.dialStream(t, c, "", "")
		if again.status != http.StatusOK {
			t.Errorf("reconnect: status %d", again.status)
		}
	})
}

func eventDataID(ev sseEvent) string {
	var d cockpitapi.StreamEventData
	if err := json.NewDecoder(bytes.NewReader([]byte(ev.Data))).Decode(&d); err != nil {
		return ""
	}
	return d.ID
}

func allSeen(got map[string]int, want map[string]bool) bool {
	for typ := range want {
		if got[typ] == 0 {
			return false
		}
	}
	return true
}

// publishedEvents is the typed events a server with the advertised capabilities
// publishes to this consumer: the events of every family whose capabilities are
// all advertised.
func (s *suite) publishedEvents() map[string]bool {
	out := map[string]bool{}
	for _, f := range s.families {
		if len(s.missing(f.caps)) > 0 {
			continue
		}
		for _, e := range f.events {
			out[e] = true
		}
	}
	return out
}

// staleAnswerProblems checks the answer to a stale or foreign Last-Event-ID
// against the contract: a wake for each type in published, only types the
// contract defines, no type twice, every one {}, exactly one with an id.
func staleAnswerProblems(all []sseEvent, published map[string]bool) []string {
	var out []string
	perType := map[string]int{}
	withID := 0
	for _, ev := range all {
		perType[ev.Event]++
		if !typedEvents[strings.ToLower(strings.TrimSpace(ev.Event))] {
			out = append(out, fmt.Sprintf("a %q wake: not an event type this contract defines", ev.Event))
		}
		if ev.Data != "{}" {
			out = append(out, fmt.Sprintf("the %s wake has data %q, want {} (no resource id)", ev.Event, ev.Data))
		}
		if ev.HasID && ev.ID != "" {
			withID++
		}
	}
	for typ, n := range perType {
		if n != 1 {
			out = append(out, fmt.Sprintf("%d %q wakes, want at most one per type", n, typ))
		}
	}
	for typ := range published {
		if perType[typ] == 0 {
			out = append(out, fmt.Sprintf("no %q wake", typ))
		}
	}
	if withID != 1 {
		out = append(out, fmt.Sprintf("%d of the %d wakes carry an id:, want exactly one (the current cursor)", withID, len(all)))
	}
	return out
}

// fleetIndexFamily: a server that advertises fleet.index answers
// cockpitapi.RouteFleetIndex with a JSON document. The contract defines no other
// answer, so a 404 (no index published yet) is recorded as a skip, not a pass:
// there is nothing to check. A server that does not advertise it is not asked.
func (s *suite) fleetIndexFamily(t *testing.T) {
	s.sub(t, "serves-a-json-document", func(t *testing.T) {
		raw, err := s.readClient().GetFleetIndex(s.ctx(t))
		if err != nil {
			ae := refusedWith(t, err, http.StatusNotFound)
			if ae != nil {
				dispositionOnly(t, ae, cockpit.DeadLetter)
				s.skip(t, skipNoFleetIndex)
			}
			return
		}
		var doc cockpitapi.FleetIndex
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Errorf("the fleet index is not a cockpitapi.FleetIndex document: %v: %q", err, clip(raw))
		}
	})
}
