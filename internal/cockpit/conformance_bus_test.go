package cockpit_test

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// send stores messages through the client the way bus.Send does: each message
// becomes its wire form with BusEnvelopeOf.
func (s *suite) send(t *testing.T, c *cockpit.Client, msgs ...store.Message) {
	t.Helper()
	env := make([]cockpitapi.BusEnvelope, len(msgs))
	for i, m := range msgs {
		env[i] = c.BusEnvelopeOf(m)
	}
	if err := c.SendBusMessages(s.ctx(t), env); err != nil {
		t.Fatalf("SendBusMessages(%d messages): %v", len(msgs), err)
	}
}

// listAll lists every page of a query through the client and reports duplicates.
func (s *suite) listAll(t *testing.T, c *cockpit.Client, p cockpitapi.BusListParams) []cockpitapi.BusEnvelope {
	t.Helper()
	var all []cockpitapi.BusEnvelope
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 400; page++ {
		resp, err := c.ListBusMessagesPage(s.ctx(t), p, cursor)
		if err != nil {
			t.Fatalf("list page %d: %v", page, err)
		}
		if p.Limit > 0 && len(resp.Messages) > p.Limit {
			t.Errorf("page %d holds %d messages, over the limit %d", page, len(resp.Messages), p.Limit)
		}
		for _, m := range resp.Messages {
			if seen[m.ID] {
				t.Errorf("message %s is listed twice across pages", m.ID)
			}
			seen[m.ID] = true
			all = append(all, m)
		}
		if resp.NextCursor == "" {
			return all
		}
		cursor = resp.NextCursor
	}
	t.Fatal("a list never ended: next_cursor was still set after 400 pages")
	return nil
}

func ids(msgs []cockpitapi.BusEnvelope) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		out[i] = m.ID
	}
	return out
}

func (s *suite) mustGet(t *testing.T, c *cockpit.Client, id string) cockpitapi.BusEnvelope {
	t.Helper()
	m, err := c.GetBusMessage(s.ctx(t), id)
	if err != nil {
		t.Fatalf("GetBusMessage(%s): %v", id, err)
	}
	if m == nil {
		t.Fatalf("message %s is not found", id)
	}
	return *m
}

func (s *suite) rawClaim(t *testing.T, id, agent string) rawResp {
	t.Helper()
	return s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteBusClaim, mustJSON(t, cockpitapi.BusClaimRequest{ID: id, Agent: agent}), nil)
}

// padded is prefix filled with fill to exactly n bytes.
func padded(prefix string, n int, fill string) string {
	if len(prefix) >= n {
		return prefix[:n]
	}
	return prefix + strings.Repeat(fill, n-len(prefix))
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *suite) busFamily(t *testing.T) {
	c := s.machineClient()

	s.sub(t, "send-list-get-roundtrip", func(t *testing.T) {
		proj := s.uniq("rt")
		m := s.newMessage(s.uniq("m"), proj)
		m.FromSession = "session-1"
		m.ToAgent = "agent-a"
		m.FromAgent = "agent-z"
		m.Subject = "subject ✓ <&>"
		m.Body = "body\nwith <markup> & unicode ✓"
		s.send(t, c, m)

		list, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj})
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("list by project = %v, want exactly the one message", ids(list))
		}
		got := list[0]
		for _, f := range []struct{ name, got, want string }{
			{"id", got.ID, m.ID},
			{"from_project", got.FromProject, m.FromProject},
			{"to_project", got.ToProject, m.ToProject},
			{"from_session", got.FromSession, m.FromSession},
			{"kind", got.Kind, m.Kind},
			{"subject", got.Subject, m.Subject},
			{"body", got.Body, m.Body},
			{"to_agent", got.ToAgent, m.ToAgent},
			{"from_agent", got.FromAgent, m.FromAgent},
			{"status", got.Status, statusUnread},
			// The bound machine id is what a send is stamped with (Decision 7.1).
			{"machine_id", got.MachineID, s.machineID},
		} {
			if f.got != f.want {
				t.Errorf("%s = %q, want %q", f.name, f.got, f.want)
			}
		}
		// created_at is data the sender reported (BusEnvelope doc): kept as sent.
		if !sameInstant(got.CreatedAt, m.CreatedAt) {
			t.Errorf("created_at = %q, want the sent %q", got.CreatedAt, m.CreatedAt)
		}
		if got.Attempts != 0 {
			t.Errorf("attempts = %d on a message nobody claimed", got.Attempts)
		}

		byID := s.mustGet(t, c, m.ID)
		if byID.Body != m.Body || byID.ID != m.ID {
			t.Errorf("get by id = %+v", byID)
		}
		if none, err := c.GetBusMessage(s.ctx(t), s.uniq("absent")); err != nil || none != nil {
			t.Errorf("get of an unknown id = %+v, %v; want nil, nil", none, err)
		}
	})

	s.sub(t, "resolve-id-prefix", func(t *testing.T) {
		proj, base := s.uniq("rp"), s.uniq("rpm")
		s.send(t, c, s.newMessage(base+"-aa1", proj), s.newMessage(base+"-aa2", proj), s.newMessage(base+"-bb1", proj))
		if got, err := c.ResolveBusMessageID(s.ctx(t), base+"-bb", proj); err != nil || got != base+"-bb1" {
			t.Errorf("unique prefix = %q, %v", got, err)
		}
		if got, err := c.ResolveBusMessageID(s.ctx(t), base+"-aa2", proj); err != nil || got != base+"-aa2" {
			t.Errorf("exact id = %q, %v", got, err)
		}
		if _, err := c.ResolveBusMessageID(s.ctx(t), base+"-aa", proj); !errors.Is(err, store.ErrAmbiguousPrefix) {
			t.Errorf("ambiguous prefix: %v, want ErrAmbiguousPrefix", err)
		}
		if _, err := c.ResolveBusMessageID(s.ctx(t), base+"-zz", proj); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("unknown prefix: %v, want ErrNotFound", err)
		}
	})

	s.sub(t, "agent-and-status-filters", func(t *testing.T) {
		proj := s.uniq("flt")
		a, b, u := s.newMessage(s.uniq("a"), proj), s.newMessage(s.uniq("b"), proj), s.newMessage(s.uniq("u"), proj)
		a.ToAgent, b.ToAgent = "agent-a", "agent-b"
		s.send(t, c, a, b, u)

		sorted := func(l []cockpitapi.BusEnvelope) []string {
			out := ids(l)
			for i := range out {
				for j := i + 1; j < len(out); j++ {
					if out[j] < out[i] {
						out[i], out[j] = out[j], out[i]
					}
				}
			}
			return out
		}
		want := func(msgs ...store.Message) []string {
			var out []string
			for _, m := range msgs {
				out = append(out, m.ID)
			}
			return sorted(func() []cockpitapi.BusEnvelope {
				l := make([]cockpitapi.BusEnvelope, len(out))
				for i, id := range out {
					l[i].ID = id
				}
				return l
			}())
		}
		// A V2 server's agent filter returns the messages addressed to that agent
		// and the unaddressed ones (BusListParams doc).
		for _, tc := range []struct {
			agent string
			want  []string
		}{
			{"agent-a", want(a, u)},
			{"agent-b", want(b, u)},
			{"", want(a, b, u)},
		} {
			got, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj, Agent: tc.agent})
			if err != nil {
				t.Fatal(err)
			}
			if g := sorted(got); !equalStrings(g, tc.want) {
				t.Errorf("agent %q: listed %v, want %v", tc.agent, g, tc.want)
			}
		}

		if err := c.ClaimBusMessage(s.ctx(t), u.ID, "agent-x", 0); err != nil {
			t.Fatal(err)
		}
		inProgress, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj, Status: statusInProgress})
		if err != nil {
			t.Fatal(err)
		}
		if g := ids(inProgress); !equalStrings(g, []string{u.ID}) {
			t.Errorf("status in_progress listed %v, want just the claimed %s", g, u.ID)
		}
		unread, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj, Status: statusUnread})
		if err != nil {
			t.Fatal(err)
		}
		if g := sorted(unread); !equalStrings(g, want(a, b)) {
			t.Errorf("status unread listed %v, want %v", g, want(a, b))
		}
	})

	s.sub(t, "paging-no-duplicates-no-gaps", func(t *testing.T) {
		proj := s.uniq("page")
		var sent []string
		for i := 0; i < 8; i++ {
			id := s.uniq("pg")
			s.send(t, c, s.newMessage(id, proj)) // one request each: the arrival order is the send order
			sent = append(sent, id)
		}
		got := s.listAll(t, c, cockpitapi.BusListParams{Project: proj, Limit: 3})
		// The list is ordered by the server's arrival sequence, newest first (QueryCursor).
		want := make([]string, len(sent))
		for i, id := range sent {
			want[len(sent)-1-i] = id
		}
		if g := ids(got); !equalStrings(g, want) {
			t.Errorf("paged list = %v, want newest first %v", g, want)
		}
		first, err := c.ListBusMessagesPage(s.ctx(t), cockpitapi.BusListParams{Project: proj, Limit: 3}, "")
		if err != nil {
			t.Fatal(err)
		}
		if first.NextCursor == "" {
			t.Errorf("8 messages with limit 3 gave a first page with no next_cursor: the list is complete only when it carries none")
		}
	})

	s.sub(t, "paging-is-stable-under-insertion", func(t *testing.T) {
		proj := s.uniq("pgs")
		var sent []string
		for i := 0; i < 7; i++ {
			id := s.uniq("pg")
			s.send(t, c, s.newMessage(id, proj))
			sent = append(sent, id)
		}
		p := cockpitapi.BusListParams{Project: proj, Limit: 3}
		page1, err := c.ListBusMessagesPage(s.ctx(t), p, "")
		if err != nil || page1.NextCursor == "" {
			t.Fatalf("first page: %+v, %v", page1, err)
		}
		late := s.uniq("late")
		s.send(t, c, s.newMessage(late, proj)) // arrives between two pages
		got := ids(page1.Messages)
		cursor := page1.NextCursor
		for cursor != "" {
			page, err := c.ListBusMessagesPage(s.ctx(t), p, cursor)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, ids(page.Messages)...)
			cursor = page.NextCursor
		}
		// A cursor pages to older messages: the late arrival is newer than every
		// cursor, so it appears on no later page, shifts nothing, and no sent
		// message is skipped or repeated.
		seen := map[string]int{}
		for _, id := range got {
			seen[id]++
		}
		for _, id := range sent {
			if seen[id] != 1 {
				t.Errorf("message %s was listed %d times across the pages", id, seen[id])
			}
		}
		if seen[late] != 0 {
			t.Errorf("a message that arrived after the first page appeared on a later page")
		}
	})

	s.sub(t, "read-receipts-and-include-read", func(t *testing.T) {
		proj := s.uniq("rcpt")
		m1, m2, m3 := s.newMessage(s.uniq("r"), proj), s.newMessage(s.uniq("r"), proj), s.newMessage(s.uniq("r"), proj)
		s.send(t, c, m1, m2, m3)
		if err := c.MarkBusRead(s.ctx(t), []string{m1.ID, m2.ID}); err != nil {
			t.Fatal(err)
		}
		// An empty status hides already-read messages unless include_read is set.
		hidden, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj})
		if err != nil {
			t.Fatal(err)
		}
		if g := ids(hidden); !equalStrings(g, []string{m3.ID}) {
			t.Errorf("default list after marking two read = %v, want only %s", g, m3.ID)
		}
		all, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj, IncludeRead: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 3 {
			t.Fatalf("include_read listed %v, want all three", ids(all))
		}
		for _, m := range all {
			read := m.ReadAt != ""
			if read != (m.ID != m3.ID) {
				t.Errorf("%s: read_at = %q", m.ID, m.ReadAt)
			}
		}
	})

	s.sub(t, "open-status-and-include-read", func(t *testing.T) {
		// Status "open" is the messages not finished: unread and in_progress; read
		// ones are hidden unless include_read is set, for "unread" as well
		// (cockpitapi.BusListParams).
		proj := s.uniq("open")
		a, b, u := s.newMessage(s.uniq("a"), proj), s.newMessage(s.uniq("b"), proj), s.newMessage(s.uniq("u"), proj)
		s.send(t, c, a, b, u)
		if err := c.MarkBusRead(s.ctx(t), []string{a.ID}); err != nil {
			t.Fatal(err)
		}
		if err := c.ClaimBusMessage(s.ctx(t), b.ID, s.uniq("agent"), 0); err != nil {
			t.Fatal(err)
		}
		done := s.newMessage(s.uniq("d"), proj)
		s.send(t, c, done)
		agent := s.uniq("finisher")
		if err := c.ClaimBusMessage(s.ctx(t), done.ID, agent, 0); err != nil {
			t.Fatal(err)
		}
		if err := c.CompleteBusMessage(s.ctx(t), done.ID, agent, statusDone, ""); err != nil {
			t.Fatal(err)
		}
		list := func(status string, includeRead bool) []string {
			got, err := c.ListBusMessages(s.ctx(t), cockpitapi.BusListParams{Project: proj, Status: status, IncludeRead: includeRead})
			if err != nil {
				t.Fatal(err)
			}
			out := ids(got)
			sort.Strings(out)
			return out
		}
		sorted := func(msgs ...store.Message) []string {
			var out []string
			for _, m := range msgs {
				out = append(out, m.ID)
			}
			sort.Strings(out)
			return out
		}
		for _, tc := range []struct {
			status      string
			includeRead bool
			want        []string
		}{
			{"open", false, sorted(b, u)},
			{"open", true, sorted(a, b, u)},
			{statusUnread, false, sorted(u)},
			{statusUnread, true, sorted(a, u)},
		} {
			if g := list(tc.status, tc.includeRead); !equalStrings(g, tc.want) {
				t.Errorf("status %q include_read=%v listed %v, want %v", tc.status, tc.includeRead, g, tc.want)
			}
		}
	})

	s.sub(t, "claim-and-complete-done", func(t *testing.T) {
		proj, agent := s.uniq("cd"), s.uniq("agent")
		m := s.newMessage(s.uniq("m"), proj)
		s.send(t, c, m)
		before := time.Now().Add(-time.Minute)
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, agent, 120); err != nil {
			t.Fatalf("claim: %v", err)
		}
		got := s.mustGet(t, c, m.ID)
		if got.Status != statusInProgress || got.ClaimedBy != agent {
			t.Errorf("after claim: status %q claimed_by %q", got.Status, got.ClaimedBy)
		}
		if lease, err := time.Parse(time.RFC3339Nano, got.LeaseUntil); err != nil || !lease.After(before) {
			t.Errorf("lease_until = %q after a claim with a lease", got.LeaseUntil)
		}
		if got.ClaimedAt == "" {
			t.Errorf("claimed_at is empty after a claim")
		}
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, agent, statusDone, "all good"); err != nil {
			t.Fatalf("complete: %v", err)
		}
		got = s.mustGet(t, c, m.ID)
		if got.Status != statusDone || got.ClaimedBy != agent || got.CompletedAt == "" {
			t.Errorf("after complete: status %q claimed_by %q completed_at %q", got.Status, got.ClaimedBy, got.CompletedAt)
		}
	})

	s.sub(t, "complete-failed-keeps-the-note", func(t *testing.T) {
		proj, agent := s.uniq("cf"), s.uniq("agent")
		m := s.newMessage(s.uniq("m"), proj)
		s.send(t, c, m)
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, agent, 0); err != nil {
			t.Fatal(err)
		}
		const note = "it failed: reason ✓"
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, agent, statusFailed, note); err != nil {
			t.Fatal(err)
		}
		got := s.mustGet(t, c, m.ID)
		if got.Status != statusFailed || got.LastError != note {
			t.Errorf("after a failed complete: status %q last_error %q, want %q and %q", got.Status, got.LastError, statusFailed, note)
		}
	})

	s.sub(t, "claim-race-is-202-and-a-conflict", func(t *testing.T) {
		proj := s.uniq("race")
		m := s.newMessage(s.uniq("m"), proj)
		s.send(t, c, m)
		first, second := s.uniq("agent"), s.uniq("agent")
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, first, 0); err != nil {
			t.Fatal(err)
		}
		err := c.ClaimBusMessage(s.ctx(t), m.ID, second, 0)
		var conflict *cockpit.ClaimConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("second claim: %v, want a *ClaimConflictError", err)
		}
		if conflict.ClaimedBy != first || conflict.Status != statusInProgress {
			t.Errorf("conflict = %+v, want claimed_by %q status %q", conflict, first, statusInProgress)
		}
		if !errors.Is(err, store.ErrAlreadyClaimed) {
			t.Errorf("a lost claim does not unwrap to store.ErrAlreadyClaimed")
		}
		// The status the client cannot show: a lost race is 202, not 409 and not 200
		// (ADR-0007, "Bus claim CAS").
		r := s.rawClaim(t, m.ID, second)
		if r.Status != http.StatusAccepted {
			t.Fatalf("a lost claim answered %d, want 202: %s", r.Status, clip(r.Body))
		}
		var resp cockpitapi.BusClaimResponse
		mustUnmarshal(t, r.Body, &resp)
		if resp.Claimed != 0 || resp.ClaimedBy != first || resp.Status != statusInProgress {
			t.Errorf("lost claim body = %+v", resp)
		}
		// A finished message cannot be claimed either, and says so.
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, first, statusDone, ""); err != nil {
			t.Fatal(err)
		}
		err = c.ClaimBusMessage(s.ctx(t), m.ID, second, 0)
		if !errors.As(err, &conflict) || conflict.Status != statusDone {
			t.Errorf("claim of a done message: %v, want a conflict with status %q", err, statusDone)
		}
	})

	s.sub(t, "complete-is-fenced-by-claimant", func(t *testing.T) {
		proj := s.uniq("fence")
		m := s.newMessage(s.uniq("m"), proj)
		s.send(t, c, m)
		owner, other := s.uniq("agent"), s.uniq("agent")
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, owner, 0); err != nil {
			t.Fatal(err)
		}
		err := c.CompleteBusMessage(s.ctx(t), m.ID, other, statusDone, "")
		if err == nil {
			t.Fatal("a message was completed by an agent that does not hold the claim")
		}
		ae := refusedWith(t, err, 0)
		if !cockpit.IsClientError(err) {
			t.Errorf("fenced complete: status %d is not a permanent client refusal", ae.StatusCode)
		}
		dispositionOnly(t, err, cockpit.DeadLetter)
		t.Logf("a complete by a non-claimant answers %d", ae.StatusCode)
		got := s.mustGet(t, c, m.ID)
		if got.Status != statusInProgress || got.ClaimedBy != owner {
			t.Errorf("a refused complete changed the message: status %q claimed_by %q", got.Status, got.ClaimedBy)
		}

		// A finished message is never reopened and its outcome never changes.
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, owner, statusDone, ""); err != nil {
			t.Fatal(err)
		}
		_ = c.CompleteBusMessage(s.ctx(t), m.ID, owner, statusFailed, "changed my mind")
		_ = c.CompleteBusMessage(s.ctx(t), m.ID, other, statusFailed, "someone else")
		got = s.mustGet(t, c, m.ID)
		if got.Status != statusDone || got.LastError != "" {
			t.Errorf("a later complete changed a finished message: status %q last_error %q", got.Status, got.LastError)
		}
	})

	s.sub(t, "complete-of-a-never-claimed-message", func(t *testing.T) {
		// RedeliverLocalOutbox completes a message finished locally that the server
		// never saw claimed; any agent may, and becomes its claimant.
		m := s.newMessage(s.uniq("m"), s.uniq("nc"))
		s.send(t, c, m)
		agent := s.uniq("agent")
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, agent, statusDone, ""); err != nil {
			t.Fatalf("complete of an unclaimed message: %v", err)
		}
		got := s.mustGet(t, c, m.ID)
		if got.Status != statusDone || got.ClaimedBy != agent {
			t.Errorf("status %q claimed_by %q, want done by %q", got.Status, got.ClaimedBy, agent)
		}
	})

	s.sub(t, "release-returns-to-unread-and-needs-a-new-claim", func(t *testing.T) {
		m := s.newMessage(s.uniq("m"), s.uniq("rel"))
		s.send(t, c, m)
		a, b := s.uniq("agent"), s.uniq("agent")
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, a, 0); err != nil {
			t.Fatal(err)
		}
		if err := c.ReleaseBusMessage(s.ctx(t), m.ID, a); err != nil {
			t.Fatalf("release: %v", err)
		}
		got := s.mustGet(t, c, m.ID)
		if got.Status != statusUnread {
			t.Fatalf("status after release = %q, want %q", got.Status, statusUnread)
		}
		if got.Attempts < 1 {
			t.Errorf("attempts = %d after a claim and a release", got.Attempts)
		}
		// Claimed and released (attempts > 0): complete is refused with 409 until it
		// is claimed again (ADR-0007, "Bus complete, never claimed").
		err := c.CompleteBusMessage(s.ctx(t), m.ID, a, statusDone, "")
		refusedWith(t, err, http.StatusConflict)
		// A 409 on a send leg is read as "held elsewhere"; on the complete leg the
		// outbox reads it as the Cockpit's own state winning. Either way the row is
		// refused, not retried and not a stop.
		classified(t, err, cockpit.DeadLetter, cockpit.RowRefused)
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, b, 0); err != nil {
			t.Fatalf("a released message could not be claimed again: %v", err)
		}
	})

	s.sub(t, "release-of-a-finished-message-adds-an-attempt", func(t *testing.T) {
		m := s.newMessage(s.uniq("m"), s.uniq("relf"))
		s.send(t, c, m)
		agent := s.uniq("agent")
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, agent, statusDone, ""); err != nil {
			t.Fatal(err)
		}
		before := s.mustGet(t, c, m.ID)
		if before.Status != statusDone {
			t.Fatalf("status = %q", before.Status)
		}
		// Anyone may release a finished message (ADR-0007): it becomes unread again
		// with attempts + 1.
		if err := c.ReleaseBusMessage(s.ctx(t), m.ID, s.uniq("someone-else")); err != nil {
			t.Fatalf("release of a finished message: %v", err)
		}
		after := s.mustGet(t, c, m.ID)
		if after.Status != statusUnread || after.Attempts != before.Attempts+1 {
			t.Errorf("after release: status %q attempts %d, want %q and %d", after.Status, after.Attempts, statusUnread, before.Attempts+1)
		}
	})

	s.sub(t, "resend-is-idempotent", func(t *testing.T) {
		proj := s.uniq("idem")
		m := s.newMessage(s.uniq("m"), proj)
		s.send(t, c, m)
		s.send(t, c, m) // the outbox redelivers a prefix after a failure
		list := s.listAll(t, c, cockpitapi.BusListParams{Project: proj, IncludeRead: true})
		if len(list) != 1 {
			t.Fatalf("a message sent twice is listed %d times", len(list))
		}

		// A resend of a message that moved on must not reset it.
		agent := s.uniq("agent")
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, agent, 0); err != nil {
			t.Fatal(err)
		}
		s.send(t, c, m)
		got := s.mustGet(t, c, m.ID)
		if got.Status != statusInProgress || got.ClaimedBy != agent {
			t.Errorf("a resend reset a claimed message: status %q claimed_by %q", got.Status, got.ClaimedBy)
		}

		// The same id with other content is not a second message and does not
		// overwrite the first; the answer is a refusal or a no-op (the client reads
		// a 409 as "held elsewhere", cockpit.ClassifyRow).
		other := m
		other.Body = "different content"
		env := []cockpitapi.BusEnvelope{c.BusEnvelopeOf(other)}
		err := c.SendBusMessages(s.ctx(t), env)
		if err != nil {
			t.Logf("same id, other content: %v", err)
			if !cockpit.IsClientError(err) {
				t.Errorf("same id with other content answered %v, want a no-op or a permanent refusal", err)
			}
		}
		if got := s.mustGet(t, c, m.ID); got.Body != m.Body {
			t.Errorf("the body of a stored message was overwritten: %q", got.Body)
		}
		if n := len(s.listAll(t, c, cockpitapi.BusListParams{Project: proj, IncludeRead: true})); n != 1 {
			t.Errorf("%d messages listed after the resends", n)
		}
	})

	s.sub(t, "fields-at-their-limits-are-stored-whole", func(t *testing.T) {
		proj := padded("conf-"+s.run+"-max-", cockpitapi.BusMaxProjectBytes, "p")
		m := store.Message{
			ID:          s.uniq("max"),
			FromProject: padded("from-", cockpitapi.BusMaxProjectBytes, "f"),
			ToProject:   proj,
			FromSession: strings.Repeat("s", cockpitapi.BusMaxFromSessionBytes),
			Kind:        strings.Repeat("k", cockpitapi.BusMaxKindBytes),
			Subject:     strings.Repeat("u", cockpitapi.BusMaxSubjectBytes),
			Body:        strings.Repeat("b", cockpitapi.BusMaxBodyBytes),
			CreatedAt:   nowUTC(),
			ToAgent:     strings.Repeat("t", cockpitapi.BusMaxAgentBytes),
			FromAgent:   strings.Repeat("a", cockpitapi.BusMaxAgentBytes),
		}
		s.send(t, c, m)
		got := s.mustGet(t, c, m.ID)
		for _, f := range []struct{ name, got, want string }{
			{"from_project", got.FromProject, m.FromProject}, {"to_project", got.ToProject, m.ToProject},
			{"from_session", got.FromSession, m.FromSession}, {"kind", got.Kind, m.Kind},
			{"subject", got.Subject, m.Subject}, {"body", got.Body, m.Body},
			{"to_agent", got.ToAgent, m.ToAgent}, {"from_agent", got.FromAgent, m.FromAgent},
		} {
			if f.got != f.want {
				t.Errorf("%s: stored %d bytes, sent %d (a server never truncates what it stores)", f.name, len(f.got), len(f.want))
			}
		}
		// An agent name at its limit claims, and a note at its limit completes.
		agent := m.ToAgent // a server may refuse a claim by an agent the message is not addressed to
		if err := c.ClaimBusMessage(s.ctx(t), m.ID, agent, 0); err != nil {
			t.Fatalf("claim with a %d-byte agent: %v", len(agent), err)
		}
		note := strings.Repeat("n", cockpitapi.BusMaxNoteBytes)
		if err := c.CompleteBusMessage(s.ctx(t), m.ID, agent, statusFailed, note); err != nil {
			t.Fatalf("complete with a %d-byte note: %v", len(note), err)
		}
		if got := s.mustGet(t, c, m.ID); got.LastError != note || got.ClaimedBy != agent {
			t.Errorf("note stored as %d bytes (want %d), claimed_by %d bytes", len(got.LastError), len(note), len(got.ClaimedBy))
		}
	})

	s.sub(t, "limits-count-decoded-bytes-not-encoded", func(t *testing.T) {
		// JSON writes "<" as six bytes and a control character as six: a field at its
		// limit of decoded text is several times larger on the wire and must be accepted.
		m := s.newMessage(s.uniq("enc"), s.uniq("enc"))
		m.Body = strings.Repeat("<", cockpitapi.BusMaxBodyBytes)
		m.Subject = strings.Repeat("\u0001", cockpitapi.BusMaxSubjectBytes)
		s.send(t, c, m)
		got := s.mustGet(t, c, m.ID)
		if got.Body != m.Body {
			t.Errorf("body of %d escaped characters came back as %d bytes", len(m.Body), len(got.Body))
		}
		if got.Subject != m.Subject {
			t.Errorf("subject of %d control characters came back as %d bytes", len(m.Subject), len(got.Subject))
		}
	})

	s.sub(t, "client-splits-batches-by-count", func(t *testing.T) {
		proj := s.uniq("batch")
		bc := s.client(clientSpec{tag: "batch-count", read: s.read, ingest: s.machine, machineID: s.machineID})
		var msgs []store.Message
		for i := 0; i < cockpitapi.BusMaxBatch+1; i++ {
			msgs = append(msgs, s.newMessage(s.uniq("b"), proj))
		}
		mark := s.rec.mark()
		s.send(t, bc, msgs...)
		reqs := s.rec.since(mark, "batch-count", http.MethodPost, cockpitapi.RouteBusMessages)
		if len(reqs) != 2 {
			t.Errorf("%d messages went out in %d requests, want 2 (%d, then 1)", len(msgs), len(reqs), cockpitapi.BusMaxBatch)
		}
		for _, r := range reqs {
			if r.status < 200 || r.status > 299 {
				t.Errorf("a batch request answered %d", r.status)
			}
		}
		if got := s.listAll(t, c, cockpitapi.BusListParams{Project: proj, Limit: 25}); len(got) != len(msgs) {
			t.Errorf("%d of %d messages are stored", len(got), len(msgs))
		}
	})

	s.sub(t, "client-splits-batches-by-size-and-read-ids-by-count", func(t *testing.T) {
		proj := s.uniq("big")
		bc := s.client(clientSpec{tag: "batch-size", read: s.read, ingest: s.machine, machineID: s.machineID})
		var msgs []store.Message
		for i := 0; i < 20; i++ {
			m := s.newMessage(s.uniq("big"), proj)
			m.Body = strings.Repeat("x", cockpitapi.BusMaxBodyBytes)
			msgs = append(msgs, m)
		}
		mark := s.rec.mark()
		s.send(t, bc, msgs...)
		reqs := s.rec.since(mark, "batch-size", http.MethodPost, cockpitapi.RouteBusMessages)
		if len(reqs) < 2 {
			t.Errorf("20 maximum-size messages went out in %d request(s); they cannot fit one", len(reqs))
		}
		for _, r := range reqs {
			if r.bytes > cockpitapi.MaxRequestBytes {
				t.Errorf("a request of %d bytes was sent, over MaxRequestBytes %d", r.bytes, cockpitapi.MaxRequestBytes)
			}
			if r.status < 200 || r.status > 299 {
				t.Errorf("a batch request answered %d", r.status)
			}
		}
		got := s.listAll(t, c, cockpitapi.BusListParams{Project: proj, Limit: 10})
		if len(got) != len(msgs) {
			t.Fatalf("%d of %d messages are stored", len(got), len(msgs))
		}
		for _, m := range got {
			if len(m.Body) != cockpitapi.BusMaxBodyBytes {
				t.Errorf("%s: body of %d bytes", m.ID, len(m.Body))
			}
		}

		// MarkBusRead splits its ids into requests of BusMaxReadIDs.
		var readIDs []string
		for i := 0; i < cockpitapi.BusMaxReadIDs+1; i++ {
			readIDs = append(readIDs, s.uniq("rd"))
		}
		var many []store.Message
		for _, id := range readIDs {
			many = append(many, s.newMessage(id, proj+"-read"))
		}
		s.send(t, bc, many...)
		mark = s.rec.mark()
		if err := bc.MarkBusRead(s.ctx(t), readIDs); err != nil {
			t.Fatal(err)
		}
		rr := s.rec.since(mark, "batch-size", http.MethodPost, cockpitapi.RouteBusRead)
		if len(rr) != 2 {
			t.Errorf("%d read receipts went out in %d requests, want 2", len(readIDs), len(rr))
		}
		if left := s.listAll(t, c, cockpitapi.BusListParams{Project: proj + "-read", Limit: 50}); len(left) != 0 {
			t.Errorf("%d messages are still unread after every id was marked", len(left))
		}
	})

	s.sub(t, "request-size-limit", func(t *testing.T) {
		// MaxRequestBytes is the largest body a server must accept. The client never
		// sends over it, so the over-limit request is raw.
		post := func(t *testing.T, body []byte) rawResp {
			return s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteBusMessages, body, nil)
		}
		for _, size := range []int{cockpitapi.MaxRequestBytes - 1, cockpitapi.MaxRequestBytes} {
			proj := s.uniq("size")
			body, idList := s.busBatchOfSize(t, size, proj)
			if len(body) != size {
				t.Fatalf("test body is %d bytes, want %d", len(body), size)
			}
			r := post(t, body)
			if r.Status < 200 || r.Status > 299 {
				t.Errorf("a request of %d bytes (MaxRequestBytes %d) answered %d: %s", size, cockpitapi.MaxRequestBytes, r.Status, clip(r.Body))
				continue
			}
			got := s.listAll(t, c, cockpitapi.BusListParams{Project: proj, Limit: 20})
			if len(got) != len(idList) {
				t.Errorf("a request of %d bytes stored %d of its %d messages", size, len(got), len(idList))
			}
		}

		proj := s.uniq("over")
		body, _ := s.busBatchOfSize(t, cockpitapi.MaxRequestBytes+1, proj)
		r := post(t, body)
		// Over the limit a server answers 400 or 413 in the ErrorBody shape (limits.go).
		if r.Status != http.StatusBadRequest && r.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("a request of MaxRequestBytes+1 answered %d, want 400 or 413: %s", r.Status, clip(r.Body))
		}
		s.errorBody(t, r, s.machine)
		if d := cockpit.Classify(r.Status, nil); d != cockpit.DeadLetter {
			t.Errorf("Classify(%d) = %q, want %q", r.Status, d, cockpit.DeadLetter)
		}
		if left := s.listAll(t, c, cockpitapi.BusListParams{Project: proj, Limit: 20}); len(left) != 0 {
			t.Errorf("a refused request stored %d of its messages", len(left))
		}
	})
}

// busBatchOfSize encodes a bus batch of exactly total bytes of JSON, as
// json.Marshal writes it, of messages to project: full-size bodies and one
// partial body that takes up the rest.
func (s *suite) busBatchOfSize(t *testing.T, total int, project string) ([]byte, []string) {
	t.Helper()
	const full = 15
	var env []cockpitapi.BusEnvelope
	var idList []string
	for i := 0; i <= full; i++ {
		id := s.uniq("sz")
		idList = append(idList, id)
		e := cockpitapi.BusEnvelope{ID: id, ToProject: project, Subject: "size", MachineID: s.machineID}
		if i < full {
			e.Body = strings.Repeat("a", cockpitapi.BusMaxBodyBytes)
		}
		env = append(env, e)
	}
	// An empty body is omitted from the JSON, so size with a one-byte body first.
	env[full].Body = "a"
	pad := total - len(mustJSON(t, env)) + 1
	if pad < 1 || pad > cockpitapi.BusMaxBodyBytes {
		t.Fatalf("cannot size a batch to %d bytes: the partial body would be %d bytes", total, pad)
	}
	env[full].Body = strings.Repeat("a", pad)
	body := mustJSON(t, env)
	return body, idList
}
