package cockpit_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// newEntry is a memory entry as the kit's store holds it. The title carries the
// term, so a search for the term finds it.
func (s *suite) newEntry(id, project, term string) store.Entry {
	e := store.Entry{
		ID:        id,
		Project:   project,
		Scope:     "project",
		Runtime:   "conformance",
		Kind:      "decision",
		Title:     "Conformance entry " + term,
		Summary:   "summary of " + id,
		Body:      "body of " + id + " about " + term,
		Tags:      []string{"conformance", "run-" + s.run},
		ThreadID:  "thread-" + s.run,
		CreatedAt: nowUTC(),
	}
	e.ContentHash = hashOf(e.Title + e.Summary + e.Body)
	return e
}

func hashOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// pushEntry is the wire form of e, built here for raw pushes (a status code no
// client method returns, an omitted machine id). It is test data, not an
// assertion of how PushMemory maps fields.
func (s *suite) pushEntry(e store.Entry, machineID string) cockpitapi.MemoryPushEntry {
	if machineID == "" {
		machineID = s.machineID
	}
	return cockpitapi.MemoryPushEntry{
		ID: e.ID, OriginID: e.ID, TopType: "memory", Repo: e.Project, Scope: e.Scope, Runtime: e.Runtime,
		MachineID: machineID, Subtype: e.Kind, Action: e.Kind, Summary: e.Title, Narrative: e.Summary,
		Body: e.Body, Tags: e.Tags, ThreadID: e.ThreadID, ContentHash: e.ContentHash, CreatedAt: e.CreatedAt,
	}
}

func (s *suite) rawPushMemory(t *testing.T, entries ...cockpitapi.MemoryPushEntry) rawResp {
	t.Helper()
	return s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteMemory, mustJSON(t, entries), nil)
}

func (s *suite) memoryFamily(t *testing.T) {
	const label = "conformance-label"
	c := s.client(clientSpec{tag: "memory", read: s.read, ingest: s.machine, machineID: s.machineID, label: label})

	push := func(t *testing.T, e store.Entry) {
		t.Helper()
		if err := c.PushMemory(s.ctx(t), e); err != nil {
			t.Fatalf("PushMemory(%s): %v", e.ID, err)
		}
	}
	entry := func(t *testing.T, id string) cockpitapi.MemoryEntry {
		t.Helper()
		got, err := c.GetMemoryEntry(s.ctx(t), id)
		if err != nil {
			t.Fatalf("GetMemoryEntry(%s): %v", id, err)
		}
		return got
	}
	search := func(t *testing.T, q, repo string, limit int) []cockpitapi.FleetMemoryHit {
		t.Helper()
		hits, err := c.SearchFleetMemory(s.ctx(t), q, repo, limit)
		if err != nil {
			t.Fatalf("SearchFleetMemory(%q): %v", q, err)
		}
		return hits
	}
	find := func(hits []cockpitapi.FleetMemoryHit, id string) (cockpitapi.FleetMemoryHit, bool) {
		for _, h := range hits {
			if h.ID == id {
				return h, true
			}
		}
		return cockpitapi.FleetMemoryHit{}, false
	}

	s.sub(t, "push-and-read-entry", func(t *testing.T) {
		term, proj := s.term("rd"), s.uniq("mem")
		e := s.newEntry(s.uniq("m"), proj, term)
		push(t, e)
		got := entry(t, e.ID)
		for _, f := range []struct{ name, got, want string }{
			{"id", got.ID, e.ID},
			{"origin_id", got.OriginID, e.ID},
			{"content_hash", got.ContentHash, e.ContentHash},
			{"repo", got.Repo, proj},
			{"machine_id", got.MachineID, s.machineID},
			{"top_type", got.TopType, "memory"},
			{"kind (the pushed subtype)", got.Kind, e.Kind},
			{"action", got.Action, e.Kind},
			// The kit's title travels as the push's summary, its summary as the
			// narrative (limits.go): the read type must give both back.
			{"title", got.Title, e.Title},
			{"narrative", got.Narrative, e.Summary},
			{"body", got.Body, e.Body},
		} {
			if f.got != f.want {
				t.Errorf("%s = %q, want %q", f.name, f.got, f.want)
			}
		}
		if strings.Join(got.Tags, ",") != strings.Join(e.Tags, ",") {
			t.Errorf("tags = %v, want %v", got.Tags, e.Tags)
		}
		if !sameInstant(got.CreatedAt, e.CreatedAt) {
			t.Errorf("created_at = %q, want %q", got.CreatedAt, e.CreatedAt)
		}
		if got.SupersededBy != "" {
			t.Errorf("superseded_by = %q on a fresh entry: only a server sets it, and nothing superseded this", got.SupersededBy)
		}
	})

	s.sub(t, "machine-label-is-the-node-registrys", func(t *testing.T) {
		// cockpitapi doc.go: the label of a hit or an entry is the node registry's
		// current label for its machine_id; the machine_label a pusher sends is not
		// used for display.
		if !s.has(cockpitapi.CapabilityFleetNodes) {
			s.skip(t, needs(cockpitapi.CapabilityFleetNodes))
		}
		nodes := s.machineClient()
		registry := s.uniq("registry")
		if err := nodes.PushNode(s.ctx(t), s.nodeRequest(registry, []string{"label-repo"}, false)); err != nil {
			t.Fatal(err)
		}
		term := s.term("lb")
		e := s.newEntry(s.uniq("m"), s.uniq("mem"), term)
		push(t, e) // the client pushes its own machine_label (label), which is not the registry's
		if got := entry(t, e.ID); got.MachineLabel != registry {
			t.Errorf("entry machine_label = %q, want the registry's %q (the pusher sent %q)", got.MachineLabel, registry, label)
		}
		hit, ok := find(search(t, term, "", 10), e.ID)
		if !ok {
			t.Fatal("the entry is not found by search")
		}
		if hit.MachineLabel != registry {
			t.Errorf("hit machine_label = %q, want the registry's %q", hit.MachineLabel, registry)
		}
		// The registry's label is the current one: a later node push changes what an
		// older entry shows.
		later := s.uniq("registry-later")
		if err := nodes.PushNode(s.ctx(t), s.nodeRequest(later, []string{"label-repo"}, false)); err != nil {
			t.Fatal(err)
		}
		if got := entry(t, e.ID); got.MachineLabel != later {
			t.Errorf("entry machine_label = %q after the machine's label changed, want %q", got.MachineLabel, later)
		}
	})

	s.sub(t, "machine-without-a-registry-record-has-no-label", func(t *testing.T) {
		s.skip(t, skipNoRegistrylessMachine)
	})

	s.sub(t, "push-is-an-upsert-by-id", func(t *testing.T) {
		term := s.term("up")
		e := s.newEntry(s.uniq("m"), s.uniq("mem"), term)
		p := s.pushEntry(e, "")
		// The route answers 201 for a new entry and 200 otherwise (routes.go).
		if r := s.rawPushMemory(t, p); r.Status != http.StatusCreated {
			t.Fatalf("a new entry answered %d, want 201: %s", r.Status, clip(r.Body))
		}
		if r := s.rawPushMemory(t, p); r.Status != http.StatusOK {
			t.Errorf("an unchanged repeat answered %d, want 200", r.Status)
		}
		// An entry with the same id and another body is an update, even when the
		// pusher sends the same content_hash: the hash is opaque to a server, which
		// "must not use it to decide that a push changed nothing" (doc.go). The ADR's
		// route table says the opposite ("same content_hash is a 2xx no-op"); the
		// code contract is what the client and server compile against.
		changed := p
		changed.Body = p.Body + " (edited)"
		if r := s.rawPushMemory(t, changed); r.Status != http.StatusOK {
			t.Fatalf("an update answered %d, want 200: %s", r.Status, clip(r.Body))
		}
		if got := entry(t, e.ID); got.Body != changed.Body {
			t.Errorf("the entry kept body %q after an update with the same content_hash, want %q", got.Body, changed.Body)
		}
		// And a changed hash is of course an update too.
		changed.ContentHash = hashOf("another")
		changed.Body = "third body"
		if r := s.rawPushMemory(t, changed); r.Status != http.StatusOK {
			t.Fatalf("an update answered %d", r.Status)
		}
		got := entry(t, e.ID)
		if got.Body != "third body" || got.ContentHash != changed.ContentHash {
			t.Errorf("entry after update = body %q hash %q", got.Body, got.ContentHash)
		}
		// Updating must not duplicate: one hit for the term.
		if hits := search(t, term, "", 10); len(hits) > 1 {
			t.Errorf("%d hits for an entry pushed three times", len(hits))
		}
	})

	s.sub(t, "search-finds-by-project-and-limit", func(t *testing.T) {
		term := s.term("sr")
		projA, projB := s.uniq("sra"), s.uniq("srb")
		a, b := s.newEntry(s.uniq("a"), projA, term), s.newEntry(s.uniq("b"), projB, term)
		push(t, a)
		push(t, b)

		hits := search(t, term, "", 10)
		ha, okA := find(hits, a.ID)
		hb, okB := find(hits, b.ID)
		if !okA || !okB || len(hits) != 2 {
			t.Fatalf("search without a project found %v, want exactly %s and %s", hitIDs(hits), a.ID, b.ID)
		}
		if ha.Repo != projA || hb.Repo != projB {
			t.Errorf("hit repos = %q, %q", ha.Repo, hb.Repo)
		}
		if ha.Title != a.Title || ha.ContentHash != a.ContentHash || ha.MachineID != s.machineID {
			t.Errorf("hit does not match the pushed entry: %+v", ha)
		}

		onlyA := search(t, term, projA, 10)
		if len(onlyA) != 1 || onlyA[0].ID != a.ID {
			t.Errorf("search in %s found %v, want only %s", projA, hitIDs(onlyA), a.ID)
		}
		if got := search(t, term, "", 1); len(got) != 1 {
			t.Errorf("limit 1 returned %d hits", len(got))
		}
		if got := search(t, s.term("none"), "", 10); len(got) != 0 {
			t.Errorf("a term nothing contains found %v", hitIDs(got))
		}
		if got := search(t, term, s.uniq("no-such-project"), 10); len(got) != 0 {
			t.Errorf("a project with no entries found %v", hitIDs(got))
		}
	})

	s.sub(t, "search-matches-the-body", func(t *testing.T) {
		term := s.term("bd")
		e := s.newEntry(s.uniq("m"), s.uniq("mem"), "plain")
		e.Body = "the only place the word " + term + " appears"
		e.ContentHash = hashOf(e.Body)
		push(t, e)
		if _, ok := find(search(t, term, "", 10), e.ID); !ok {
			t.Errorf("a full-text search (memory.search.fts) did not find a word that is in the body only")
		}
	})

	s.sub(t, "search-never-fails-on-arbitrary-text", func(t *testing.T) {
		// q is whatever the user typed. Whatever a server's query syntax is, text it
		// cannot parse is not a server fault.
		for _, q := range []string{`"unbalanced`, `a OR`, `*`, `(`, `NEAR(a`, `title: x`, `foo-bar`, `ünï`, `a AND NOT`, `'`, `\`, strings.Repeat("word ", 100)} {
			_, err := s.readClient().SearchFleetMemory(s.ctx(t), q, "", 5)
			var ae *cockpit.APIError
			switch {
			case err == nil:
			case errors.As(err, &ae) && ae.StatusCode < 500:
				// Text the server cannot use may be a 4xx; it is not a fault of the server.
			default:
				t.Errorf("q=%q failed: %v", clip([]byte(q)), err)
			}
		}
	})

	s.sub(t, "truncated-hit-points-to-the-whole-entry", func(t *testing.T) {
		term := s.term("tr")
		long := s.newEntry(s.uniq("long"), s.uniq("mem"), term)
		long.Summary = term + " " + strings.Repeat("narrative ", cockpitapi.MemoryMaxNarrativeBytes/10)
		long.Summary = long.Summary[:cockpitapi.MemoryMaxNarrativeBytes]
		long.Body = term + " " + strings.Repeat("body ", cockpitapi.MemoryMaxBodyBytes/5)
		long.Body = long.Body[:cockpitapi.MemoryMaxBodyBytes]
		long.ContentHash = hashOf(long.Summary + long.Body)
		short := s.newEntry(s.uniq("short"), s.uniq("mem"), term)
		push(t, long)
		push(t, short)

		hits := search(t, term, "", 10)
		hl, ok := find(hits, long.ID)
		if !ok {
			t.Fatalf("the long entry is not found: %v", hitIDs(hits))
		}
		hs, ok := find(hits, short.ID)
		if !ok {
			t.Fatalf("the short entry is not found: %v", hitIDs(hits))
		}
		// The marker says whether the server shortened this hit; it must agree with
		// what the hit holds, in both directions (FleetMemoryHit.Truncated).
		shortened := hl.Narrative != long.Summary || hl.Body != long.Body
		if shortened && !hl.Truncated {
			t.Errorf("the hit holds %d of %d narrative bytes and %d of %d body bytes but is not marked truncated", len(hl.Narrative), len(long.Summary), len(hl.Body), len(long.Body))
		}
		if hl.Truncated && !shortened {
			t.Errorf("the hit is marked truncated but holds the whole text")
		}
		if hs.Truncated || hs.Body != short.Body || hs.Narrative != short.Summary {
			t.Errorf("a short entry was shortened or marked truncated: %+v", hs)
		}
		t.Logf("long hit: narrative %d/%d bytes, body %d/%d bytes, truncated=%v", len(hl.Narrative), len(long.Summary), len(hl.Body), len(long.Body), hl.Truncated)
		// The entry by id is never shortened, so it is the way to the whole text.
		got := entry(t, long.ID)
		if got.Narrative != long.Summary || got.Body != long.Body {
			t.Errorf("the entry holds %d narrative and %d body bytes, want %d and %d (an entry is never shortened)", len(got.Narrative), len(got.Body), len(long.Summary), len(long.Body))
		}
	})

	s.sub(t, "fields-at-their-limits-are-stored-whole", func(t *testing.T) {
		e := s.newEntry(s.uniq("max"), padded("conf-"+s.run+"-max-", cockpitapi.MemoryMaxRepoBytes, "r"), s.term("mx"))
		e.Title = strings.Repeat("t", cockpitapi.MemoryMaxSummaryBytes)
		e.Summary = strings.Repeat("s", cockpitapi.MemoryMaxNarrativeBytes)
		e.Body = strings.Repeat("b", cockpitapi.MemoryMaxBodyBytes)
		e.Scope = strings.Repeat("c", cockpitapi.MemoryMaxOtherBytes)
		e.Runtime = strings.Repeat("r", cockpitapi.MemoryMaxOtherBytes)
		e.ThreadID = strings.Repeat("h", cockpitapi.MemoryMaxOtherBytes)
		e.Tags = nil
		for i := 0; i < cockpitapi.MemoryMaxTags; i++ {
			e.Tags = append(e.Tags, padded(string(rune('a'+i%26))+"-", cockpitapi.MemoryMaxTagBytes, "g"))
		}
		e.ContentHash = hashOf("max")
		push(t, e)
		got := entry(t, e.ID)
		for _, f := range []struct {
			name      string
			got, want int
		}{
			{"title", len(got.Title), len(e.Title)}, {"narrative", len(got.Narrative), len(e.Summary)},
			{"body", len(got.Body), len(e.Body)}, {"repo", len(got.Repo), len(e.Project)},
			{"tags", len(got.Tags), len(e.Tags)},
		} {
			if f.got != f.want {
				t.Errorf("%s: stored %d, sent %d (a server never truncates what it stores)", f.name, f.got, f.want)
			}
		}
		for i, tag := range got.Tags {
			if i < len(e.Tags) && tag != e.Tags[i] {
				t.Errorf("tag %d changed", i)
			}
		}
	})

	s.sub(t, "limits-count-decoded-bytes-not-encoded", func(t *testing.T) {
		e := s.newEntry(s.uniq("enc"), s.uniq("mem"), s.term("enc"))
		e.Body = strings.Repeat("<", cockpitapi.MemoryMaxBodyBytes)
		e.Title = strings.Repeat("&", cockpitapi.MemoryMaxSummaryBytes)
		e.ContentHash = hashOf("enc")
		push(t, e)
		got := entry(t, e.ID)
		if got.Body != e.Body || got.Title != e.Title {
			t.Errorf("escaped text came back as %d body and %d title bytes, want %d and %d", len(got.Body), len(got.Title), len(e.Body), len(e.Title))
		}
	})

	s.sub(t, "the-id-search-is-reserved", func(t *testing.T) {
		// "a memory id can never be the literal search" (ADR-0007 route table).
		e := s.newEntry("search", s.uniq("mem"), s.term("rs"))
		err := c.PushMemory(s.ctx(t), e)
		if err == nil {
			t.Fatal(`an entry with the id "search" was accepted`)
		}
		ae := refusedWith(t, err, 0)
		if ae.StatusCode < 400 || ae.StatusCode > 499 || ae.StatusCode == http.StatusUnauthorized {
			t.Errorf("status = %d, want a permanent refusal", ae.StatusCode)
		}
		dispositionOnly(t, err, cockpit.DeadLetter)
	})

	s.sub(t, "an-unknown-entry-is-404", func(t *testing.T) {
		_, err := c.GetMemoryEntry(s.ctx(t), s.uniq("absent"))
		refusedWith(t, err, http.StatusNotFound)
		// A 404 is also what a server that does not serve the route answers, so the
		// client's queue reads it as "not served" and stops.
		classified(t, err, cockpit.DeadLetter, cockpit.RowStop)
	})

	s.sub(t, "supersession", func(t *testing.T) {
		s.skip(t, skipSupersession)
	})
}

func hitIDs(hits []cockpitapi.FleetMemoryHit) []string {
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.ID
	}
	return out
}
