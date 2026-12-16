package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/store"
)

func TestOpenReadOnlyRejectsMutations(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ro-test.db")
	rw, err := store.OpenMemoryStore(dbPath)
	if err != nil {
		t.Fatalf("OpenMemoryStore: %v", err)
	}
	if _, err := rw.WriteEntry(context.Background(), store.Entry{Title: "Seed", Body: "ok"}); err != nil {
		t.Fatalf("WriteEntry: %v", err)
	}
	_ = rw.Close()

	beforeRaw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeSum := sha256.Sum256(beforeRaw)

	ro, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()

	var count int
	if err := ro.QueryRow(`SELECT COUNT(*) FROM entries;`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("read failed on ro db: count=%d err=%v", count, err)
	}
	if _, err := ro.Exec(`INSERT INTO entries (id, title, content_hash, created_at, updated_at) VALUES ('x','t','h','now','now');`); err == nil {
		t.Fatal("expected OpenReadOnly to reject write query")
	}

	afterRaw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(afterRaw) != beforeSum {
		t.Fatal("read-only DB file changed on disk")
	}
}

func TestMemoryStoreCRUDFTS5ScoringTamperAndThreads(t *testing.T) {
	ctx := context.Background()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatalf("OpenMemoryStore: %v", err)
	}
	defer mem.Close()

	// Verify any runtime string is accepted (no legacy CHECK constraint on runtime).
	th, err := mem.StartThread(ctx, store.Thread{Name: "Phase 2 rollout", Project: "ops-kit", Scope: "kit-baseline"})
	if err != nil {
		t.Fatalf("StartThread: %v", err)
	}

	oldDate := time.Now().UTC().Add(-60 * 24 * time.Hour).Format(time.RFC3339)
	freshDate := time.Now().UTC().Format(time.RFC3339)

	eOld, err := mem.WriteEntry(ctx, store.Entry{
		ID:            "ent-old-1111",
		Project:       "ops-kit",
		Scope:         "project",
		Runtime:       "antigravity",
		OriginMachine: "mac-studio",
		Kind:          "decision",
		Title:         "kebab-case token-budget rule",
		Summary:       "Older decision about foo-bar matching",
		Body:          "Detailed older rationale for foo-bar.",
		Tags:          []string{"foo-bar", "budget", "foo-bar"},
		ThreadID:      th.ID,
		Score:         1.0,
		CreatedAt:     oldDate,
		UpdatedAt:     oldDate,
	})
	if err != nil {
		t.Fatalf("WriteEntry old: %v", err)
	}
	eFresh, err := mem.WriteEntry(ctx, store.Entry{
		ID:        "ent-fresh-2222",
		Project:   "ops-kit",
		Scope:     "project",
		Runtime:   "hermes",
		Kind:      "decision",
		Title:     "foo-bar fresh architecture note",
		Summary:   "Newer decision with foo-bar",
		Body:      "Fresh rationale.",
		Tags:      []string{"foo-bar"},
		ThreadID:  th.ID,
		Score:     1.0,
		CreatedAt: freshDate,
		UpdatedAt: freshDate,
	})
	if err != nil {
		t.Fatalf("WriteEntry fresh: %v", err)
	}

	// Search with FTS5-hostile punctuation and uppercase boolean operators must not error.
	hits, err := mem.Search(ctx, store.SearchFilter{
		Query:    `foo-bar AND "NOT"* OR`,
		ThreadID: th.ID,
		Tag:      "foo-bar",
	})
	if err != nil {
		t.Fatalf("Search with punctuation failed: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits, got %d (%+v)", len(hits), hits)
	}
	// Specific term "budget" narrows to eOld only.
	budgetHits, err := mem.Search(ctx, store.SearchFilter{Query: "budget"})
	if err != nil || len(budgetHits) != 1 || budgetHits[0].ID != eOld.ID {
		t.Fatalf("expected only eOld for 'budget', got %+v (err=%v)", budgetHits, err)
	}
	// Go recency decay must rank fresh entry strictly above 60-day-old entry with equal base score.
	if hits[0].ID != eFresh.ID || hits[1].ID != eOld.ID || hits[0].EffectiveScore <= hits[1].EffectiveScore {
		t.Fatalf("recency scoring ordering mismatch: %+v", hits)
	}

	// Unique prefix hydration succeeds; ambiguous prefix returns ErrAmbiguousPrefix.
	got, err := mem.GetEntry(ctx, "ent-fresh")
	if err != nil {
		t.Fatalf("GetEntry prefix: %v", err)
	}
	if got.ID != eFresh.ID || got.Tampered {
		t.Fatalf("unexpected GetEntry result: %+v", got)
	}
	if _, err := mem.GetEntry(ctx, "ent-"); !errors.Is(err, store.ErrAmbiguousPrefix) {
		t.Fatalf("expected ErrAmbiguousPrefix for 'ent-', got %v", err)
	}

	// Negative control: raw SQL tamper flips Tampered=true on read instead of hiding or trusting blindly.
	if _, err := mem.DB().Exec(`UPDATE entries SET body = 'tampered payload' WHERE id = ?;`, eFresh.ID); err != nil {
		t.Fatal(err)
	}
	tampered, err := mem.GetEntry(ctx, eFresh.ID)
	if err != nil {
		t.Fatalf("GetEntry tampered: %v", err)
	}
	if !tampered.Tampered {
		t.Fatal("expected Tampered=true when body diverges from stored content_hash")
	}

	// Thread lifecycle + checkpoint round-trip.
	closed, err := mem.CloseThread(ctx, th.ID[:8])
	if err != nil || closed.Status != "closed" || closed.ClosedAt == "" {
		t.Fatalf("CloseThread failed: %+v, err=%v", closed, err)
	}
	reopened, err := mem.ReopenThread(ctx, th.ID[:8])
	if err != nil || reopened.Status != "active" || reopened.ClosedAt != "" {
		t.Fatalf("ReopenThread failed: %+v, err=%v", reopened, err)
	}

	if _, err := mem.SaveCheckpoint(ctx, store.Checkpoint{
		Project:     "ops-kit",
		Branch:      "feat/phase2",
		Summary:     "Built SQLite stores",
		NextActions: []string{"build migrate", "build mcp"},
		ThreadID:    th.ID,
	}); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	cp, err := mem.LatestCheckpoint(ctx, "ops-kit", "feat/phase2")
	if err != nil || cp == nil || cp.Summary != "Built SQLite stores" || len(cp.NextActions) != 2 {
		t.Fatalf("LatestCheckpoint unexpected: %+v, err=%v", cp, err)
	}

	// Verify UnsyncedEntries and MarkEntrySynced.
	unsynced, err := mem.UnsyncedEntries(ctx, 10)
	if err != nil || len(unsynced) != 2 {
		t.Fatalf("UnsyncedEntries = %d, err=%v", len(unsynced), err)
	}
	if err := mem.MarkEntrySynced(ctx, eOld.ID, ""); err != nil {
		t.Fatalf("MarkEntrySynced: %v", err)
	}
	unsynced2, err := mem.UnsyncedEntries(ctx, 10)
	if err != nil || len(unsynced2) != 1 {
		t.Fatalf("UnsyncedEntries after mark = %d, err=%v", len(unsynced2), err)
	}

	// M7: Updating an already-synced entry clears synced_at so it re-queues for push.
	eOld.Summary = "Updated summary requiring fleet re-push"
	eOld.SyncedAt = ""
	if _, err := mem.WriteEntry(ctx, eOld); err != nil {
		t.Fatalf("WriteEntry update: %v", err)
	}
	unsynced3, err := mem.UnsyncedEntries(ctx, 10)
	if err != nil || len(unsynced3) != 2 {
		t.Fatalf("expected WriteEntry update to clear synced_at, got %d unsynced", len(unsynced3))
	}

	// M7: Soft-deleted rows are excluded from resolvePrefixID in GetEntry.
	if _, err := mem.WriteEntry(ctx, store.Entry{
		ID: "pref-row-live", Title: "Live Pref", Body: "live",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{
		ID: "pref-row-dead", Title: "Dead Pref", Body: "dead", DeletedAt: freshDate,
	}); err != nil {
		t.Fatal(err)
	}
	gotLive, err := mem.GetEntry(ctx, "pref-row-")
	if err != nil || gotLive.ID != "pref-row-live" {
		t.Fatalf("expected soft-deleted prefix ignored, got (%+v, %v)", gotLive, err)
	}

	// M7: Equal-age stronger BM25 match beats weaker match.
	if _, err := mem.WriteEntry(ctx, store.Entry{
		ID: "bm25-weak", Title: "Unrelated note", Summary: "Mentions quarkspin once", Body: "filler text", CreatedAt: freshDate, UpdatedAt: freshDate,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{
		ID: "bm25-strong", Title: "quarkspin quarkspin design", Summary: "quarkspin architecture", Body: "quarkspin details quarkspin", CreatedAt: freshDate, UpdatedAt: freshDate,
	}); err != nil {
		t.Fatal(err)
	}
	bmHits, err := mem.Search(ctx, store.SearchFilter{Query: "quarkspin"})
	if err != nil || len(bmHits) != 2 || bmHits[0].ID != "bm25-strong" {
		t.Fatalf("expected strong BM25 match first, got %+v (err=%v)", bmHits, err)
	}
	_ = hex.EncodeToString
}

func TestMessageStoreBusV2CASFencingStalePoisonAndPurge(t *testing.T) {
	ctx := context.Background()
	bus, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatalf("OpenMessageStore: %v", err)
	}
	defer bus.Close()

	// Concurrent CAS race: 10 goroutines claim the same unread message; strictly 1 must win.
	raceMsg, err := bus.Send(ctx, store.Message{
		ID:          "msg-race-0001",
		FromProject: "hub",
		ToProject:   "ops-kit",
		Subject:     "Claim race test",
		Body:        "Line 1\nLine 2",
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	var winners atomic.Int32
	var casLosses atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := bus.Claim(ctx, raceMsg.ID, fmt.Sprintf("agent-%d", n), 60)
			if err == nil {
				winners.Add(1)
			} else if errors.Is(err, store.ErrAlreadyClaimed) {
				casLosses.Add(1)
			} else {
				t.Errorf("unexpected Claim error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if winners.Load() != 1 || casLosses.Load() != 9 {
		t.Fatalf("expected 1 winner & 9 ErrAlreadyClaimed, got winners=%d losses=%d", winners.Load(), casLosses.Load())
	}

	got, err := bus.Get(ctx, "msg-race")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	owner := got.ClaimedBy

	// Claimant fencing negative control: another agent cannot Complete or Release.
	if _, err := bus.Complete(ctx, got.ID, "intruder", "steal"); !errors.Is(err, store.ErrNotClaimant) {
		t.Fatalf("expected ErrNotClaimant on foreign Complete, got %v", err)
	}
	if _, err := bus.Release(ctx, got.ID, "intruder"); !errors.Is(err, store.ErrNotClaimant) {
		t.Fatalf("expected ErrNotClaimant on foreign Release, got %v", err)
	}

	// Simulate expired lease: Inbox must flag StaleLease=true (report-only) without auto-reverting status!
	pastLease := time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
	if _, err := bus.DB().Exec(`UPDATE messages SET lease_until = ? WHERE id = ?;`, pastLease, got.ID); err != nil {
		t.Fatal(err)
	}
	inbox, err := bus.Inbox(ctx, store.InboxFilter{Project: "ops-kit"})
	if err != nil || len(inbox) != 1 {
		t.Fatalf("Inbox failed: %+v, err=%v", inbox, err)
	}
	if !inbox[0].StaleLease || inbox[0].Status != "in_progress" {
		t.Fatalf("expected report-only StaleLease=true & status=in_progress, got %+v", inbox[0])
	}

	// M6: Inbox supports status="open".
	openRows, err := bus.Inbox(ctx, store.InboxFilter{Project: "ops-kit", Status: "open"})
	if err != nil || len(openRows) != 1 || !openRows[0].StaleLease {
		t.Fatalf("Inbox(status=open) failed: %+v, err=%v", openRows, err)
	}

	// M6: Widen-on-stale lets another agent release an expired lease and clears read_at.
	if _, err := bus.MarkRead(ctx, got.ID); err != nil {
		t.Fatalf("MarkRead before stale release: %v", err)
	}
	if relStale, err := bus.Release(ctx, got.ID, "rescuer"); err != nil || relStale.Status != "unread" || relStale.ReadAt != "" {
		t.Fatalf("expected stale release to succeed & clear read_at, got (%+v, %v)", relStale, err)
	}
	if _, err := bus.Claim(ctx, got.ID, owner, 60); err != nil {
		t.Fatalf("re-claim after stale release: %v", err)
	}

	// Owner release x2 increments attempts to 3 and trips Poison flag.
	for i := 0; i < 2; i++ {
		if _, err := bus.Release(ctx, got.ID, owner); err != nil {
			t.Fatalf("Release %d: %v", i, err)
		}
		if i == 0 {
			claimed, err := bus.Claim(ctx, got.ID, owner, 60)
			if err != nil {
				t.Fatalf("re-claim %d: %v", i, err)
			}
			owner = claimed.ClaimedBy
		}
	}
	afterPoison, err := bus.Get(ctx, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterPoison.Attempts != 3 || !afterPoison.Poison || afterPoison.Status != "unread" {
		t.Fatalf("expected Poison=true Attempts=3 unread, got %+v", afterPoison)
	}

	// MarkRead preserves status='unread'.
	marked, err := bus.MarkRead(ctx, got.ID)
	if err != nil || marked.ReadAt == "" || marked.Status != "unread" {
		t.Fatalf("MarkRead mutated unexpected fields: %+v, err=%v", marked, err)
	}

	// M6: Terminal replay via Release clears read_at & reopens; Complete preserves existing last_error.
	if _, err := bus.Fail(ctx, got.ID, "", "prior error note"); err != nil {
		t.Fatalf("Fail: %v", err)
	}
	if relTerm, err := bus.Release(ctx, got.ID, "replayer"); err != nil || relTerm.Status != "unread" || relTerm.ReadAt != "" || relTerm.LastError != "prior error note" {
		t.Fatalf("expected terminal replay to preserve last_error and clear read_at, got (%+v, %v)", relTerm, err)
	}
	if doneMsg, err := bus.Complete(ctx, got.ID, "", "completion note"); err != nil || doneMsg.LastError != "prior error note" {
		t.Fatalf("expected Complete not to overwrite last_error, got (%+v, %v)", doneMsg, err)
	}
	if _, err := bus.Release(ctx, got.ID, "replayer"); err != nil {
		t.Fatalf("reopen for PurgeExpired check: %v", err)
	}

	// Presence & peers.
	if err := bus.UpsertPresence(ctx, store.Presence{
		SessionID: "sess-1", Project: "ops-kit", Runtime: "codex", AgentName: "builder",
	}); err != nil {
		t.Fatalf("UpsertPresence: %v", err)
	}
	peers, err := bus.ListPeers(ctx, 120, "")
	if err != nil || len(peers) != 1 || peers[0].AgentName != "builder" {
		t.Fatalf("ListPeers unexpected: %+v, err=%v", peers, err)
	}

	// Complete + MarkSynced + PurgeExpired.
	if _, err := bus.Complete(ctx, got.ID, "", "finished"); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	oldCompleted := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)
	if _, err := bus.DB().Exec(`UPDATE messages SET completed_at = ? WHERE id = ?;`, oldCompleted, got.ID); err != nil {
		t.Fatal(err)
	}
	// When includeUnsynced=false and synced_at IS NULL, PurgeExpired preserves unsynced outbox row.
	n0, err := bus.PurgeExpired(ctx, time.Now().UTC().Add(-24*time.Hour), false)
	if err != nil || n0 != 0 {
		t.Fatalf("expected 0 purged while unsynced, got %d (err=%v)", n0, err)
	}
	if err := bus.MarkSynced(ctx, got.ID, ""); err != nil {
		t.Fatalf("MarkSynced: %v", err)
	}
	n1, err := bus.PurgeExpired(ctx, time.Now().UTC().Add(-24*time.Hour), false)
	if err != nil || n1 != 1 {
		t.Fatalf("expected 1 purged after synced, got %d (err=%v)", n1, err)
	}
	_ = strings.TrimSpace
}

func TestMemoryUnsyncedPartialIndexExists(t *testing.T) {
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatalf("OpenMemoryStore: %v", err)
	}
	defer mem.Close()

	var idxSQL string
	err = mem.DB().QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_entries_unsynced';`).Scan(&idxSQL)
	if err != nil {
		t.Fatalf("query idx_entries_unsynced: %v", err)
	}
	if !strings.Contains(idxSQL, "synced_at IS NULL") || !strings.Contains(idxSQL, "deleted_at IS NULL") {
		t.Fatalf("unexpected partial index SQL: %s", idxSQL)
	}
}

func TestMemoryPromoteAndV2SchemaMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy-v1-memory.db")

	// Simulate an existing pre-promotion v2 memory.db without promoted_to/promoted_at columns.
	rawDB, err := store.OpenDB(dbPath)
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE entries (
			id TEXT PRIMARY KEY,
			project TEXT NOT NULL DEFAULT '',
			scope TEXT NOT NULL DEFAULT 'project',
			runtime TEXT NOT NULL DEFAULT 'unknown',
			origin_machine TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'note',
			title TEXT NOT NULL,
			summary TEXT NOT NULL DEFAULT '',
			body TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '[]',
			thread_id TEXT,
			score REAL NOT NULL DEFAULT 1.0,
			content_hash TEXT NOT NULL,
			synced_at TEXT,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			deleted_at TEXT
		);
		CREATE VIRTUAL TABLE entries_fts USING fts5(entry_id UNINDEXED, title, summary, body, tags_text);
	`)
	if err != nil {
		t.Fatalf("seed legacy schema: %v", err)
	}
	hash := store.CanonicalEntryHash("Legacy rule", "Keep it pure Go", "Full body")
	_, err = rawDB.Exec(`
		INSERT INTO entries (id, project, scope, runtime, kind, title, summary, body, content_hash, created_at, updated_at)
		VALUES ('prom-entry-1111', 'ops-kit', 'project', 'claude', 'decision', 'Legacy rule', 'Keep it pure Go', 'Full body', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
		INSERT INTO entries_fts (entry_id, title, summary, body, tags_text)
		VALUES ('prom-entry-1111', 'Legacy rule', 'Keep it pure Go', 'Full body', '');
	`, hash)
	if err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}
	_ = rawDB.Close()

	// Opening via OpenMemoryStore upgrades columns idempotently without losing or tampering rows.
	mem, err := store.OpenMemoryStore(dbPath)
	if err != nil {
		t.Fatalf("OpenMemoryStore upgrade: %v", err)
	}
	defer mem.Close()

	got, err := mem.PromoteEntry(ctx, "prom-entry", "docs/architecture.md")
	if err != nil {
		t.Fatalf("PromoteEntry prefix: %v", err)
	}
	if got.PromotedTo != "docs/architecture.md" || got.PromotedAt == "" || got.Tampered {
		t.Fatalf("unexpected promoted entry: %+v", got)
	}

	// Re-writing the entry without PromotedTo preserves existing promotion metadata.
	got.PromotedTo = ""
	got.PromotedAt = ""
	if _, err := mem.WriteEntry(ctx, got); err != nil {
		t.Fatalf("WriteEntry update: %v", err)
	}
	reloaded, err := mem.GetEntry(ctx, got.ID)
	if err != nil || reloaded.PromotedTo != "docs/architecture.md" || reloaded.PromotedAt == "" {
		t.Fatalf("expected promotion metadata preserved on WriteEntry, got (%+v, %v)", reloaded, err)
	}

	hits, err := mem.Search(ctx, store.SearchFilter{Query: "Legacy"})
	if err != nil || len(hits) != 1 || hits[0].PromotedTo != "docs/architecture.md" {
		t.Fatalf("expected Search index to expose PromotedTo, got (%+v, %v)", hits, err)
	}

	// Empty or multiline target_doc must fail.
	if _, err := mem.PromoteEntry(ctx, got.ID, "   "); err == nil {
		t.Fatal("expected empty target_doc error")
	}
	if _, err := mem.PromoteEntry(ctx, got.ID, "bad\npath.md"); err == nil {
		t.Fatal("expected multiline target_doc error")
	}
}

func TestMessageStoreInboxReadAtFiltering(t *testing.T) {
	ctx := context.Background()
	bus, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatalf("OpenMessageStore: %v", err)
	}
	defer func() { _ = bus.Close() }()

	mUnread, err := bus.Send(ctx, store.Message{
		ID:          "msg-unread-0001",
		FromProject: "hub",
		ToProject:   "ops-kit",
		Subject:     "Still unread",
	})
	if err != nil {
		t.Fatalf("Send unread: %v", err)
	}
	mRead, err := bus.Send(ctx, store.Message{
		ID:          "msg-read-0002",
		FromProject: "hub",
		ToProject:   "ops-kit",
		Subject:     "Marked read",
	})
	if err != nil {
		t.Fatalf("Send read: %v", err)
	}
	if _, err := bus.MarkRead(ctx, mRead.ID); err != nil {
		t.Fatalf("MarkRead: %v", err)
	}

	// Both Status:"unread" and Status:"open" exclude read rows when IncludeRead=false.
	for _, st := range []string{"", "unread", "open"} {
		rows, err := bus.Inbox(ctx, store.InboxFilter{Project: "ops-kit", Status: st, IncludeRead: false})
		if err != nil {
			t.Fatalf("Inbox(status=%q, includeRead=false): %v", st, err)
		}
		if len(rows) != 1 || rows[0].ID != mUnread.ID {
			t.Fatalf("Inbox(status=%q, includeRead=false) = %+v, want only %s", st, rows, mUnread.ID)
		}
	}

	// IncludeRead=true returns both rows and exposes ReadAt on the marked row.
	for _, st := range []string{"unread", "open"} {
		rows, err := bus.Inbox(ctx, store.InboxFilter{Project: "ops-kit", Status: st, IncludeRead: true})
		if err != nil {
			t.Fatalf("Inbox(status=%q, includeRead=true): %v", st, err)
		}
		if len(rows) != 2 {
			t.Fatalf("Inbox(status=%q, includeRead=true) got %d rows, want 2 (%+v)", st, len(rows), rows)
		}
		foundRead := false
		for _, r := range rows {
			if r.ID == mRead.ID {
				foundRead = true
				if r.ReadAt == "" {
					t.Fatalf("expected ReadAt != '' for %s under status=%q includeRead=true", mRead.ID, st)
				}
			}
		}
		if !foundRead {
			t.Fatalf("missing read row %s under status=%q includeRead=true", mRead.ID, st)
		}
	}
}

// Entries with the same text rank by recency, then by id: one created a second
// later outranks the other whatever its id, and two created in the same second
// rank by id. Both halves are deterministic for stored timestamps; a test that
// seeds entries without a created_at gets a wall-clock one, which is what made
// the MCP parity golden flaky.
func TestSearchRanksEqualTextByCreatedAtThenID(t *testing.T) {
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close() })
	ctx := context.Background()
	for _, e := range []store.Entry{
		{ID: "z-older", CreatedAt: "2026-01-01T00:00:00Z"},
		{ID: "a-newer", CreatedAt: "2026-01-01T00:00:01Z"},
		{ID: "b-same-second", CreatedAt: "2026-01-01T00:00:01Z"},
		{ID: "a-same-second", CreatedAt: "2026-01-01T00:00:01Z"},
	} {
		e.Title, e.Summary, e.Body = "Rank probe", "equal text", "equal"
		if _, err := mem.WriteEntry(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := mem.Search(ctx, store.SearchFilter{Query: "probe", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, h := range got {
		ids = append(ids, h.ID)
	}
	want := []string{"a-newer", "a-same-second", "b-same-second", "z-older"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("order = %v, want %v", ids, want)
	}
}

// More entries tie than the candidate cutoff holds (100 for a small limit): the
// rows the SQL LIMIT drops must be decided by id, not by scan order, or the final
// ranking is of an arbitrary candidate set. Entries are written in descending id
// order, so a scan-order cutoff would drop the smallest id, which the (score,
// created_at, id) order ranks first.
func TestSearchCandidateCutoffDropsTheLargestIDsOfATie(t *testing.T) {
	for _, query := range []string{"cutoff probe", ""} {
		t.Run("query="+query, func(t *testing.T) {
			mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mem.Close() })
			ctx := context.Background()
			const n = 101
			for i := n - 1; i >= 0; i-- {
				e := store.Entry{ID: fmt.Sprintf("id-%03d", i), CreatedAt: "2026-01-01T00:00:00Z"}
				e.Title, e.Summary, e.Body = "Cutoff probe", "equal text", "equal"
				if _, err := mem.WriteEntry(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			got, err := mem.Search(ctx, store.SearchFilter{Query: query, Limit: 1})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].ID != "id-000" {
				var ids []string
				for _, h := range got {
					ids = append(ids, h.ID)
				}
				t.Errorf("top hit of %d equal entries = %v, want id-000", n, ids)
			}
		})
	}
}
