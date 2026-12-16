package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/store"
)

// An existing messages.db (schema version 1, no refusal columns) opens, keeps
// its rows, gains the columns and records migration 2; opening again is a no-op.
func TestMessageStoreMigratesToTheRefusedState(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "messages.db")
	raw, err := store.OpenDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`
		CREATE TABLE messages (
			id TEXT PRIMARY KEY, from_project TEXT NOT NULL DEFAULT '', to_project TEXT NOT NULL,
			from_session TEXT NOT NULL DEFAULT '', machine_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'note', subject TEXT NOT NULL, body TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL, read_at TEXT, synced_at TEXT,
			status TEXT NOT NULL DEFAULT 'unread' CHECK (status IN ('unread','in_progress','done','failed')),
			to_agent TEXT NOT NULL DEFAULT '', from_agent TEXT NOT NULL DEFAULT '', claimed_by TEXT NOT NULL DEFAULT '',
			claimed_at TEXT, lease_until TEXT, completed_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT ''
		);
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations VALUES (1, 'v2_initial_messages', '2026-01-01T00:00:00Z');
		INSERT INTO messages (id, to_project, subject, machine_id, created_at) VALUES ('old-1', 'ops-kit', 'queued before', 'my-host', '2026-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	_ = raw.Close()

	for i := 0; i < 2; i++ { // the second open must be a no-op
		ms, err := store.OpenMessageStore(dbPath)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		pending, err := ms.UnsyncedOutbox(ctx, 10)
		if err != nil || len(pending) != 1 || pending[0].ID != "old-1" || pending[0].MachineID != "my-host" {
			t.Fatalf("open %d: outbox = (%+v, %v), want the old row intact", i, pending, err)
		}
		var n int
		if err := ms.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 2 AND name = 'v2_messages_refusal';`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("open %d: migration 2 recorded %d time(s) (%v), want once", i, n, err)
		}
		_ = ms.Close()
	}
}

func TestMemoryStoreMigratesToTheRefusedState(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "memory.db")
	// A store at schema version 2 (promotion columns, no refusal columns).
	mem, err := store.OpenMemoryStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "kept"}); err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"refused_at", "refused_status", "refused_reason"} {
		if _, err := mem.DB().Exec(`ALTER TABLE entries DROP COLUMN ` + col + `;`); err != nil {
			t.Fatalf("drop %s: %v", col, err)
		}
	}
	if _, err := mem.DB().Exec(`DELETE FROM schema_migrations WHERE version = 3;`); err != nil {
		t.Fatal(err)
	}
	_ = mem.Close()

	for i := 0; i < 2; i++ {
		mem, err := store.OpenMemoryStore(dbPath)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		got, err := mem.UnsyncedEntries(ctx, 10)
		if err != nil || len(got) != 1 || got[0].ID != "e1" {
			t.Fatalf("open %d: unsynced = (%+v, %v), want e1", i, got, err)
		}
		_ = mem.Close()
	}
}

func TestMessageRefusedStateLeavesTheOutboxAndSurvivesPurge(t *testing.T) {
	ctx := context.Background()
	ms, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()
	for _, id := range []string{"a", "b"} {
		if _, err := ms.Send(ctx, store.Message{ID: id, ToProject: "p", Subject: "s"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ms.MarkRefused(ctx, "a", 413, "HTTP 413: too big"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ms.UnsyncedOutbox(ctx, 10); len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("outbox = %+v, want only b", got)
	}
	list, total, err := ms.Refused(ctx, 10)
	if err != nil || total != 1 || list[0].ID != "a" || list[0].Status != 413 || list[0].Reason != "HTTP 413: too big" {
		t.Fatalf("Refused = (%+v, %d, %v)", list, total, err)
	}
	// The header the inbox lists carries the state.
	headers, err := ms.Inbox(ctx, store.InboxFilter{Project: "p", Status: "all"})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range headers {
		if (h.ID == "a") != (h.RefusedAt != "") || (h.ID == "a" && (h.RefusedStatus != 413 || h.RefusedReason == "")) {
			t.Fatalf("header %+v does not carry the refused state", h)
		}
	}
	// A finished, refused row is never purged: it was never delivered.
	if _, err := ms.Send(ctx, store.Message{ID: "c", ToProject: "p", Subject: "s"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Complete(ctx, "c", "agent", "n"); err != nil {
		t.Fatal(err)
	}
	if err := ms.MarkRefused(ctx, "c", 400, "HTTP 400: x"); err != nil {
		t.Fatal(err)
	}
	if n, err := ms.PurgeExpired(ctx, time.Now().Add(time.Hour), false); err != nil || n != 0 {
		t.Fatalf("PurgeExpired removed %d row(s) (%v), want 0: a refused row is the only copy", n, err)
	}
	// A synced row cannot be marked refused.
	if err := ms.MarkSynced(ctx, "b", ""); err != nil {
		t.Fatal(err)
	}
	if err := ms.MarkRefused(ctx, "b", 400, "late"); err == nil {
		t.Fatal("MarkRefused of a delivered row succeeded")
	}
}

func TestMemoryRefusedStateLeavesTheQueueAndIsClearedByARewrite(t *testing.T) {
	ctx := context.Background()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	e, err := mem.WriteEntry(ctx, store.Entry{ID: "big", Title: "t", Body: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "next", Title: "t2"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.MarkEntryRefused(ctx, "big", 0, "memory entry body is too long"); err != nil {
		t.Fatal(err)
	}
	if got, _ := mem.UnsyncedEntries(ctx, 10); len(got) != 1 || got[0].ID != "next" {
		t.Fatalf("unsynced = %+v, want only next", got)
	}
	list, total, err := mem.RefusedEntries(ctx, 10)
	if err != nil || total != 1 || list[0].ID != "big" || list[0].Reason == "" {
		t.Fatalf("RefusedEntries = (%+v, %d, %v)", list, total, err)
	}
	// The local entry itself is untouched.
	if got, err := mem.GetEntry(ctx, "big"); err != nil || got.Body != "b" {
		t.Fatalf("local entry = (%+v, %v)", got, err)
	}
	// Writing it again (a corrected entry) queues it afresh.
	e.Body = "shorter"
	if _, err := mem.WriteEntry(ctx, e); err != nil {
		t.Fatal(err)
	}
	if got, _ := mem.UnsyncedEntries(ctx, 10); len(got) != 2 {
		t.Fatalf("unsynced after rewrite = %+v, want both", got)
	}
	if _, total, _ := mem.RefusedEntries(ctx, 10); total != 0 {
		t.Fatalf("refused total after rewrite = %d, want 0", total)
	}
}

func TestReadDeliverySummaryIsReadOnlyAndTolerant(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	msgPath, memPath := filepath.Join(dir, "messages.db"), filepath.Join(dir, "memory.db")
	since := time.Now().Add(-7 * 24 * time.Hour)

	// Neither database exists: nothing refused or waiting, and nothing is created.
	if got := store.ReadDeliverySummary(msgPath, memPath, since); got.RefusedMessages != 0 || got.RefusedMemory != 0 || got.PendingMessages != 0 {
		t.Fatalf("missing databases = %+v", got)
	}
	if _, err := os.Stat(msgPath); err == nil {
		t.Fatal("ReadDeliverySummary created messages.db")
	}

	ms, _ := store.OpenMessageStore(msgPath)
	mem, _ := store.OpenMemoryStore(memPath)
	_, _ = ms.Send(ctx, store.Message{ID: "m-1111111111", ToProject: "p", Subject: "s"})
	_, _ = ms.Send(ctx, store.Message{ID: "m-2222222222", ToProject: "p", Subject: "s"})
	_ = ms.MarkRefused(ctx, "m-1111111111", 400, "HTTP 400: nope")
	_, _ = mem.WriteEntry(ctx, store.Entry{ID: "e1", Title: "t"})
	_, _ = mem.WriteEntry(ctx, store.Entry{ID: "e2", Title: "t"})
	_ = mem.MarkEntryRefused(ctx, "e1", 0, "too long")
	_ = ms.Close()
	_ = mem.Close()

	got := store.ReadDeliverySummary(msgPath, memPath, since)
	if got.RefusedMessages != 1 || got.RefusedMemory != 1 || got.RefusedMessagesRecent != 1 || got.RefusedMemoryRecent != 1 ||
		got.PendingMessages != 1 || got.PendingMemory != 1 || got.OldestMessage.IsZero() || got.OldestMemory.IsZero() || len(got.Sample) != 2 {
		t.Fatalf("summary = %+v", got)
	}
	joined := strings.Join(got.Sample, "|")
	if !strings.Contains(joined, "message m-111111: HTTP 400: nope") || !strings.Contains(joined, "entry e1: too long") {
		t.Fatalf("sample = %q", joined)
	}

	// A window that starts after the refusal leaves the rows counted but not recent (S3).
	got = store.ReadDeliverySummary(msgPath, memPath, time.Now().Add(time.Hour))
	if got.RefusedMessages != 1 || got.RefusedMemory != 1 || got.RefusedMessagesRecent != 0 || got.RefusedMemoryRecent != 0 {
		t.Fatalf("older-than-window summary = %+v", got)
	}
}

func TestRequeueReturnsRefusedRowsToTheirQueues(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ms, _ := store.OpenMessageStore(filepath.Join(dir, "messages.db"))
	mem, _ := store.OpenMemoryStore(filepath.Join(dir, "memory.db"))
	defer ms.Close()
	defer mem.Close()
	for _, id := range []string{"a", "b", "c"} {
		_, _ = ms.Send(ctx, store.Message{ID: id, ToProject: "p", Subject: "s"})
		_ = ms.MarkRefused(ctx, id, 400, "no")
		_, _ = mem.WriteEntry(ctx, store.Entry{ID: id, Title: id})
		_ = mem.MarkEntryRefused(ctx, id, 400, "no")
	}
	if err := ms.Requeue(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := mem.RequeueEntry(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ms.UnsyncedOutbox(ctx, 10); len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("messages unsynced = %+v, want a", got)
	}
	// Only a refused, undelivered row can be requeued; a second call, an unknown id
	// and a delivered row are ErrNotFound.
	if err := ms.Requeue(ctx, "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("requeue of a queued row = %v, want ErrNotFound", err)
	}
	if err := mem.RequeueEntry(ctx, "zzz"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("requeue of an unknown id = %v, want ErrNotFound", err)
	}
	_ = ms.MarkSynced(ctx, "b", "")
	if err := ms.Requeue(ctx, "b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("requeue of a synced row = %v, want ErrNotFound", err)
	}
	if n, err := ms.RequeueRefused(ctx); err != nil || n != 1 { // c; b is synced, a already queued
		t.Fatalf("RequeueRefused = (%d, %v), want 1", n, err)
	}
	if n, err := mem.RequeueRefusedEntries(ctx); err != nil || n != 2 {
		t.Fatalf("RequeueRefusedEntries = (%d, %v), want 2", n, err)
	}
	// A requeued row carries no refusal any more.
	if _, total, _ := ms.Refused(ctx, 10); total != 0 {
		t.Fatalf("messages still refused: %d", total)
	}
}

// S-d: a store that predates the refused state, not yet migrated, still reports
// its unsynced rows as waiting, and reading it never migrates or writes it.
func TestReadDeliverySummaryCountsWaitingRowsOfAnUnmigratedStore(t *testing.T) {
	dir := t.TempDir()
	msgPath, memPath := filepath.Join(dir, "messages.db"), filepath.Join(dir, "memory.db")
	raw, err := store.OpenDB(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`
		CREATE TABLE messages (id TEXT PRIMARY KEY, to_project TEXT NOT NULL, machine_id TEXT NOT NULL DEFAULT '',
			subject TEXT NOT NULL, created_at TEXT NOT NULL, synced_at TEXT);
		INSERT INTO messages (id, to_project, subject, created_at) VALUES ('old-1', 'p', 's', '2026-01-01T00:00:00Z');
		INSERT INTO messages (id, to_project, subject, created_at) VALUES ('old-2', 'p', 's', '2026-02-01T00:00:00Z');
		INSERT INTO messages (id, to_project, subject, created_at, synced_at) VALUES ('old-3', 'p', 's', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	rawMem, err := store.OpenDB(memPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawMem.Exec(`
		CREATE TABLE entries (id TEXT PRIMARY KEY, title TEXT NOT NULL, created_at TEXT NOT NULL, synced_at TEXT, deleted_at TEXT);
		INSERT INTO entries (id, title, created_at) VALUES ('e-1', 't', '2026-03-01T00:00:00Z');
		INSERT INTO entries (id, title, created_at, deleted_at) VALUES ('e-2', 't', '2026-03-01T00:00:00Z', '2026-03-02T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawMem.Close()
	before := map[string][]byte{}
	for _, p := range []string{msgPath, memPath} {
		before[p], _ = os.ReadFile(p)
	}

	got := store.ReadDeliverySummary(msgPath, memPath, time.Now().Add(-7*24*time.Hour))
	if got.PendingMessages != 2 || got.PendingMemory != 1 || got.RefusedMessages != 0 || got.RefusedMemory != 0 {
		t.Fatalf("summary = %+v, want 2 waiting messages and 1 waiting entry, nothing refused", got)
	}
	if !got.OldestMessage.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || !got.OldestMemory.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("oldest = %v / %v", got.OldestMessage, got.OldestMemory)
	}
	for _, p := range []string{msgPath, memPath} {
		after, _ := os.ReadFile(p)
		if string(after) != string(before[p]) {
			t.Fatalf("reading %s changed the file (a migration or a write)", filepath.Base(p))
		}
	}
}

// Requeue only touches a row that is refused and not delivered.
func TestRequeueEntryNeedsARefusedUndeliveredEntry(t *testing.T) {
	ctx := context.Background()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	for _, id := range []string{"a", "b"} {
		_, _ = mem.WriteEntry(ctx, store.Entry{ID: id, Title: id})
		_ = mem.MarkEntryRefused(ctx, id, 400, "no")
	}
	if err := mem.MarkEntrySynced(ctx, "b", ""); err != nil { // delivered after its refusal
		t.Fatal(err)
	}
	if err := mem.RequeueEntry(ctx, "b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("requeue of a delivered entry = %v, want ErrNotFound", err)
	}
	if n, err := mem.RequeueRefusedEntries(ctx); err != nil || n != 1 {
		t.Fatalf("RequeueRefusedEntries = (%d, %v), want only the undelivered entry", n, err)
	}
}
