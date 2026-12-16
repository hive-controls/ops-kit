package outbox_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/outbox"
	"github.com/hive-controls/ops-kit/internal/store"
)

func seed(t *testing.T) (*store.MessageStore, *store.MemoryStore) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	ms, err := store.OpenMessageStore(filepath.Join(dir, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	mem, err := store.OpenMemoryStore(filepath.Join(dir, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ms.Close(); _ = mem.Close() })
	for _, m := range []store.Message{
		{ID: "msg-refused-1", ToProject: "p", Subject: "first\x1b[31mred\u202eevil", CreatedAt: "2026-01-01T00:00:00Z"},
		{ID: "msg-pending-2", ToProject: "p", Subject: "still waiting", CreatedAt: "2026-01-01T00:00:01Z"},
	} {
		if _, err := ms.Send(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if err := ms.MarkRefused(ctx, "msg-refused-1", 409, "HTTP 409: id held\nsecond line \x1b]0;title\x07"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"mem-refused-1", "mem-pending-2"} {
		if _, err := mem.WriteEntry(ctx, store.Entry{ID: id, Title: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := mem.MarkEntryRefused(ctx, "mem-refused-1", 0, "memory entry body is too long"); err != nil {
		t.Fatal(err)
	}
	return ms, mem
}

func TestListShowsRefusedRowsOfBothQueuesOnOneTerminalSafeLine(t *testing.T) {
	ms, mem := seed(t)
	res, err := outbox.List(context.Background(), ms, mem, 50)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 2 || len(res.Rows) != 2 {
		t.Fatalf("list = %+v, want the two refused rows and not the pending ones", res)
	}
	byQueue := map[string]outbox.Row{}
	for _, r := range res.Rows {
		byQueue[r.Queue] = r
	}
	if r := byQueue[outbox.QueueMessage]; r.ID != "msg-refused-1" || r.Status != 409 || !strings.Contains(r.Reason, "id held") {
		t.Fatalf("message row = %+v", r)
	}
	if r := byQueue[outbox.QueueMemory]; r.ID != "mem-refused-1" || r.Status != 0 || !strings.Contains(r.Reason, "too long") {
		t.Fatalf("memory row = %+v", r)
	}
	text := res.FormatText()
	for _, bad := range []string{"\x1b", "\u202e", "\x07", "second line\n"} {
		if strings.Contains(text, bad) {
			t.Fatalf("text carries %q: %q", bad, text)
		}
	}
	// Header, one line per row, the requeue hint.
	if lines := strings.Split(text, "\n"); len(lines) != 4 {
		t.Fatalf("text has %d lines, want 4 (a row is one line):\n%s", len(lines), text)
	}
	for _, want := range []string{"HTTP 409", "local", "msg-refused-1", "mem-refused-1", "opskit outbox requeue"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text lacks %q:\n%s", want, text)
		}
	}
	// The limit caps the rows, not the total.
	capped, _ := outbox.List(context.Background(), ms, mem, 1)
	if capped.Total != 2 || len(capped.Rows) != 1 || !strings.Contains(capped.FormatText(), "1 more") {
		t.Fatalf("capped = %+v", capped)
	}
	if empty := (outbox.ListResult{}).FormatText(); !strings.Contains(empty, "No rows") {
		t.Fatalf("empty text = %q", empty)
	}
}

func TestRequeueByIDAndAll(t *testing.T) {
	ctx := context.Background()
	ms, mem := seed(t)
	res, err := outbox.Requeue(ctx, ms, mem, []string{"mem-refused-1", "nope", "msg-pending-2"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Requeued) != 1 || res.Requeued[0].Queue != outbox.QueueMemory || res.Requeued[0].ID != "mem-refused-1" {
		t.Fatalf("requeued = %+v", res.Requeued)
	}
	// A pending (never refused) row and an unknown id are reported, not touched.
	if strings.Join(res.NotFound, ",") != "nope,msg-pending-2" {
		t.Fatalf("not found = %v", res.NotFound)
	}
	if got, _ := mem.UnsyncedEntries(ctx, 10); len(got) != 2 {
		t.Fatalf("memory unsynced = %d, want both entries back in the queue", len(got))
	}
	if _, total, _ := ms.Refused(ctx, 10); total != 1 {
		t.Fatalf("message refused = %d, want the message left refused", total)
	}

	all, err := outbox.Requeue(ctx, ms, mem, nil, true)
	if err != nil || len(all.Requeued) != 1 || all.Requeued[0].Queue != outbox.QueueMessage {
		t.Fatalf("requeue --all = (%+v, %v), want the remaining refused message", all, err)
	}
	if got, _ := ms.UnsyncedOutbox(ctx, 10); len(got) != 2 {
		t.Fatalf("messages unsynced = %d, want both back in the queue", len(got))
	}
	if left, _ := outbox.List(ctx, ms, mem, 10); left.Total != 0 {
		t.Fatalf("still refused: %+v", left)
	}
}

// --all returns the refused rows of both queues, not just the ones a prior id
// requeue left behind.
func TestRequeueAllReturnsBothQueues(t *testing.T) {
	ctx := context.Background()
	ms, mem := seed(t)
	all, err := outbox.Requeue(ctx, ms, mem, nil, true)
	if err != nil || len(all.Requeued) != 2 {
		t.Fatalf("requeue --all = (%+v, %v), want one message and one memory entry", all, err)
	}
	if got, _ := mem.UnsyncedEntries(ctx, 10); len(got) != 2 {
		t.Fatalf("memory unsynced = %d, want both entries back in the queue", len(got))
	}
	if got, _ := ms.UnsyncedOutbox(ctx, 10); len(got) != 2 {
		t.Fatalf("messages unsynced = %d, want both back in the queue", len(got))
	}
}

// S-b: the counts are what the stores requeued, however many rows there are; the
// list of names is capped and says so.
func TestRequeueAllReportsEveryRowItRequeued(t *testing.T) {
	ctx := context.Background()
	ms, mem := seed(t)
	for i := 0; i < 130; i++ {
		id := fmt.Sprintf("bulk-%03d", i)
		if _, err := ms.Send(ctx, store.Message{ID: id, ToProject: "p", Subject: "s"}); err != nil {
			t.Fatal(err)
		}
		if err := ms.MarkRefused(ctx, id, 400, "no"); err != nil {
			t.Fatal(err)
		}
	}
	res, err := outbox.Requeue(ctx, ms, mem, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Messages != 131 || res.Memory != 1 || res.Total != 132 {
		t.Fatalf("counts = %d messages, %d memory, %d total; want 131, 1, 132", res.Messages, res.Memory, res.Total)
	}
	if !res.ListCapped || len(res.Requeued) > 100 || len(res.Requeued) == 0 {
		t.Fatalf("listed %d rows, capped=%v; want a capped, non-empty list", len(res.Requeued), res.ListCapped)
	}
	text := res.FormatText()
	if !strings.Contains(text, "Requeued 132 row(s) (131 message(s), 1 memory entr(ies))") || !strings.Contains(text, "more not listed") {
		t.Fatalf("text = %q", text)
	}
	if _, total, _ := ms.Refused(ctx, 1); total != 0 {
		t.Fatalf("%d messages still refused", total)
	}
}

// S-c: an id refused in both queues is requeued in both, and each is reported.
func TestRequeueByIDReachesBothQueues(t *testing.T) {
	ctx := context.Background()
	ms, mem := seed(t)
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "msg-refused-1", Title: "same id"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.MarkEntryRefused(ctx, "msg-refused-1", 0, "limit"); err != nil {
		t.Fatal(err)
	}
	res, err := outbox.Requeue(ctx, ms, mem, []string{"msg-refused-1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Messages != 1 || res.Memory != 1 || res.Total != 2 || len(res.Requeued) != 2 || len(res.NotFound) != 0 {
		t.Fatalf("result = %+v, want the id requeued in both queues", res)
	}
	queues := res.Requeued[0].Queue + "," + res.Requeued[1].Queue
	if queues != "message,memory" {
		t.Fatalf("queues = %s, want message then memory", queues)
	}
	if _, total, _ := ms.Refused(ctx, 10); total != 0 {
		t.Fatal("the message is still refused")
	}
	if _, total, _ := mem.RefusedEntries(ctx, 10); total != 1 { // mem-refused-1 is still refused
		t.Fatalf("memory refused = %d, want only mem-refused-1 left", total)
	}
}

func TestPendingListsOnlyRowsWaitingToBeSentOldestFirst(t *testing.T) {
	ms, mem := seed(t)
	ctx := context.Background()
	// A synced message and a deleted-or-synced memory entry are not waiting.
	if _, err := ms.Send(ctx, store.Message{ID: "msg-synced-3", ToProject: "p", Subject: "already there", CreatedAt: "2026-01-01T00:00:02Z"}); err != nil {
		t.Fatal(err)
	}
	if err := ms.MarkSynced(ctx, "msg-synced-3", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "mem-synced-3", Title: "already there"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.MarkEntrySynced(ctx, "mem-synced-3", ""); err != nil {
		t.Fatal(err)
	}

	res, err := outbox.Pending(ctx, ms, mem, 50)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, r := range res.Rows {
		ids[r.ID] = true
	}
	if res.Total != 2 || len(res.Rows) != 2 || !ids["msg-pending-2"] || !ids["mem-pending-2"] {
		t.Fatalf("pending = %+v, want only the two waiting rows (not refused, not synced)", res)
	}
	text := res.FormatText()
	for _, want := range []string{"2 row(s) waiting", "msg-pending-2", "mem-pending-2", "still waiting"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text lacks %q:\n%s", want, text)
		}
	}
	for _, bad := range []string{"msg-refused-1", "mem-refused-1", "msg-synced-3", "mem-synced-3"} {
		if strings.Contains(text, bad) {
			t.Fatalf("text lists %s, which is not waiting:\n%s", bad, text)
		}
	}

	// The limit caps the rows, never the total.
	capped, err := outbox.Pending(ctx, ms, mem, 1)
	if err != nil || capped.Total != 2 || len(capped.Rows) != 1 || !strings.Contains(capped.FormatText(), "1 more") {
		t.Fatalf("capped = %+v, err %v", capped, err)
	}

	empty, err := outbox.Pending(ctx, nil, nil, 50)
	if err != nil || empty.Total != 0 || empty.Rows == nil || !strings.Contains(empty.FormatText(), "Nothing is waiting") {
		t.Fatalf("empty = %+v, err %v", empty, err)
	}
}
