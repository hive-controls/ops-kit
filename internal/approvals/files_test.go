package approvals

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// handMadeInbox writes the review's hand-made inbox file: a decided state, an escape sequence in the command and an
// OSC title sequence in the decision time.
func handMadeInbox(t *testing.T, dataDir string) string {
	t.Helper()
	r := newTestRequest(t, dataDir)
	if err := os.Remove(filepath.Join(InboxDir(dataDir), r.RequestID+".json")); err != nil {
		t.Fatal(err)
	}
	body := `{"version":1,"request_id":"` + r.RequestID + `","created_at":"` + r.CreatedAt + `","expires_at":"` + r.ExpiresAt +
		`","command":"git push \u001b[31m--force","state":"approved","decided_at":"\u001b]0;owned\u0007","source":"phone"}`
	if err := os.WriteFile(filepath.Join(InboxDir(dataDir), r.RequestID+".json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return r.RequestID
}

func newTestRequest(t *testing.T, dataDir string) *Request {
	t.Helper()
	if _, err := EnsureLimits(dataDir, testNow); err != nil {
		t.Fatal(err)
	}
	out := Offer(dataDir, armedInput())
	if !out.Offered {
		t.Fatal(out.Reason)
	}
	return out.Request
}

// An inbox file is the hook's hand-off: a state written into it means nothing (review finding 5).
func TestInboxFileCarriesNoState(t *testing.T) {
	dir := t.TempDir()
	id := handMadeInbox(t, dir)
	rec, err := LoadRecord(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != "" || rec.DecidedAt != "" || rec.Source != "" || rec.EffectiveState(testNow) != StatePending {
		t.Fatalf("an inbox file carried a decision: %+v", rec)
	}
	if w, done, err := WaitOnce(dir, id, testNow); err != nil || done || w.State != StatePending {
		t.Fatalf("wait on a hand-made approved inbox file: %+v %v %v", w, done, err)
	}
	recs, err := ListRecords(dir)
	if err != nil || len(recs) != 1 || recs[0].State != "" {
		t.Fatalf("list: %+v %v", recs, err)
	}
}

// The trust file, request files and the audit log are read only when they are regular files within their cap; any
// other kind of file there makes them unusable, never a hang (review finding 7). Errors name files by name only.
func TestApprovalsFilesMustBeRegular(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(TrustPath(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	tr, err := LoadTrust(dir)
	if err == nil || !strings.Contains(err.Error(), "is not a regular file") || strings.Contains(err.Error(), dir) {
		t.Fatalf("a directory as trust file: %v", err)
	}
	if st, why := StateOf(tr, err); st != StatePresentInert || strings.Contains(why, dir) {
		t.Fatalf("state %s (%s)", st, why)
	}

	dir = t.TempDir()
	if err := os.WriteFile(TrustPath(dir), []byte(`{"version":1,"x":"`+strings.Repeat("a", maxTrustFileBytes)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrust(dir); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an oversized trust file: %v", err)
	}

	dir = t.TempDir()
	if err := os.WriteFile(TrustPath(dir), []byte(`{"version":1} {"evil":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrust(dir); err == nil || !strings.Contains(err.Error(), "more than one JSON value") {
		t.Fatalf("trailing JSON after the trust object: %v", err)
	}

	// A request file that is a directory is refused by name, not read.
	dir = t.TempDir()
	r := newTestRequest(t, dir)
	inboxFile := filepath.Join(InboxDir(dir), r.RequestID+".json")
	if err := os.Remove(inboxFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(inboxFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecord(dir, r.RequestID); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Fatalf("a directory as request file: %v", err)
	}
	// An oversized request file is refused.
	if err := os.Remove(inboxFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inboxFile, []byte(strings.Repeat(" ", maxRequestFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecord(dir, r.RequestID); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an oversized request file: %v", err)
	}

	// An audit log that is a directory offers nothing.
	dir = armedDir(t)
	if err := os.MkdirAll(AuditPath(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if o := Offer(dir, armedInput()); o.Offered || !strings.Contains(o.Reason, "not a regular file") {
		t.Fatalf("a directory as audit log: %+v", o)
	}
}
