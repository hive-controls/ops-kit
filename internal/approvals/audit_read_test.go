package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// readAuditTail is the tests' reader of the audit log: every event in it. No product code reads the log to decide
// anything (the limits are limits.json).
func readAuditTail(dataDir string) ([]AuditEvent, error) {
	b, err := os.ReadFile(AuditPath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []AuditEvent
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, nil
}

// No product code reads the audit log: a log that does not parse changes no decision.
func TestNothingReadsTheAuditLogToDecide(t *testing.T) {
	dir := armedDir(t)
	if err := ensureDir(dir, Dir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(AuditPath(dir), []byte("{not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocal(dir, "k", vNow); err != nil {
		t.Fatalf("a broken audit log changed the reading of the limits: %v", err)
	}
}
