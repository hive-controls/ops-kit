package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/paths"
)

// B1 (3): a refused row has a way back, through one verb that spans both queues.
func TestOutboxVerbListsAndRequeuesRefusedRows(t *testing.T) {
	fx := newSurfaceFx(t)
	seedSurfaceRefused(fx)

	code, out := fx.cli("outbox", "list")
	if code != 0 || !strings.Contains(out, "surface-msg-0001") || !strings.Contains(out, "HTTP 413") ||
		!strings.Contains(out, "surface-mem-0001") || !strings.Contains(out, "too long") {
		t.Fatalf("list = (%d) %s", code, out)
	}

	code, out = fx.cli("outbox", "requeue", "surface-mem-0001")
	if code != 0 || !strings.Contains(out, "surface-mem-0001") {
		t.Fatalf("requeue by id = (%d) %s", code, out)
	}
	code, out = fx.cli("outbox", "list")
	if code != 0 || strings.Contains(out, "surface-mem-0001") || !strings.Contains(out, "surface-msg-0001") {
		t.Fatalf("list after requeue = (%d) %s, want only the message left", code, out)
	}

	// An id that is not refused is an error that names it; nothing else changes.
	code, out = fx.cli("outbox", "requeue", "no-such-row")
	if code != 1 || !strings.Contains(out, "no-such-row") {
		t.Fatalf("requeue of an unknown id = (%d) %s, want exit 1 naming it", code, out)
	}

	code, out = fx.cli("outbox", "requeue", "--all")
	if code != 0 || !strings.Contains(out, "surface-msg-0001") {
		t.Fatalf("requeue --all = (%d) %s", code, out)
	}
	if code, out = fx.cli("outbox", "list"); code != 0 || !strings.Contains(out, "No rows") {
		t.Fatalf("list after --all = (%d) %s", code, out)
	}
}

// The count `opskit doctor` calls "waiting" has a listing: --pending shows the
// rows not yet sent, the default shows only the refused ones.
func TestOutboxListPendingShowsWaitingRowsAndDefaultDoesNot(t *testing.T) {
	fx := newSurfaceFx(t)
	seedSurfaceMessage(fx)
	seedSurfaceMemory(fx)

	code, out := fx.cli("outbox", "list")
	if code != 0 || !strings.Contains(out, "No rows were refused") || strings.Contains(out, "surface-msg-0001") {
		t.Fatalf("default list = (%d) %s, want the refused listing to say nothing was refused", code, out)
	}
	code, out = fx.cli("outbox", "list", "--pending")
	if code != 0 || !strings.Contains(out, "2 row(s) waiting") || !strings.Contains(out, "surface-msg-0001") || !strings.Contains(out, "surface-mem-0001") {
		t.Fatalf("--pending = (%d) %s", code, out)
	}
	code, out = fx.cli("outbox", "list", "--pending", "--json", "--limit", "1")
	if code != 0 {
		t.Fatalf("--pending --json = (%d) %s", code, out)
	}
	env := requireEnvelope(t, "outbox-list-pending", out)
	if env.Kind != "outbox.pending" {
		t.Fatalf("kind = %q, want outbox.pending (the refused listing keeps outbox.list)", env.Kind)
	}
	// A refusal before any listing (a bad --limit) carries the same kind.
	if code, out = fx.cli("outbox", "list", "--pending", "--json", "--limit", "0"); code == 0 || !strings.Contains(out, `"kind": "outbox.pending"`) && !strings.Contains(out, `"kind":"outbox.pending"`) {
		t.Fatalf("--pending --limit 0 --json = (%d) %s, want a failure envelope of kind outbox.pending", code, out)
	}
	var data struct {
		Pending []struct{ Queue, ID string } `json:"pending"`
		Total   int                          `json:"total"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil || data.Total != 2 || len(data.Pending) != 1 {
		t.Fatalf("data = %s (%v), want total 2 with the list capped at 1", env.Data, err)
	}

	// Once refused, a row leaves the pending listing and appears in the default one.
	seedSurfaceRefused(fx)
	if code, out = fx.cli("outbox", "list", "--pending"); code != 0 || !strings.Contains(out, "Nothing is waiting") {
		t.Fatalf("--pending after refusal = (%d) %s", code, out)
	}
	if code, out = fx.cli("outbox", "list"); code != 0 || !strings.Contains(out, "surface-msg-0001") {
		t.Fatalf("default after refusal = (%d) %s", code, out)
	}
	help := new(bytes.Buffer)
	if code := runOutboxWithDeps([]string{"help"}, help, help, paths.Default()); code != 0 || !strings.Contains(help.String(), "list --pending") || !strings.Contains(help.String(), "(the\ndefault)") {
		t.Fatalf("help must say what the default lists and what --pending lists: %s", help.String())
	}
}

func TestOutboxVerbUsage(t *testing.T) {
	newSurfaceFx(t)
	for _, args := range [][]string{
		{"outbox"},
		{"outbox", "nope"},
		{"outbox", "requeue"},
		{"outbox", "requeue", "--all", "some-id"},
		{"outbox", "list", "--limit", "0"},
		{"outbox", "list", "extra"},
	} {
		var out, errBuf bytes.Buffer
		if code := runOutboxWithDeps(args[1:], &out, &errBuf, paths.Default()); code != 2 || !strings.Contains(strings.ToLower(errBuf.String()), "usage") {
			t.Errorf("%v = (%d) stderr %q, want exit 2 with a usage message", args, code, errBuf.String())
		}
	}
}

// S-b at the CLI: the totals are reported whole, and the JSON says when the list is capped.
func TestOutboxRequeueAllJSONCarriesTotals(t *testing.T) {
	fx := newSurfaceFx(t)
	seedSurfaceRefused(fx)
	code, out := fx.cli("outbox", "requeue", "--all", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	env := requireEnvelope(t, "outbox-requeue-all", out)
	var data struct {
		Total    int `json:"requeued_total"`
		Messages int `json:"requeued_messages"`
		Memory   int `json:"requeued_memory"`
		Rows     []struct {
			Queue, ID string
		} `json:"requeued"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.Total != 2 || data.Messages != 1 || data.Memory != 1 || len(data.Rows) != 2 {
		t.Fatalf("data = %+v (%s)", data, env.Data)
	}
}
