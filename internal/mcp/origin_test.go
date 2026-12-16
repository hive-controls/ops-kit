package mcp_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/store"
)

// S6: the origin an MCP-written entry carries and the origin the Cockpit client
// accepts as its own come from one function. A machine id the sanitiser changes
// (here: over 64 characters, which the server accepts up to 128) used to be
// stamped sanitised and compared raw, so the machine refused its own entries.
func TestMCPWrittenEntryIsOwnedByTheClientThatPushesIt(t *testing.T) {
	longID := strings.Repeat("ab-", 30) + "host" // 94 characters, valid for the server, cut by the sanitiser
	if err := cockpit.ValidMachineID(longID); err != nil || cockpit.OriginID(longID) == longID {
		t.Fatalf("fixture id must be valid and changed by sanitising: %v / %q", err, cockpit.OriginID(longID))
	}
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	srv := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version: "t", Runtime: "claude", MachineID: longID, Memory: mem,
		EnvLookup: func(string) (string, bool) { return "", false },
	})
	if txt, isErr := callToolText(t, srv, 1, "write_memory", map[string]any{"title": "Origin check", "summary": "s", "body": "b", "kind": "decision"}); isErr {
		t.Fatalf("write_memory: %s", txt)
	}
	hits, err := mem.Search(context.Background(), store.SearchFilter{Query: "Origin check"})
	if err != nil || len(hits) != 1 {
		t.Fatalf("search = (%+v, %v)", hits, err)
	}
	entry, err := mem.GetEntry(context.Background(), hits[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if entry.OriginMachine != cockpit.OriginID(longID) {
		t.Fatalf("stamped origin = %q, want %q", entry.OriginMachine, cockpit.OriginID(longID))
	}
	client := cockpit.NewClient(cockpit.Config{MachineID: longID, APIURL: "http://127.0.0.1:1", IngestURL: "http://127.0.0.1:1", TestMode: true})
	if !client.OwnsOrigin(entry.OriginMachine) {
		t.Fatalf("the client does not own the origin %q that MCP stamped for its configured id", entry.OriginMachine)
	}
}
