package daemon

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

var updateClaimGolden = flag.Bool("update-claim-golden", false, "rewrite cockpitapi/testdata/relay_claim.golden from current daemon behaviour")

// TestRelayClaimBodyGolden pins the exact bytes of the relay claim request
// body the daemon sends. The golden file lives with the wire contract; do not
// edit it to make a refactor pass.
func TestRelayClaimBodyGolden(t *testing.T) {
	repoDir := t.TempDir()
	build := func(opts Options) string {
		opts.DataDir = t.TempDir()
		opts.HomeDir = t.TempDir()
		opts.DisableWakeHub = true
		d, err := New(opts)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		d.startedAt = "2026-01-02T03:04:05Z"
		payload, err := d.buildClaimPayload()
		if err != nil {
			t.Fatalf("buildClaimPayload: %v", err)
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	var out bytes.Buffer
	out.WriteString("== populated\n")
	out.WriteString(build(Options{
		MachineID: "mac.studio_01",
		Label:     "Studio",
		Repos:     map[string]string{"zeta": repoDir, "ops-kit": repoDir},
		Runtimes:  []string{"codex"},
		Adapters:  map[string]harness.WakeAdapter{"t3": &fakeRichAdapter{kind: "t3", available: true}},
	}))
	out.WriteString("\n== empty\n")
	out.WriteString(build(Options{MachineID: "m1"}))
	out.WriteString("\n")

	path := filepath.Join("..", "..", "cockpitapi", "testdata", "relay_claim.golden")
	if *updateClaimGolden {
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, w := out.String(), strings.ReplaceAll(string(want), "\r\n", "\n"); got != w {
		t.Fatalf("relay claim body changed\n got:\n%s\nwant:\n%s", got, w)
	}
}
