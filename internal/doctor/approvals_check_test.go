package doctor_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/doctor"
)

func TestApprovalsCheckStatesAndHarnesses(t *testing.T) {
	e := newFloorEnv(t, "linux")
	data := filepath.Join(filepath.Dir(e.home), "data")
	run := func() doctor.CheckResult {
		return doctor.NewApprovalsCheck(e.adapters, e.target, data).Run(context.Background())
	}
	perHarness := func(r doctor.CheckResult) map[string]string {
		m, _ := r.Details["harnesses"].(map[string]string)
		return m
	}

	// Installed harnesses without opskit's hook, and a harness with no policy hook, are absent and named. (This
	// fixture installs Gemini CLI only when sync writes its settings: until then it is absent and not named.)
	r := run()
	if r.Status != doctor.StatusPass || r.Mechanism != doctor.MechAbsent {
		t.Fatalf("no trust file: %+v", r)
	}
	for _, want := range []string{"absent for antigravity, claude (opskit's PreToolUse hook is not installed)", "absent for codex (no policy hook)"} {
		if !strings.Contains(r.Message, want) {
			t.Fatalf("message %q lacks %q", r.Message, want)
		}
	}

	// With the hooks installed and phone approval switched on, the hooked harnesses carry the machine's state;
	// codex stays absent.
	e.sync(t)
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	r = run()
	if r.Mechanism != doctor.MechPresentInert || !strings.Contains(r.Message, "no phone is enrolled") {
		t.Fatalf("trust file: %+v", r)
	}
	h := perHarness(r)
	for _, name := range []string{"claude", "gemini", "antigravity"} {
		if h[name] != string(approvals.StatePresentInert) {
			t.Errorf("%s: %q", name, h[name])
		}
	}
	if h["codex"] != string(approvals.StateAbsent) || strings.Contains(r.Message, "not installed") {
		t.Errorf("after sync: %v %q", h, r.Message)
	}

	// A trust file that cannot be used warns and names the file.
	if err := os.WriteFile(approvals.TrustPath(data), []byte(`{"version":1,"rules":["pipe-to-shell"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = run()
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechPresentInert || !strings.Contains(r.Hint, approvals.TrustFileName) {
		t.Fatalf("unusable trust file: %+v", r)
	}
}
