package doctor_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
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
	// Ruling 9 of the hardening: a host with no measured shell (every Linux and macOS host) is told plainly that
	// phone approval is not offered there, and why.
	for _, want := range []string{"absent for antigravity, claude (opskit's PreToolUse hook is not installed)", "absent for codex (no policy hook)", "not offered on this host: no harness's shell is measured on linux"} {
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

// The row lists the enrolled passkeys (label, short id, algorithm, when, revoked or not). On a host where no
// harness's shell is measured (the target linux) it is present-inert with the shell line; on Windows it is
// present-inert until the daemon reports a pull from the Cockpit, then armed. It always says on which shells a call
// can be offered.
func TestApprovalsCheckListsEnrolledPhones(t *testing.T) {
	e := newFloorEnv(t, "linux")
	win := e.target
	win.Paths.GOOS = "windows"
	data := filepath.Join(filepath.Dir(e.home), "data")
	k := pk.New(cockpitapi.ApprovalAlgES256)
	c := approvals.Credential{ID: pk.B64(k.ID), Label: "work phone", Alg: k.Alg, PublicKeySPKI: pk.B64(k.SPKI), RPID: "cockpit.example.test",
		Origin: "https://cockpit.example.test", EnrolledAt: "2026-12-20T12:00:00Z", Transports: []string{}}
	tr, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.PinCredential(data, c, tr.SHA256, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := doctor.NewApprovalsCheck(e.adapters, win, data).Run(context.Background())
	if r.Mechanism != doctor.MechPresentInert || !strings.Contains(r.Message, "the daemon has not reached the Cockpit for phone approval yet; 1 phone(s) enrolled") {
		t.Fatalf("row: %+v", r)
	}
	if err := approvals.UpdateMachineState(data, time.Now(), func(ms *approvals.MachineState) {
		ms.PulledAt, ms.PollSeconds = time.Now().UTC().Format(time.RFC3339), 300
	}); err != nil {
		t.Fatal(err)
	}
	r = doctor.NewApprovalsCheck(e.adapters, win, data).Run(context.Background())
	if r.Mechanism != doctor.MechArmed || !strings.HasPrefix(r.Message, "phone approval is armed; 1 phone(s) enrolled; offered only for antigravity run_command on windows") ||
		!strings.Contains(r.Message, "; "+approvals.WeakerThanTerminal) {
		t.Fatalf("armed row: %+v", r)
	}
	// The same files on a host where no harness's shell is measured: nothing can be offered, so not armed (M1).
	r = doctor.NewApprovalsCheck(e.adapters, e.target, data).Run(context.Background())
	if r.Mechanism != doctor.MechPresentInert || !strings.HasPrefix(r.Message, "phone approval is present-inert: not offered on this host: no harness's shell is measured on linux") ||
		!strings.Contains(r.Message, "; 1 phone(s) enrolled;") || strings.Contains(r.Message, approvals.WeakerThanTerminal) {
		t.Fatalf("linux row: %+v", r)
	}
	list, _ := r.Details["credentials"].([]map[string]any)
	if len(list) != 1 || list[0]["label"] != "work phone" || list[0]["id"] != c.ShortID() || list[0]["algorithm"] != "ES256" ||
		list[0]["enrolled_at"] != "2026-12-20T12:00:00Z" || list[0]["revoked"] != false {
		t.Fatalf("details: %#v", r.Details["credentials"])
	}
	if _, err := approvals.Revoke(data, c.ShortID(), false, time.Now()); err != nil {
		t.Fatal(err)
	}
	r = doctor.NewApprovalsCheck(e.adapters, e.target, data).Run(context.Background())
	list, _ = r.Details["credentials"].([]map[string]any)
	if !strings.Contains(r.Message, "no phone is enrolled on this machine; 0 phone(s) enrolled, 1 revoked") || len(list) != 1 || list[0]["revoked"] != true {
		t.Fatalf("after revoke: %q %#v", r.Message, list)
	}

	// A hand-written trust file with one id twice: both entries count as duplicate, not as enrolled, and the lock
	// file beside the trust file is not counted as anything.
	entry, _ := json.Marshal(c)
	if err := os.WriteFile(approvals.TrustPath(data), []byte(`{"version":1,"enabled":true,"credentials":[`+string(entry)+`,`+string(entry)+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = doctor.NewApprovalsCheck(e.adapters, e.target, data).Run(context.Background())
	list, _ = r.Details["credentials"].([]map[string]any)
	if !strings.Contains(r.Message, "0 phone(s) enrolled, 2 duplicate") || len(list) != 2 || list[0]["duplicate"] != true {
		t.Fatalf("duplicate id: %q %#v", r.Message, list)
	}

	// An entry whose key cannot be read (review M3) approves nothing: the count is the state's own, the entry is named
	// for why, and the state says no enrolled phone has a key this opskit can check.
	if err := os.WriteFile(approvals.TrustPath(data), []byte(`{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[{"id":"cGhvbmUtMQ","alg":-7,"label":"phone"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = doctor.NewApprovalsCheck(e.adapters, win, data).Run(context.Background())
	list, _ = r.Details["credentials"].([]map[string]any)
	if r.Mechanism != doctor.MechPresentInert || !strings.Contains(r.Message, "no enrolled phone has a key this opskit can check; 0 phone(s) enrolled, 1 key unreadable") ||
		len(list) != 1 || list[0]["key_readable"] != false {
		t.Fatalf("a key that cannot be read: %q %#v", r.Message, list)
	}
}
