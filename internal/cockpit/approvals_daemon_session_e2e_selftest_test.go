package cockpit_test

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/approvals"
)

// Owner decision O4: a session the daemon launched (a session start or a relay turn) carries the daemon's session
// mark and is offered like any other. End to end through the hook with the state armed by the test seam: offered,
// approved on the phone, allowed once, refused after. The record and the requested audit line say that the session
// carried the mark.
func TestPhoneApprovalInASessionTheDaemonLaunched(t *testing.T) {
	f := newPhoneFixture(t)
	base := f.res.LookupEnv
	f.res.LookupEnv = func(k string) (string, bool) {
		if k == approvals.DaemonSessionEnv {
			return "1", true
		}
		return base(k)
	}
	f.pass()
	id := f.approvedAndApplied()
	if !f.record(id).DaemonSession {
		t.Fatal("the record does not say the session was started by the daemon")
	}
	marked := false
	for _, ev := range f.audit() {
		if ev.Event == "requested" && ev.RequestID == id {
			marked = ev.DaemonSession
		}
	}
	if !marked {
		t.Fatal("the requested audit line does not say the session was started by the daemon")
	}
	if a := f.hook(); a.Decision != "allow" {
		t.Fatalf("the identical retry: %+v", a)
	}
	f.wantState(id, approvals.StateConsumed)
	if a := f.hook(); a.Decision != "deny" {
		t.Fatalf("a second retry: %+v", a)
	}
}
