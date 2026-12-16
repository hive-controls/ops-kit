package cockpit_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// Every test here exercises the side-by-side admin fallback. Delete this file
// with streamfallback.go at production cutover.

// notices collects what the auth asks its caller to log.
type notices struct {
	a     cockpit.StreamAuth
	lines []string
}

func (n *notices) collect() {
	if l := n.a.Notice(); l != "" {
		n.lines = append(n.lines, l)
	}
}

func (n *notices) text() string { return strings.Join(n.lines, "\n") }

func TestAdminFallbackIsRegisteredAsAKindAndLabel(t *testing.T) {
	if !cockpit.ValidStreamCredential(cockpit.StreamCredentialAdmin) {
		t.Fatal("the fallback's credential kind is not recordable")
	}
	if l := cockpit.StreamCredentialLabel(cockpit.StreamCredentialAdmin); !strings.Contains(l, "side-by-side") {
		t.Fatalf("label = %q, want it to say side-by-side", l)
	}
}

func TestAdminFallbackSwitchesOnlyAfterTheMachineTokenIsRefused(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-1", "OPSKIT_COCKPIT_ADMIN_TOKEN": "admin-1"}
	a := cockpit.NewStreamAuth(envClient(env))
	sink := &notices{a: a}

	kind, tok, err := a.Current(ctx)
	sink.collect()
	if err != nil || kind != cockpit.StreamCredentialMachine || tok != "machine-1" {
		t.Fatalf("Current = %q, %q, %v; want the machine token while it works", kind, tok, err)
	}
	if got := a.Rejected(ctx, http.StatusForbidden); got != cockpit.StreamAuthRetry {
		t.Fatalf("a 403 on the machine token = %v, want a retry on the fallback", got)
	}
	kind, tok, _ = a.Current(ctx)
	sink.collect()
	if kind != cockpit.StreamCredentialAdmin || tok != "admin-1" {
		t.Fatalf("Current = %q, %q; want the admin token after the machine tier was refused", kind, tok)
	}
	// The machine token is not tried again this run.
	kind, _, _ = a.Current(ctx)
	sink.collect()
	if kind != cockpit.StreamCredentialAdmin {
		t.Fatalf("Current = %q, want to stay on admin", kind)
	}
	// 401 on admin refreshes once, then ends; 403 ends at once.
	env["OPSKIT_COCKPIT_ADMIN_TOKEN"] = "admin-2"
	if got := a.Rejected(ctx, http.StatusUnauthorized); got != cockpit.StreamAuthRetry {
		t.Fatalf("a 401 on a rotated admin token = %v, want retry", got)
	}
	if got := a.Rejected(ctx, http.StatusUnauthorized); got != cockpit.StreamAuthGiveUp {
		t.Fatalf("a second 401 on admin = %v, want give up", got)
	}
	if got := a.Rejected(ctx, http.StatusForbidden); got != cockpit.StreamAuthGiveUp {
		t.Fatalf("a 403 on admin = %v, want give up", got)
	}
	if n := strings.Count(sink.text(), "using the admin credential"); n != 1 {
		t.Fatalf("the switch was logged %d times:\n%s", n, sink.text())
	}
	for _, secret := range []string{"machine-1", "admin-1", "admin-2"} {
		if strings.Contains(sink.text(), secret) {
			t.Fatalf("a token reached the log: %s", sink.text())
		}
	}
}

func TestAdminFallbackWithoutAnAdminTokenGivesUpAndNeverLogs(t *testing.T) {
	ctx := context.Background()
	a := cockpit.NewStreamAuth(envClient(map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-1"}))
	sink := &notices{a: a}
	_, _, _ = a.Current(ctx)
	sink.collect()
	if got := a.Rejected(ctx, http.StatusForbidden); got != cockpit.StreamAuthGiveUp {
		t.Fatalf("a refused machine token with no admin token = %v, want give up", got)
	}
	sink.collect()
	if sink.text() != "" {
		t.Fatalf("log = %q; a machine with no admin token must never hear of it", sink.text())
	}
}

func TestAdminFallbackIsUsedWhenNoMachineTokenResolves(t *testing.T) {
	ctx := context.Background()
	c := envClient(map[string]string{"OPSKIT_COCKPIT_ADMIN_TOKEN": "admin-1"})
	if kind, ok := cockpit.StreamCredential(ctx, c); !ok || kind != cockpit.StreamCredentialAdmin {
		t.Fatalf("StreamCredential = %q, %v; want admin", kind, ok)
	}
	if !cockpit.NewStreamAuth(cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1", AdminTokenRef: "file:/nonexistent/x"})).Configured() {
		t.Fatal("an admin reference does not count as a configured credential during the side-by-side period")
	}
}
