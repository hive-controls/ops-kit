package doctor_test

import (
	"regexp"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/doctor"
)

// Every test here exercises the side-by-side admin fallback. Delete this file
// with internal/cockpit/streamfallback.go at production cutover.

func TestStreamCheckOnlyAnAdminTokenIsAUsableSideBySideCredential(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(false, true)))
	// An admin-only machine that never connected is not described as using the machine credential.
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "configured, not connected", "admin credential", "side-by-side")
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnecting, Credential: cockpit.StreamCredentialAdmin, UpdatedAt: f.now})
	r := run(check)
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "connecting", "admin credential")
	if regexp.MustCompile(`\([^)]*\(`).MatchString(r.Message) {
		t.Fatalf("message %q has nested parentheses", r.Message)
	}
}

func TestStreamCheckLiveOnTheFallbackSaysSo(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, true)))
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialAdmin,
		ConnectedAt: f.now.Add(-time.Hour), LastSeenAt: f.now.Add(-3 * time.Second)})
	r := run(check)
	assertState(t, r, doctor.StatusPass, doctor.MechLive, "admin credential", "side-by-side")
	if regexp.MustCompile(`\([^)]*\(`).MatchString(r.Message) {
		t.Fatalf("message %q has nested parentheses", r.Message)
	}
}
