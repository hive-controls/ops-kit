package doctor_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/doctor"
)

func streamEnv(machine, admin bool) map[string]string {
	env := map[string]string{}
	if machine {
		env["OPSKIT_COCKPIT_INGEST_TOKEN"] = sentinelToken
	}
	if admin {
		env["OPSKIT_COCKPIT_ADMIN_TOKEN"] = sentinelToken + "-admin"
	}
	return env
}

func (f *checkFixture) streamURL() string { return f.srv.URL + cockpitapi.RouteFleetEventsStream }

func (f *checkFixture) writeStream(t *testing.T, st cockpit.StreamState) {
	t.Helper()
	st.ServerURL = f.streamURL()
	if err := cockpit.WriteStreamState(f.data, st); err != nil {
		t.Fatal(err)
	}
}

func TestStreamCheckAbsentWhenNoCockpitIsConfigured(t *testing.T) {
	opts := doctor.CockpitCheckOptions{DataDir: t.TempDir(), Load: func() (*cockpit.Client, cockpit.Config, error) { return nil, cockpit.Config{}, nil }}
	assertState(t, run(doctor.NewStreamCheck(opts)), doctor.StatusPass, doctor.MechAbsent, "no Cockpit configured")
	// A client with no URL at all is the same: there is nothing to stream from.
	opts.Load = func() (*cockpit.Client, cockpit.Config, error) {
		c := cockpit.Config{MachineID: "ws-example-01"}
		return cockpit.NewClient(c), c, nil
	}
	assertState(t, run(doctor.NewStreamCheck(opts)), doctor.StatusPass, doctor.MechAbsent)
}

func TestStreamCheckPresentInertWithoutAUsableCredential(t *testing.T) {
	f := newCheckFixture(t)
	r := run(doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(false, false))))
	assertState(t, r, doctor.StatusWarn, doctor.MechPresentInert, "no machine credential", "OPSKIT_COCKPIT_INGEST_TOKEN")
	if !strings.Contains(r.Hint, "opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN") {
		t.Fatalf("hint = %q, want the equip.yaml setting an operator sets", r.Hint)
	}
}

// The convention of the three Cockpit checks: an outcome that ends streaming for
// the run is present-inert, as cockpit.node_push reports the same situations;
// armed means configured and trying or waiting to connect.
func TestStreamCheckEndedStreamingIsPresentInert(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, false)))

	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamRefusedAuth, Credential: cockpit.StreamCredentialMachine, UpdatedAt: f.now})
	r := run(check)
	assertState(t, r, doctor.StatusWarn, doctor.MechPresentInert, "refused", "machine credential", "stopped streaming")
	if !strings.Contains(r.Hint, "ingest_token_ref") {
		t.Fatalf("hint = %q", r.Hint)
	}

	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamNotServed, UpdatedAt: f.now})
	assertState(t, run(check), doctor.StatusWarn, doctor.MechPresentInert, "does not serve", "stopped streaming")
}

func TestStreamCheckArmedStates(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, false)))

	// Nothing recorded yet: the daemon has not connected.
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "configured, not connected", "has not recorded", "machine credential")

	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnecting, Credential: cockpit.StreamCredentialMachine, UpdatedAt: f.now})
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "configured, not connected", "connecting", "machine credential")

	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamUnreachable, Credential: cockpit.StreamCredentialMachine, UpdatedAt: f.now})
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "configured, not connected", "reconnecting")

	// A connection the server has not been heard from on for longer than twice the
	// ping interval is not live, for instance because the daemon died without
	// recording a disconnect.
	stale := f.now.Add(-(2*cockpitapi.StreamPingInterval + time.Second))
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine,
		ConnectedAt: stale.Add(-time.Hour), LastSeenAt: stale, UpdatedAt: stale})
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "configured, not connected", "last heard from")

	// A state recorded for another stream URL says nothing about this one.
	if err := cockpit.WriteStreamState(f.data, cockpit.StreamState{ServerURL: "http://127.0.0.1:1/v1/fleet-events/stream",
		Outcome: cockpit.StreamConnected, ConnectedAt: f.now, LastSeenAt: f.now}); err != nil {
		t.Fatal(err)
	}
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "has not recorded")
}

func TestStreamCheckUnreadableStateIsNeverLive(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, false)))
	path := filepath.Join(f.data, cockpit.StreamStateFilename)
	fresh := f.now.Format(time.RFC3339)
	for name, body := range map[string]string{
		"a version this kit does not know": `{"version":2,"server_url":"` + f.streamURL() + `","outcome":"connected","credential":"machine","connected_at":"` + fresh + `","last_seen_at":"` + fresh + `"}`,
		"corrupt":                          "{nope",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		r := run(check)
		assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "unreadable")
		if r.Mechanism == doctor.MechLive {
			t.Fatalf("%s was read as live", name)
		}
	}
}

func TestStreamCheckClockThatDiffersIsNamedNotZeroSeconds(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, false)))
	future := f.now.Add(time.Hour)
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine,
		ConnectedAt: f.now.Add(-time.Minute), LastSeenAt: future, UpdatedAt: future})
	r := run(check)
	assertState(t, r, doctor.StatusWarn, doctor.MechArmed, "clock differs")
	if strings.Contains(r.Message, "0s ago") {
		t.Fatalf("message = %q", r.Message)
	}
}

func TestStreamCheckLiveNamesTheCredentialAndTheLastLine(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, true)))

	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine,
		ConnectedAt: f.now.Add(-time.Hour), LastSeenAt: f.now.Add(-12 * time.Second), UpdatedAt: f.now})
	r := run(check)
	assertState(t, r, doctor.StatusPass, doctor.MechLive, "connected with the machine credential", "last heard from the server 12s ago")
	if strings.Contains(r.Message, "admin") {
		t.Fatalf("a machine-credential stream mentions the admin token: %q", r.Message)
	}

	// The edge of the window is still live.
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine,
		ConnectedAt: f.now.Add(-time.Hour), LastSeenAt: f.now.Add(-2 * cockpitapi.StreamPingInterval)})
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive)

	// Connected a moment ago, nothing heard yet.
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine, ConnectedAt: f.now.Add(-5 * time.Second)})
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "nothing heard yet", "5s")
}

// The daemon may hold a token the doctor process cannot see (its own environment).
func TestStreamCheckBelievesALiveStateEvenIfTheDoctorCannotResolveTheToken(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(false, false)))
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine,
		ConnectedAt: f.now.Add(-time.Hour), LastSeenAt: f.now.Add(-3 * time.Second)})
	assertState(t, run(check), doctor.StatusPass, doctor.MechLive, "machine credential")

	// A daemon that is connecting with a token of its own is armed, not inert.
	f.writeStream(t, cockpit.StreamState{Outcome: cockpit.StreamUnreachable, Credential: cockpit.StreamCredentialMachine, UpdatedAt: f.now})
	assertState(t, run(check), doctor.StatusWarn, doctor.MechArmed, "reconnecting")
}

func TestStreamCheckNeverConnectsAndNeverWrites(t *testing.T) {
	f := newCheckFixture(t)
	check := doctor.NewStreamCheck(f.opts("ws-example-01", streamEnv(true, true)))
	for _, st := range []cockpit.StreamState{
		{},
		{Outcome: cockpit.StreamConnected, ConnectedAt: f.now, LastSeenAt: f.now},
		{Outcome: cockpit.StreamRefusedAuth},
	} {
		if st.Outcome != "" {
			f.writeStream(t, st)
		}
		run(check)
	}
	if f.hits != 0 {
		t.Fatalf("the check made %d network request(s)", f.hits)
	}
	entries, _ := os.ReadDir(f.data)
	if len(entries) != 1 || entries[0].Name() != cockpit.StreamStateFilename {
		t.Fatalf("data dir = %v; the check must only read the daemon's file", entries)
	}
	before, _ := os.ReadFile(filepath.Join(f.data, cockpit.StreamStateFilename))
	run(check)
	after, _ := os.ReadFile(filepath.Join(f.data, cockpit.StreamStateFilename))
	if string(before) != string(after) {
		t.Fatal("the check rewrote the state file")
	}
}

func TestStreamCheckUnreadableConfigurationFails(t *testing.T) {
	opts := doctor.CockpitCheckOptions{DataDir: t.TempDir(), Load: func() (*cockpit.Client, cockpit.Config, error) {
		return nil, cockpit.Config{}, os.ErrInvalid
	}}
	assertState(t, run(doctor.NewStreamCheck(opts)), doctor.StatusFail, doctor.MechPresentInert, "unreadable")
}

func TestStreamCheckIsRegisteredAndNotPushed(t *testing.T) {
	opts := doctor.CockpitCheckOptions{Load: func() (*cockpit.Client, cockpit.Config, error) { return nil, cockpit.Config{}, nil }}
	found := false
	for _, c := range doctor.NewCockpitChecks(opts) {
		found = found || c.ID() == "cockpit.stream"
	}
	if !found {
		t.Fatal("cockpit.stream is not among the registered Cockpit checks")
	}
	sum := doctor.PushSummary(doctor.Report{Checks: []doctor.CheckResult{
		{ID: "cockpit.stream", Status: doctor.StatusWarn, Mechanism: doctor.MechArmed},
		{ID: "budget.rules", Status: doctor.StatusPass, Mechanism: doctor.MechLive},
	}})
	if len(sum.Checks) != 1 || sum.Checks[0].ID != "budget.rules" {
		t.Fatalf("the pushed summary carries the connection check: %+v", sum.Checks)
	}
}
