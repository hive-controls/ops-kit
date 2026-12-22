package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/store"
)

// B1-r. The daemon reads the profile once, at start: the Cockpit URL, the token
// references, the label and the machine id alike. A machine id added to
// profile.yaml while it runs is therefore not used until a restart, and doctor
// says exactly that, from the delivery record, at every stage.
func TestMachineIDAddedToTheProfileWhileTheDaemonRunsNeedsARestart(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a machine id added while the daemon runs needs a restart, at every stage")
	}
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case cockpitapi.RouteMeta:
			_ = json.NewEncoder(w).Encode(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet,
				Capabilities: []string{cockpitapi.CapabilityBus, cockpitapi.CapabilityMemory}})
		case cockpitapi.RouteBusMessages:
			if r.Method == http.MethodPost {
				var envs []cockpitapi.BusEnvelope
				_ = json.NewDecoder(r.Body).Decode(&envs)
				mu.Lock()
				for _, e := range envs {
					sent = append(sent, e.ID+"@"+e.MachineID)
				}
				mu.Unlock()
				_, _ = w.Write([]byte(`{"accepted":1}`))
				return
			}
			_, _ = w.Write([]byte(`{"messages":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	sentNow := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), sent...) }

	tmp := t.TempDir()
	home, cfgDir, dataDir := isolateEnv(t, tmp)
	for k, v := range map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "tok-read", "OPSKIT_COCKPIT_INGEST_TOKEN": "tok-ingest", "OPSKIT_TEST_MODE": "1"} {
		t.Setenv(k, v)
	}
	t.Setenv("OPSKIT_COCKPIT_MACHINE_ID", "")
	profile := func(machineID string) {
		t.Helper()
		body := "version: 1\ndefault_profile: standard\ncockpit:\n  api_url: " + srv.URL + "\n  ingest_url: " + srv.URL + "\n"
		if machineID != "" {
			body += "  machine_id: " + machineID + "\n"
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	profile("")

	resolver := paths.Default()
	msgPath, _ := resolver.MessagesDBPath()
	memPath, _ := resolver.MemoryDBPath()
	seed, err := store.OpenMessageStore(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"queued-1", "queued-2"} {
		if _, err := seed.Send(context.Background(), store.Message{ID: id, ToProject: "ops-kit", Subject: id, CreatedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}); err != nil {
			t.Fatal(err)
		}
	}
	_ = seed.Close()

	// What `opskit doctor` does, in a fresh read of the profile each time.
	deliveryCheck := func() doctor.CheckResult {
		t.Helper()
		return doctor.NewDeliveryCheck(doctor.CockpitCheckOptions{
			DataDir: dataDir,
			Load: func() (*cockpit.Client, cockpit.Config, error) {
				return cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
			},
			Delivery: func(since time.Time) store.DeliverySummary {
				return store.ReadDeliverySummary(msgPath, memPath, since)
			},
		}).Run(context.Background())
	}
	// startDaemon is a daemon as `opskit daemon run` builds it: the profile is read here.
	startDaemon := func() (stop func()) {
		t.Helper()
		cp, cpCfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
		if err != nil {
			t.Fatal(err)
		}
		mem, msgs, err := openDataStores(resolver)
		if err != nil {
			t.Fatal(err)
		}
		d, err := daemon.New(daemon.Options{DataDir: dataDir, HomeDir: home, ConfigDir: cfgDir, MachineID: cpCfg.MachineID, Cockpit: cp, Memory: mem, Messages: msgs,
			PollSeconds: 1, JanitorSyncInterval: 50 * time.Millisecond, DisableWakeHub: true, UpdateCheckDisabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = d.Run(ctx, false); close(done) }()
		return func() {
			cancel()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Error("the daemon did not stop")
			}
			_ = mem.Close()
			_ = msgs.Close()
		}
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	recorded := func() cockpit.DeliveryState { st, _ := cockpit.ReadDeliveryState(dataDir, srv.URL); return st }

	// 1. No machine id: the daemon stops delivery as a configuration fault, nothing is sent.
	stop := startDaemon()
	waitFor("the recorded configuration stop", func() bool { return recorded().Outbox.StopClass == cockpit.StopConfig })
	if got := sentNow(); len(got) != 0 {
		t.Fatalf("sent %v with no machine id", got)
	}
	r := deliveryCheck()
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechPresentInert || !strings.Contains(r.Message, "no machine id") || !strings.Contains(r.Hint, "opskit daemon restart") {
		t.Fatalf("stage 1 doctor = %s/%s %q hint %q", r.Status, r.Mechanism, r.Message, r.Hint)
	}

	// 2. The id is added while the daemon runs: it still does not use it, and doctor
	// says the delivery is stopped and what to do, not "pass".
	profile("ws-example-01")
	time.Sleep(2500 * time.Millisecond) // at least two ticks
	if got := sentNow(); len(got) != 0 {
		t.Fatalf("a running daemon sent %v with an id added to the profile: it reads the profile once, at start", got)
	}
	r = deliveryCheck()
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechArmed || !strings.Contains(r.Message, "2 bus message(s)") || !strings.Contains(r.Message, "bus config since") ||
		!strings.Contains(r.Hint, "opskit daemon restart") {
		t.Fatalf("stage 2 doctor = %s/%s %q hint %q", r.Status, r.Mechanism, r.Message, r.Hint)
	}

	// 3. Restarted: the rows are delivered with the id, the record clears, doctor is live.
	stop()
	stop = startDaemon()
	defer stop()
	waitFor("both rows delivered", func() bool { return len(sentNow()) == 2 })
	for _, s := range sentNow() {
		if !strings.HasSuffix(s, "@ws-example-01") {
			t.Fatalf("sent %v, want every row stamped with the configured id", sentNow())
		}
	}
	waitFor("the stop record to clear", func() bool { st := recorded(); return st.Outbox.StopClass == "" && !st.Outbox.LastSuccessAt.IsZero() })
	r = deliveryCheck()
	if r.Status != doctor.StatusPass || r.Mechanism != doctor.MechLive || !strings.Contains(r.Message, "nothing is waiting") {
		t.Fatalf("stage 3 doctor = %s/%s %q", r.Status, r.Mechanism, r.Message)
	}
	raw, _ := os.ReadFile(filepath.Join(dataDir, "daemon.log"))
	if !strings.Contains(string(raw), "bus outbox delivery resumed (was stopped: config)") {
		t.Fatalf("the restarted daemon did not log the recovery:\n%s", raw)
	}
}
