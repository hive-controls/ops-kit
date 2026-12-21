package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/service"
)

type cliRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cliRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCLIDaemonCheckInstallDryRunAndStatus(t *testing.T) {
	tmp := t.TempDir()
	_, _, dataDir := isolateEnv(t, tmp)

	// 1. `opskit daemon --check --json` runs read-only without creating locks/calls.
	var out, errBuf bytes.Buffer
	if code := run([]string{"daemon", "--check", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("daemon --check failed: code=%d stderr=%s", code, errBuf.String())
	}
	var snap daemon.HealthSnapshot
	if err := unmarshalEnvelopeData(out.Bytes(), &snap); err != nil {
		t.Fatalf("decode HealthSnapshot: %v\nraw=%s", err, out.String())
	}
	if snap.LockHeld || snap.PendingSpool != 0 || snap.CockpitConfigured {
		t.Fatalf("unexpected HealthSnapshot: %+v", snap)
	}
	if _, err := os.Stat(daemon.StatePaths(dataDir).Lock); !os.IsNotExist(err) {
		t.Fatalf("daemon --check created lock file unexpectedly: %v", err)
	}

	// 2. `opskit daemon install --dry-run --json` renders OS manifest safely without mutation.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"daemon", "install", "--dry-run", "--json", "--poll-seconds", "5"}, &out, &errBuf); code != 0 {
		t.Fatalf("daemon install --dry-run failed: code=%d stderr=%s", code, errBuf.String())
	}
	var instRep service.ActionReport
	if err := unmarshalEnvelopeData(out.Bytes(), &instRep); err != nil {
		t.Fatalf("decode install dry-run report: %v\nraw=%s", err, out.String())
	}
	if !instRep.DryRun || instRep.Changed || !strings.Contains(instRep.ManifestContent, "daemon") {
		t.Fatalf("unexpected daemon install dry-run report: %+v", instRep)
	}

	// 3. `opskit daemon status --json` succeeds cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"daemon", "status", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("daemon status failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"service"`) || !strings.Contains(out.String(), `"runtime"`) {
		t.Fatalf("unexpected daemon status JSON: %s", out.String())
	}
}

func TestCLIWaitValidationLocalHubAndCockpitFallback(t *testing.T) {
	tmp := t.TempDir()
	_, _, dataDir := isolateEnv(t, tmp)

	// Missing --seat returns usage exit 2.
	var out, errBuf bytes.Buffer
	if code := run([]string{"wait"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected wait without --seat exit 2, got %d", code)
	}

	// Offline daemon + unconfigured Cockpit fails clearly with exit 1.
	if code := run([]string{"wait", "--seat", "mac-codex"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected offline wait exit 1, got %d", code)
	}

	// Local WakeHub hit via injected RoundTripper (no TCP sockets).
	hub := daemon.NewWakeHub("", "mac-studio")
	tok, err := daemon.WriteTokenAndState(dataDir, daemon.DaemonState{
		PID:       os.Getpid(),
		Port:      9999,
		StartedAt: "2026-12-01T00:00:00Z",
		MachineID: "mac-studio",
		BaseURL:   "http://127.0.0.1:9999",
	})
	if err != nil {
		t.Fatal(err)
	}
	hub = daemon.NewWakeHub(tok, "mac-studio")
	hub.NotifySeat("mac-codex", "ops-sync", "mention")

	handler := hub.Handler("127.0.0.1:9999")
	localRT := cliRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Result(), nil
	})
	res, err := waitForSeat(context.Background(), dataDir, nil, "mac-codex", 0, 1, localRT, nil)
	if err != nil || !res.Woken || res.Source != "daemon" || res.Room != "ops-sync" {
		t.Fatalf("waitForSeat local hub failed: (%+v, %v)", res, err)
	}

	// Fallback to Cockpit /v1/rooms/wait when daemon is not running.
	_ = daemon.RemoveDaemonState(dataDir)
	cp := cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		TestMode:  true,
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "tok", true
			}
			return "", false
		},
		HTTPClient: &http.Client{Transport: cliRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if req.URL.Path == "/v1/rooms/wait" {
				_, _ = rec.WriteString(`{"waiting":["ops-sync"]}`)
			} else {
				rec.WriteHeader(http.StatusNotFound)
			}
			return rec.Result(), nil
		})},
	})
	fbRes, err := waitForSeat(context.Background(), dataDir, cp, "mac-codex", 0, 1, nil, nil)
	if err != nil || !fbRes.Woken || fbRes.Source != "cockpit" || len(fbRes.Waiting) != 1 {
		t.Fatalf("waitForSeat cockpit fallback failed: (%+v, %v)", fbRes, err)
	}
}

func TestCLIDaemonRestartAndStatusStaleness(t *testing.T) {
	tmp := t.TempDir()
	isolateEnv(t, tmp)

	// Without --if-installed, uninstalled daemon restart exits 1.
	var out, errBuf bytes.Buffer
	if code := run([]string{"daemon", "restart"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected daemon restart without --if-installed to exit 1, got %d (stderr=%s)", code, errBuf.String())
	}

	// With --if-installed, uninstalled daemon restart exits 0 cleanly (text and JSON).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"daemon", "restart", "--if-installed"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected daemon restart --if-installed to exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "skipping restart") {
		t.Fatalf("expected skip message, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"daemon", "restart", "--if-installed", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected daemon restart --if-installed --json to exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	var rep service.ActionReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode restart json: %v\nraw=%s", err, out.String())
	}
	if rep.Action != "restart" || rep.Changed {
		t.Fatalf("unexpected restart report: %+v", rep)
	}

	// daemon status --json includes staleness object cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"daemon", "status", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("daemon status --json failed: %d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"staleness"`) {
		t.Fatalf("expected staleness key in daemon status JSON:\n%s", out.String())
	}
}

// K10 end to end: against a V2 Cockpit that serves no rooms yet, `daemon run
// --once` succeeds once the daemon has cached the handshake (it does at its first
// push), and does not call the relay claim.
func TestCLIDaemonRunOnceAgainstACockpitWithoutRooms(t *testing.T) {
	var claims atomic.Int32
	var metaDown atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case cockpitapi.RouteRoomsRelayClaim:
			claims.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case cockpitapi.RouteMeta:
			if metaDown.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode(cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityBus}})
		case cockpitapi.RouteFleetIndex, cockpitapi.RouteRooms:
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name      string
		cache     bool
		metaDown  bool
		wantCode  int
		wantClaim int32
	}{
		{"handshake cached without rooms", true, false, 0, 0},
		// S7: a one-shot pass with no cache fetches the handshake once before the claim.
		{"no cached handshake: fetched before the claim", false, false, 0, 0},
		{"no cached handshake and meta unreachable: unchanged", false, true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims.Store(0)
			metaDown.Store(tc.metaDown)
			tmp := t.TempDir()
			_, _, dataDir := isolateEnv(t, tmp)
			for k, v := range map[string]string{
				"OPSKIT_COCKPIT_API_URL": srv.URL, "OPSKIT_COCKPIT_INGEST_URL": srv.URL, "OPSKIT_COCKPIT_MACHINE_ID": "ws-example-01",
				"OPSKIT_COCKPIT_READ_TOKEN": "tok-read", "OPSKIT_COCKPIT_INGEST_TOKEN": "tok-ingest", "OPSKIT_TEST_MODE": "1",
				"OPSKIT_DAEMON_SESSION": "", // restored after the test: the daemon marks its own process
			} {
				t.Setenv(k, v)
			}
			if tc.cache {
				meta := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityBus}}
				if err := cockpit.WriteMetaCache(dataDir, srv.URL, &meta, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			var out, errBuf bytes.Buffer
			code := run([]string{"daemon", "run", "--once"}, &out, &errBuf)
			if code != tc.wantCode || claims.Load() != tc.wantClaim {
				t.Fatalf("exit %d with %d claim(s), want exit %d with %d\nstderr=%s", code, claims.Load(), tc.wantCode, tc.wantClaim, errBuf.String())
			}
		})
	}
}

func TestDaemonStatusServiceText(t *testing.T) {
	if got := daemonServicePIDText(0); got != "" {
		t.Fatalf("pid 0 must print nothing, got %q", got)
	}
	if got := daemonServicePIDText(412); got != " pid=412" {
		t.Fatalf("real pid, got %q", got)
	}
	cases := map[service.DataDirRelation]string{
		service.DataDirNone:    "",
		service.DataDirThis:    "Serves: this data directory",
		service.DataDirOther:   "Serves: a different data directory (/other/data), not this one",
		service.DataDirUnknown: "Serves: unknown (its manifest names no data directory, or none was found)",
	}
	for rel, want := range cases {
		got := daemonServiceServesLine(service.StatusReport{DataDirRelation: rel, ManifestDataDir: "/other/data"})
		if got != want {
			t.Errorf("relation %q: got %q want %q", rel, got, want)
		}
	}
}

// TestDaemonRunFolderFlags: the Windows login task names the folders as flags;
// `daemon run` must serve them, not the folders of its environment, and hand
// them to what it starts the way the launchd and systemd units do.
func TestDaemonRunFolderFlags(t *testing.T) {
	tmp := t.TempDir()
	_, _, envDataDir := isolateEnv(t, tmp)
	flagData := filepath.Join(tmp, "task data")
	flagCfg := filepath.Join(tmp, "task cfg")
	var out, errBuf bytes.Buffer
	if code := run([]string{"daemon", "run", "--check", "--json", "--data-dir", flagData, "--config-dir", flagCfg}, &out, &errBuf); code != 0 {
		t.Fatalf("daemon run --check with folder flags: code=%d stderr=%s", code, errBuf.String())
	}
	if got := os.Getenv("OPSKIT_DATA_DIR"); got != flagData {
		t.Fatalf("OPSKIT_DATA_DIR = %q, want the --data-dir value %q (not %q)", got, flagData, envDataDir)
	}
	if got := os.Getenv("OPSKIT_CONFIG_DIR"); got != flagCfg {
		t.Fatalf("OPSKIT_CONFIG_DIR = %q, want the --config-dir value %q", got, flagCfg)
	}
}
