package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

const (
	testMachineToken = "machine-token-for-workstation-0123456789"
	testOtherToken   = "machine-token-for-another-box-0123456789"
	testReadToken    = "read-token-0123456789abcdef"
)

// fakeCockpit answers /v1/meta with contract and /v1/fleet/nodes the way the
// reference server does: it checks the bearer, then binds the machine id, then
// refuses the empty document with 400. pushes counts node pushes it stored.
type fakeCockpit struct {
	contract string
	pushes   int
}

func (f *fakeCockpit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	known := map[string]string{testMachineToken: "workstation", testOtherToken: "another-box", testReadToken: ""}
	bound, ok := known[bearer]
	if bearer != "" && !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unknown token"}`))
		return
	}
	switch r.URL.Path {
	case cockpitapi.RouteMeta:
		meta := cockpitapi.Meta{ContractVersion: f.contract, Mode: "fleet"}
		if bearer != "" {
			meta.ServerVersion = "0.1.0"
		}
		_ = json.NewEncoder(w).Encode(meta)
	case cockpitapi.RouteFleetNodes:
		if bearer == "" || bearer == testReadToken {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this credential may not write machine data"}`))
			return
		}
		var req cockpitapi.NodePushRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Inventory.MachineID != "" && req.Inventory.MachineID != bound {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this token may write only its own machine"}`))
			return
		}
		if req.Inventory.Version != 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"inventory.version must be 1"}`))
			return
		}
		f.pushes++
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func cockpitTestEnv(t *testing.T) (profilePath string) {
	t.Helper()
	_, cfgDir, _ := isolateEnv(t, t.TempDir())
	for _, k := range cockpit.OverrideEnvVars() {
		t.Setenv(k, "")
	}
	t.Setenv("OPSKIT_COCKPIT_READ_TOKEN", "")
	t.Setenv("OPSKIT_COCKPIT_INGEST_TOKEN", "")
	t.Setenv("TEST_COCKPIT_MACHINE", testMachineToken)
	t.Setenv("TEST_COCKPIT_OTHER", testOtherToken)
	t.Setenv("TEST_COCKPIT_READ", testReadToken)
	return filepath.Join(cfgDir, "profile.yaml")
}

func runCockpitCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(append([]string{"cockpit"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func readFileOrEmpty(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func TestCockpitConnectChecksTheServer(t *testing.T) {
	cases := []struct {
		name       string
		contract   string
		machineRef string
		machineID  string
		url        string // empty: the fake server
		wantCode   int
		wantText   string
	}{
		{name: "accepted", contract: cockpitapi.ContractVersion, machineRef: "env.TEST_COCKPIT_MACHINE", machineID: "workstation", wantCode: 0, wantText: "accepts the machine token for machine workstation"},
		{name: "wrong contract", contract: "2.0", machineRef: "env.TEST_COCKPIT_MACHINE", machineID: "workstation", wantCode: 1, wantText: "the first number must match"},
		{name: "reference that does not resolve", contract: cockpitapi.ContractVersion, machineRef: "env.TEST_COCKPIT_UNKNOWN", machineID: "workstation", wantCode: 1, wantText: "does not resolve here"},
		{name: "token for another machine 403", contract: cockpitapi.ContractVersion, machineRef: "env.TEST_COCKPIT_OTHER", machineID: "workstation", wantCode: 1, wantText: `refused the machine token for machine "workstation" (HTTP 403)`},
		{name: "unreachable", contract: cockpitapi.ContractVersion, machineRef: "env.TEST_COCKPIT_MACHINE", machineID: "workstation", url: "http://127.0.0.1:1", wantCode: 1, wantText: "--no-check"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profilePath := cockpitTestEnv(t)
			fake := &fakeCockpit{contract: tc.contract}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			url := tc.url
			if url == "" {
				url = srv.URL
			}
			code, out, errOut := runCockpitCLI(t, "connect", "--url", url, "--machine-id", tc.machineID, "--machine-token-ref", tc.machineRef)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tc.wantCode, out, errOut)
			}
			if !strings.Contains(out+errOut, tc.wantText) {
				t.Fatalf("output lacks %q\nstdout:\n%s\nstderr:\n%s", tc.wantText, out, errOut)
			}
			if fake.pushes != 0 {
				t.Fatalf("the check stored %d node documents on the server", fake.pushes)
			}
			got := readFileOrEmpty(t, profilePath)
			if tc.wantCode != 0 {
				if got != "" {
					t.Fatalf("a refused connect wrote profile.yaml:\n%s", got)
				}
				return
			}
			for _, w := range []string{"cockpit_url: " + srv.URL, "machine_id: workstation", "ingest_token_ref: env.TEST_COCKPIT_MACHINE"} {
				if !strings.Contains(got, w) {
					t.Fatalf("profile.yaml lacks %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, testMachineToken) || strings.Contains(out+errOut, testMachineToken) {
				t.Fatal("the token value reached the file or the output")
			}
			if !strings.Contains(out, "opskit daemon restart") {
				t.Fatalf("no daemon advice after a change:\n%s", out)
			}
		})
	}
}

// TestCockpitConnect401 covers a reference that resolves to a token the server
// does not know: the server answers 401 and the command says so.
func TestCockpitConnect401(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	t.Setenv("TEST_COCKPIT_REVOKED", "revoked-token-0123456789abcdef")
	srv := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion})
	defer srv.Close()
	code, out, errOut := runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_REVOKED", "--read-token-ref", "env.TEST_COCKPIT_READ")
	if code != 1 || !strings.Contains(errOut, "(HTTP 401)") {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if readFileOrEmpty(t, profilePath) != "" {
		t.Fatal("a refused connect wrote profile.yaml")
	}
}

func TestCockpitConnectRefusesATokenValue(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	before := "# my settings\nversion: 1\ndefault_profile: team\n"
	if err := os.WriteFile(profilePath, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, flagName := range []string{"--machine-token-ref", "--read-token-ref"} {
		args := []string{"connect", "--url", "https://cockpit.example", "--machine-id", "workstation", "--no-check", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE"}
		args = append(args, flagName, testMachineToken)
		code, out, errOut := runCockpitCLI(t, args...)
		if code != 2 {
			t.Fatalf("%s with a token value: exit %d, want 2\n%s%s", flagName, code, out, errOut)
		}
		if strings.Contains(out+errOut, testMachineToken) {
			t.Fatalf("%s: the refused value was printed:\n%s%s", flagName, out, errOut)
		}
		if !strings.Contains(errOut, "env.NAME") || !strings.Contains(errOut, "credman:") {
			t.Fatalf("%s: the refusal does not name the reference forms:\n%s", flagName, errOut)
		}
		if got := readFileOrEmpty(t, profilePath); got != before {
			t.Fatalf("%s: profile.yaml changed:\n%s", flagName, got)
		}
	}
}

func TestCockpitConnectAddress(t *testing.T) {
	cockpitTestEnv(t)
	for _, tc := range []struct {
		args     []string
		wantCode int
	}{
		{[]string{"--url", "http://cockpit.example"}, 2},
		{[]string{"--url", "http://cockpit.example", "--allow-http"}, 0},
		{[]string{"--url", "ftp://cockpit.example"}, 2},
		{[]string{"--url", "https://user:pw@cockpit.example"}, 2},
		{[]string{"--url", "http://127.0.0.1:8740"}, 0},
		{[]string{"--url", "https://cockpit.example/"}, 0},
	} {
		args := append([]string{"connect", "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check", "--dry-run"}, tc.args...)
		if code, out, errOut := runCockpitCLI(t, args...); code != tc.wantCode {
			t.Errorf("%v: exit %d, want %d\n%s%s", tc.args, code, tc.wantCode, out, errOut)
		}
	}
	if code, _, errOut := runCockpitCLI(t, "connect", "--url", "https://cockpit.example", "--machine-id", "..", "--machine-token-ref", "env.X", "--no-check"); code != 2 || !strings.Contains(errOut, "invalid machine id") {
		t.Errorf("machine id \"..\": exit %d\n%s", code, errOut)
	}
}

func TestCockpitConnectTwiceDryRunAndDisconnect(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	srv := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion})
	defer srv.Close()
	args := []string{"connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--read-token-ref", "env.TEST_COCKPIT_READ"}

	code, out, errOut := runCockpitCLI(t, append(args, "--dry-run")...)
	if code != 0 || !strings.Contains(out, "would change") || readFileOrEmpty(t, profilePath) != "" {
		t.Fatalf("dry run: exit %d, file %q\n%s%s", code, readFileOrEmpty(t, profilePath), out, errOut)
	}
	if code, out, errOut = runCockpitCLI(t, args...); code != 0 {
		t.Fatalf("connect: exit %d\n%s%s", code, out, errOut)
	}
	first := readFileOrEmpty(t, profilePath)
	if code, out, errOut = runCockpitCLI(t, args...); code != 0 || !strings.Contains(out, "nothing changed") {
		t.Fatalf("second connect: exit %d\n%s%s", code, out, errOut)
	}
	if readFileOrEmpty(t, profilePath) != first {
		t.Fatal("the second connect changed profile.yaml")
	}

	code, out, errOut = runCockpitCLI(t, "status")
	// The handshake probe is live; with no daemon the node push and the stream
	// are armed, so the whole connection is armed.
	for _, w := range []string{"state: armed", "live           cockpit.handshake", "machine id:    workstation", "machine token: env.TEST_COCKPIT_MACHINE", "resolves here"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q (exit %d)\n%s%s", w, code, out, errOut)
		}
	}
	if strings.Contains(out, testMachineToken) || strings.Contains(out, testReadToken) {
		t.Errorf("status printed a token value:\n%s", out)
	}

	if code, out, errOut = runCockpitCLI(t, "disconnect", "--dry-run"); code != 0 || !strings.Contains(out, "would change") || readFileOrEmpty(t, profilePath) != first {
		t.Fatalf("disconnect dry run: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, errOut = runCockpitCLI(t, "disconnect"); code != 0 || !strings.Contains(out, "opskit daemon restart") {
		t.Fatalf("disconnect: exit %d\n%s%s", code, out, errOut)
	}
	if strings.Contains(readFileOrEmpty(t, profilePath), "cockpit") {
		t.Fatalf("disconnect left Cockpit keys:\n%s", readFileOrEmpty(t, profilePath))
	}
	if code, out, _ = runCockpitCLI(t, "disconnect"); code != 0 || !strings.Contains(out, "nothing changed") {
		t.Fatalf("second disconnect: exit %d\n%s", code, out)
	}
	if code, out, _ = runCockpitCLI(t, "status"); code != 0 || !strings.Contains(out, "state: absent") {
		t.Fatalf("status after disconnect: exit %d\n%s", code, out)
	}
}

func TestCockpitConnectNoCheckIsHonest(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	code, out, errOut := runCockpitCLI(t, "connect", "--url", "https://cockpit.example", "--machine-id", "workstation", "--machine-token-ref", "credman:cockpit-machine", "--no-check")
	if code != 0 || !strings.Contains(out, "checks skipped (--no-check)") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(readFileOrEmpty(t, profilePath), "ingest_token_ref: credman:cockpit-machine") {
		t.Fatalf("profile.yaml:\n%s", readFileOrEmpty(t, profilePath))
	}
}
