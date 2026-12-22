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
	testAdminToken   = "admin-token-0123456789abcdef0123"
	testUnboundToken = "unbound-machine-token-0123456789ab"
)

// fakeCockpit answers /v1/meta with contract and /v1/fleet/nodes the way the
// reference server does: it checks the bearer, then binds the machine id, then
// refuses the empty document with 400. pushes counts node pushes it stored.
// The admin token and the unbound machine token may name any machine, as the
// reference server's BindMachine allows. documentFirst makes it read the
// document before the binding, so it answers 400 to every probe; lenient makes
// it store a document the contract says it must refuse; noMeta and noNodes make
// it answer 404 to that route. stored lists the machine ids it stored for.
type fakeCockpit struct {
	contract      string
	documentFirst bool
	lenient       bool
	noMeta        bool
	noNodes       bool
	pushes        int
	stored        []string
}

// invalidInventory is the part of the contract's checks the fake applies: the
// document version and the inventory name rule's "/", "\" and ":".
func invalidInventory(inv cockpitapi.NodeInventory) bool {
	if inv.Version != 1 {
		return true
	}
	for _, r := range inv.Repos {
		if r.Slug == "" || strings.ContainsAny(r.Slug, `/\:`) {
			return true
		}
	}
	return false
}

func (f *fakeCockpit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	known := map[string]string{testMachineToken: "workstation", testOtherToken: "another-box", testReadToken: "", testAdminToken: "", testUnboundToken: ""}
	bound, ok := known[bearer]
	if bearer != "" && !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unknown token"}`))
		return
	}
	if (f.noMeta && r.URL.Path == cockpitapi.RouteMeta) || (f.noNodes && r.URL.Path == cockpitapi.RouteFleetNodes) {
		http.NotFound(w, r)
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
		if f.documentFirst && invalidInventory(req.Inventory) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid inventory"}`))
			return
		}
		anyMachine := bearer == testAdminToken || bearer == testUnboundToken
		if !anyMachine && req.Inventory.MachineID != "" && req.Inventory.MachineID != bound {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this token may write only its own machine"}`))
			return
		}
		if !f.lenient && invalidInventory(req.Inventory) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid inventory"}`))
			return
		}
		f.pushes++
		f.stored = append(f.stored, req.Inventory.MachineID)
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
	t.Setenv("TEST_COCKPIT_ADMIN", testAdminToken)
	t.Setenv("TEST_COCKPIT_UNBOUND", testUnboundToken)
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
		{name: "accepted", contract: cockpitapi.ContractVersion, machineRef: "env.TEST_COCKPIT_MACHINE", machineID: "workstation", wantCode: 0, wantText: "the token is bound to this machine"},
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
		{[]string{"--url", "https://cockpit.example:8443"}, 0},
		{[]string{"--url", "https://cockpit.example?"}, 2},
		{[]string{"--url", "https://cockpit.example/?a=1"}, 2},
		{[]string{"--url", "https://cockpit.example#"}, 2},
		{[]string{"--url", "https://cockpit.example/a b"}, 2},
		{[]string{"--url", "https://cockpit.example\tx"}, 2},
		{[]string{"--url", "https://cockpit.example:"}, 2},
		{[]string{"--url", "https://cockpit.example:0"}, 2},
		{[]string{"--url", "https://cockpit.example:65536"}, 2},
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
	if code != 0 || !strings.Contains(out, "checks skipped (--no-check)") || !strings.Contains(out, "created ") || strings.Contains(out, "previous file") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(readFileOrEmpty(t, profilePath), "ingest_token_ref: credman:cockpit-machine") {
		t.Fatalf("profile.yaml:\n%s", readFileOrEmpty(t, profilePath))
	}
}

// TestCockpitConnectRefusesATokenNotBoundToTheMachine covers the tokens a
// server lets name any machine (an admin token, a machine token issued without
// a machine id) and a server that reads the document first: each answers 400
// for both probes, so the binding is not shown, and connect refuses and writes
// nothing.
func TestCockpitConnectRefusesATokenNotBoundToTheMachine(t *testing.T) {
	cases := []struct {
		name, ref     string
		documentFirst bool
	}{
		{name: "admin token", ref: "env.TEST_COCKPIT_ADMIN"},
		{name: "unbound machine token", ref: "env.TEST_COCKPIT_UNBOUND"},
		{name: "server answers 400 to everything", ref: "env.TEST_COCKPIT_MACHINE", documentFirst: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profilePath := cockpitTestEnv(t)
			fake := &fakeCockpit{contract: cockpitapi.ContractVersion, documentFirst: tc.documentFirst}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			code, out, errOut := runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", tc.ref)
			if code != 1 {
				t.Fatalf("exit %d, want 1\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
			}
			for _, w := range []string{"not bound to one machine", "issue a machine token for workstation", "an order this check cannot read", "--no-check", "profile.yaml was not changed"} {
				if !strings.Contains(errOut, w) {
					t.Errorf("refusal lacks %q:\n%s", w, errOut)
				}
			}
			if strings.Contains(out, "bound to this machine") {
				t.Errorf("the output claims a binding:\n%s", out)
			}
			if got := readFileOrEmpty(t, profilePath); got != "" {
				t.Fatalf("a refused connect wrote profile.yaml:\n%s", got)
			}
			if fake.pushes != 0 {
				t.Fatalf("the check stored %d node documents", fake.pushes)
			}
		})
	}
}

// TestCockpitConnectNothingAnswers: when both the handshake and the machine
// route answer 404 the address is not a Cockpit and connect refuses; when only
// one of them is missing it is a warning and connect goes on.
func TestCockpitConnectNothingAnswers(t *testing.T) {
	cases := []struct {
		name            string
		noMeta, noNodes bool
		wantCode        int
		wantText        string
	}{
		{name: "both 404", noMeta: true, noNodes: true, wantCode: 1, wantText: "answers as a Cockpit"},
		{name: "no handshake", noMeta: true, wantCode: 0, wantText: "warn  "},
		{name: "no machine route", noNodes: true, wantCode: 0, wantText: "the machine token was not tested"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profilePath := cockpitTestEnv(t)
			srv := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion, noMeta: tc.noMeta, noNodes: tc.noNodes})
			defer srv.Close()
			code, out, errOut := runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE")
			if code != tc.wantCode || !strings.Contains(out+errOut, tc.wantText) {
				t.Fatalf("exit %d, want %d with %q\nstdout:\n%s\nstderr:\n%s", code, tc.wantCode, tc.wantText, out, errOut)
			}
			if wrote := readFileOrEmpty(t, profilePath) != ""; wrote != (tc.wantCode == 0) {
				t.Fatalf("profile.yaml written = %v, want %v", wrote, tc.wantCode == 0)
			}
		})
	}
	if code, _, errOut := func() (int, string, string) {
		cockpitTestEnv(t)
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()
		return runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE")
	}(); code != 1 || !strings.Contains(errOut, "nothing at http://127.0.0.1:") {
		t.Fatalf("a server that answers 404 to everything: exit %d\n%s", code, errOut)
	}
}

// TestCockpitUnexpectedArgumentIsNotRepeated: a stray argument may be a pasted
// token, so no subcommand prints it.
func TestCockpitUnexpectedArgumentIsNotRepeated(t *testing.T) {
	cockpitTestEnv(t)
	for _, args := range [][]string{
		{"connect", "--url", "https://cockpit.example", "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check", testMachineToken},
		{"status", testMachineToken},
		{"disconnect", testMachineToken},
	} {
		code, out, errOut := runCockpitCLI(t, args...)
		if code != 2 || !strings.Contains(errOut, "unexpected argument (not repeated here") {
			t.Errorf("%s: exit %d\n%s%s", args[0], code, out, errOut)
		}
		if strings.Contains(out+errOut, testMachineToken) {
			t.Errorf("%s printed the stray argument:\n%s%s", args[0], out, errOut)
		}
	}
}

// TestCockpitEquipReferenceThatIsNotUsed: with a different machine token
// reference in equip.yaml, connect warns that profile.yaml's wins, and status
// names the place in force and the hidden equip.yaml reference.
func TestCockpitEquipReferenceThatIsNotUsed(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	equip := filepath.Join(filepath.Dir(profilePath), "equip.yaml")
	if err := os.WriteFile(equip, []byte("version: 1\nsecrets:\n  OPSKIT_COCKPIT_INGEST_TOKEN: env.TEST_COCKPIT_OTHER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion})
	defer srv.Close()
	code, out, errOut := runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE")
	if code != 0 {
		t.Fatalf("connect: exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "equip.yaml sets OPSKIT_COCKPIT_INGEST_TOKEN to env.TEST_COCKPIT_OTHER, a different reference") {
		t.Errorf("connect does not warn about the equip.yaml reference:\n%s", errOut)
	}
	_, out, errOut = runCockpitCLI(t, "status")
	for _, w := range []string{
		"machine token: env.TEST_COCKPIT_MACHINE (profile.yaml cockpit.ingest_token_ref); resolves here",
		"equip.yaml also has env.TEST_COCKPIT_OTHER (OPSKIT_COCKPIT_INGEST_TOKEN), not used",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q\n%s%s", w, out, errOut)
		}
	}

	// The environment override is named as the place in force.
	t.Setenv("OPSKIT_COCKPIT_INGEST_TOKEN_REF", "env.TEST_COCKPIT_MACHINE")
	_, out, _ = runCockpitCLI(t, "status")
	if !strings.Contains(out, "(environment variable OPSKIT_COCKPIT_INGEST_TOKEN_REF, which replaces profile.yaml)") {
		t.Errorf("status does not name the environment override:\n%s", out)
	}

	// With the same reference in both places there is nothing to warn about.
	if err := os.WriteFile(equip, []byte("version: 1\nsecrets:\n  OPSKIT_COCKPIT_INGEST_TOKEN: env.TEST_COCKPIT_MACHINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPSKIT_COCKPIT_INGEST_TOKEN_REF", "")
	_, _, errOut = runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check")
	if strings.Contains(errOut, "a different reference") {
		t.Errorf("connect warns about the same reference:\n%s", errOut)
	}
}

// TestCockpitRefusesASymlinkedProfile: connect (with and without the checks)
// and disconnect refuse a profile.yaml that is a symbolic link, as LoadClient
// does, and leave the file it points to unchanged.
func TestCockpitRefusesASymlinkedProfile(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	target := filepath.Join(t.TempDir(), "elsewhere.yaml")
	const body = "version: 1\ncockpit_url: https://old.example\n"
	if err := os.WriteFile(target, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, profilePath); err != nil {
		t.Skipf("cannot make a symbolic link here: %v", err)
	}
	srv := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion})
	defer srv.Close()
	for _, args := range [][]string{
		{"connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE"},
		{"connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check"},
		{"disconnect"},
	} {
		code, out, errOut := runCockpitCLI(t, args...)
		// paths.RejectSymlinks names a link inside the folder, and a link that
		// leaves it as a path that escapes the folder.
		refused := strings.Contains(errOut, "profile.yaml: ") && (strings.Contains(errOut, "symlink") || strings.Contains(errOut, "escapes root"))
		if code != 1 || !refused {
			t.Errorf("%v: exit %d, want 1 with the symlink refusal\n%s%s", args, code, out, errOut)
		}
		// The refusal comes before any check: the probe does not read through the link.
		if strings.Contains(out, "ok    ") {
			t.Errorf("%v: checks ran on the linked file:\n%s", args, out)
		}
	}
	if got := readFileOrEmpty(t, target); got != body {
		t.Fatalf("the file behind the link changed:\n%s", got)
	}
}

// TestCockpitConnectSaysWhyOverrideURLsGo: the change list names a removed
// key's comment and says why the per-service addresses are removed.
func TestCockpitConnectSaysWhyOverrideURLsGo(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	before := "version: 1\ncockpit:\n  # the old server\n  api_url: https://old.example\n"
	if err := os.WriteFile(profilePath, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCockpitCLI(t, "connect", "--url", "https://cockpit.example", "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check", "--dry-run")
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	for _, w := range []string{"remove cockpit.api_url (was https://old.example) and its comment", "each override cockpit_url"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q\n%s", w, out)
		}
	}
}

// TestCockpitConnectReportsAStoredProbe: a server that stores the probe
// document, which the contract says it must refuse, is reported: for this
// machine's id the daemon's push replaces the record, for the other id the
// operator is told to remove it.
func TestCockpitConnectReportsAStoredProbe(t *testing.T) {
	t.Run("bound token", func(t *testing.T) {
		cockpitTestEnv(t)
		fake := &fakeCockpit{contract: cockpitapi.ContractVersion, lenient: true}
		srv := httptest.NewServer(fake)
		defer srv.Close()
		code, out, errOut := runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE")
		if code != 0 || !strings.Contains(out, "stored a record with only one repo named "+cockpit.ProbeRepoSlug+"; the daemon's first push replaces it") {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
		}
		if strings.Join(fake.stored, ",") != "workstation" {
			t.Fatalf("stored for %q", fake.stored)
		}
	})
	t.Run("admin token", func(t *testing.T) {
		profilePath := cockpitTestEnv(t)
		fake := &fakeCockpit{contract: cockpitapi.ContractVersion, lenient: true}
		srv := httptest.NewServer(fake)
		defer srv.Close()
		code, out, errOut := runCockpitCLI(t, "connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_ADMIN")
		if code != 1 || !strings.Contains(errOut, "not bound to one machine") ||
			!strings.Contains(errOut, "for machine workstation.probe and stored a record") || !strings.Contains(errOut, "remove that machine on the server") {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
		}
		if strings.Join(fake.stored, ",") != "workstation,workstation.probe" {
			t.Fatalf("stored for %q", fake.stored)
		}
		if readFileOrEmpty(t, profilePath) != "" {
			t.Fatal("a refused connect wrote profile.yaml")
		}
	})
}

// TestCockpitStatusSaysWhatReadsUse: status names the credential reads carry,
// from the rule reads use: the read token when one resolves, the machine token
// when none does and reads and writes go to the same address, and nothing, with
// the reason, when the addresses differ. No token value is printed.
func TestCockpitStatusSaysWhatReadsUse(t *testing.T) {
	srv := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion})
	defer srv.Close()
	other := httptest.NewServer(&fakeCockpit{contract: cockpitapi.ContractVersion})
	defer other.Close()
	connect := []string{"connect", "--url", srv.URL, "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check"}

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, profilePath string)
		want  string
	}{
		{"read-token", func(t *testing.T, _ string) {
			if code, out, errOut := runCockpitCLI(t, append(connect, "--read-token-ref", "env.TEST_COCKPIT_READ")...); code != 0 {
				t.Fatalf("connect: exit %d\n%s%s", code, out, errOut)
			}
		}, "reads use:     the read token\n"},
		{"machine-token", func(t *testing.T, _ string) {
			if code, out, errOut := runCockpitCLI(t, connect...); code != 0 {
				t.Fatalf("connect: exit %d\n%s%s", code, out, errOut)
			}
		}, "reads use:     the machine token (no read token resolves here, and reads and writes go to the same address)\n"},
		{"different-addresses", func(t *testing.T, profilePath string) {
			doc := "version: 1\ncockpit:\n  api_url: " + other.URL + "\n  ingest_url: " + srv.URL + "\n  machine_id: workstation\n  ingest_token_ref: env.TEST_COCKPIT_MACHINE\n"
			if err := os.WriteFile(profilePath, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "reads use:     nothing: no read token resolves, and reads go to a different address than writes, so the machine token is not sent there\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profilePath := cockpitTestEnv(t)
			tc.setup(t, profilePath)
			code, out, errOut := runCockpitCLI(t, "status")
			if code != 0 || !strings.Contains(out, tc.want) {
				t.Fatalf("status (exit %d) lacks %q\n%s%s", code, tc.want, out, errOut)
			}
			for _, tok := range []string{testMachineToken, testReadToken} {
				if strings.Contains(out+errOut, tok) {
					t.Fatalf("status printed a token value\n%s%s", out, errOut)
				}
			}
		})
	}
}
