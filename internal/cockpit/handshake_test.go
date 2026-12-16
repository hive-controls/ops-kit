package cockpit_test

import (
	"context"
	"errors"
	"net"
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
	"github.com/hive-controls/ops-kit/internal/formats"
)

func metaClient(t *testing.T, url string, env map[string]string, mutate func(*cockpit.Config)) *cockpit.Client {
	t.Helper()
	cfg := cockpit.Config{
		APIURL:    url,
		IngestURL: url,
		MachineID: "ws-example-01",
		EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return cockpit.NewClient(cfg)
}

func TestGetMetaDecodesBothForms(t *testing.T) {
	var body string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.Method != http.MethodGet || r.URL.Path != cockpitapi.RouteMeta {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	short := `{"contract_version":"1.1","mode":"fleet"}`
	full := `{"contract_version":"1.1","server_version":"2.0.0","mode":"local","capabilities":["bus","fleet.nodes"]}`

	body = short
	c := metaClient(t, srv.URL, nil, nil)
	m, err := c.GetMeta(context.Background())
	if err != nil || m.ContractVersion != "1.1" || m.Mode != cockpitapi.MetaModeFleet || m.ServerVersion != "" || len(m.Capabilities) != 0 {
		t.Fatalf("short form = %+v, %v", m, err)
	}
	if auth != "" {
		t.Fatalf("no credential configured, Authorization = %q, want none", auth)
	}

	body = full
	c = metaClient(t, srv.URL, map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1", "OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}, nil)
	m, err = c.GetMeta(context.Background())
	if err != nil || m.ServerVersion != "2.0.0" || m.Mode != cockpitapi.MetaModeLocal || len(m.Capabilities) != 2 {
		t.Fatalf("full form = %+v, %v", m, err)
	}
	if auth != "Bearer read-tok-1" {
		t.Fatalf("Authorization = %q, want the read credential", auth)
	}

	// Machine credential only: it is used when no read credential resolves.
	c = metaClient(t, srv.URL, map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}, nil)
	if _, err = c.GetMeta(context.Background()); err != nil || auth != "Bearer machine-tok-1" {
		t.Fatalf("machine-only: err=%v auth=%q", err, auth)
	}
}

func TestGetMetaLegacyServerIsTypedNotString(t *testing.T) {
	status := http.StatusNotFound
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, nil, nil)

	if _, err := c.GetMeta(context.Background()); !errors.Is(err, cockpit.ErrLegacyServer) {
		t.Fatalf("404 err = %v, want ErrLegacyServer", err)
	}
	// Negative control: a 500 is an ordinary API error, never "legacy".
	status = http.StatusInternalServerError
	_, err := c.GetMeta(context.Background())
	var apiErr *cockpit.APIError
	if errors.Is(err, cockpit.ErrLegacyServer) || !errors.As(err, &apiErr) || apiErr.StatusCode != 500 {
		t.Fatalf("500 err = %v, want *APIError(500) and not legacy", err)
	}
}

func TestGetMetaRejectsBodyWithoutContractVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer srv.Close()
	if _, err := metaClient(t, srv.URL, nil, nil).GetMeta(context.Background()); err == nil {
		t.Fatal("empty meta accepted")
	}
}

func TestEvaluateMetaMajor(t *testing.T) {
	now := time.Now()
	cases := map[string]string{
		"1.0":     cockpit.HandshakeCompatible,
		"1.99":    cockpit.HandshakeCompatible,
		"2.0":     cockpit.HandshakeIncompatible,
		"0.9":     cockpit.HandshakeIncompatible,
		"garbage": cockpit.HandshakeIncompatible,
	}
	for v, want := range cases {
		if got := cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: v, Mode: "fleet"}, now).Status; got != want {
			t.Errorf("EvaluateMeta(%q) = %s, want %s", v, got, want)
		}
	}
}

func TestMetaCacheRoundTripAndUnknowns(t *testing.T) {
	dir := t.TempDir()
	const url = "http://127.0.0.1:18080"
	at := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

	if hs := cockpit.ReadMetaCache(dir, url); hs.Status != cockpit.HandshakeUnknown {
		t.Fatalf("missing cache = %s, want unknown", hs.Status)
	}
	meta := cockpitapi.Meta{ContractVersion: "1.1", ServerVersion: "2.0.0", Mode: "fleet", Capabilities: []string{cockpitapi.CapabilityFleetNodes}}
	if err := cockpit.WriteMetaCache(dir, url+"/", &meta, at); err != nil {
		t.Fatal(err)
	}
	hs := cockpit.ReadMetaCache(dir, url)
	if hs.Status != cockpit.HandshakeCompatible || !hs.FetchedAt.Equal(at) || !hs.Capable(cockpitapi.CapabilityFleetNodes) || hs.Capable(cockpitapi.CapabilityBus) {
		t.Fatalf("round trip = %+v", hs)
	}
	// Wrong server URL: unknown (negative control for the URL guard).
	if hs := cockpit.ReadMetaCache(dir, "http://127.0.0.1:19999"); hs.Status != cockpit.HandshakeUnknown {
		t.Fatalf("wrong-URL cache = %s, want unknown", hs.Status)
	}
	if hs := cockpit.ReadMetaCache(dir, url); hs.Status == cockpit.HandshakeUnknown {
		t.Fatal("same-URL cache must not be unknown")
	}

	// Legacy record.
	if err := cockpit.WriteMetaCache(dir, url, nil, at); err != nil {
		t.Fatal(err)
	}
	if hs := cockpit.ReadMetaCache(dir, url); hs.Status != cockpit.HandshakeLegacy {
		t.Fatalf("legacy cache = %s", hs.Status)
	}

	// Corrupt and truncated files read as unknown.
	for _, junk := range []string{"{not json", "", `{"version":1,"server_url":"` + url + `","fetched_at":"nope"}`} {
		if err := os.WriteFile(filepath.Join(dir, cockpit.MetaCacheFilename), []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if hs := cockpit.ReadMetaCache(dir, url); hs.Status != cockpit.HandshakeUnknown {
			t.Fatalf("corrupt cache %q = %s, want unknown", junk, hs.Status)
		}
	}
}

func TestReadMetaCacheNeverDials(t *testing.T) {
	var accepted atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	url := "http://" + ln.Addr().String()

	var transported atomic.Int32
	prev := http.DefaultTransport
	http.DefaultTransport = roundTripFn(func(*http.Request) (*http.Response, error) {
		transported.Add(1)
		return nil, errors.New("network is forbidden in this test")
	})
	defer func() { http.DefaultTransport = prev }()

	dir := t.TempDir()
	meta := cockpitapi.Meta{ContractVersion: "1.1", Mode: "fleet"}
	if err := cockpit.WriteMetaCache(dir, url, &meta, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{url, "http://127.0.0.1:1", ""} {
		_ = cockpit.ReadMetaCache(dir, u)
	}
	_, _ = cockpit.ReadPushState(dir, url)
	time.Sleep(50 * time.Millisecond)
	if accepted.Load() != 0 || transported.Load() != 0 {
		t.Fatalf("readers touched the network: accepted=%d transported=%d", accepted.Load(), transported.Load())
	}
}

type roundTripFn func(*http.Request) (*http.Response, error)

func (f roundTripFn) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLabelFromProfileAndEnvironment(t *testing.T) {
	prof := formats.ProfileConfig{Cockpit: &formats.CockpitConfig{APIURL: "http://127.0.0.1:1", Label: "from-profile"}}
	env := map[string]string{}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	if got := cockpit.ResolveConfig(prof, lookup).Label; got != "from-profile" {
		t.Fatalf("profile label = %q", got)
	}
	env["OPSKIT_COCKPIT_LABEL"] = "from-env"
	if got := cockpit.ResolveConfig(prof, lookup).Label; got != "from-env" {
		t.Fatalf("environment must win, got %q", got)
	}
	env["OPSKIT_COCKPIT_LABEL"] = "  "
	if got := cockpit.ResolveConfig(prof, lookup).Label; got != "from-profile" {
		t.Fatalf("blank environment must not erase the profile label, got %q", got)
	}
	if got := cockpit.ResolveConfig(formats.ProfileConfig{}, func(string) (string, bool) { return "", false }).Label; got != "" {
		t.Fatalf("unset label = %q, want empty", got)
	}
}

func TestProfileLabelRoundTripKeepsCommentsAndUnknownKeys(t *testing.T) {
	src := "# my machine\nversion: 1\ncockpit:\n  api_url: https://cockpit.example.com # the fleet\n  custom_user_key: keep-me\nx_unknown_top: 7\n"
	out, err := formats.PatchYAML([]byte(src), []string{"cockpit"}, map[string]any{"label": "studio"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"# my machine", "# the fleet", "custom_user_key: keep-me", "x_unknown_top: 7", "label: studio"} {
		if !strings.Contains(text, want) {
			t.Errorf("patched profile lost %q:\n%s", want, text)
		}
	}
	// The schema is closed to unknown keys on load, so load a known-keys profile
	// patched the same way to prove the written label validates.
	known, err := formats.PatchYAML([]byte("# my machine\nversion: 1\ncockpit:\n  api_url: https://cockpit.example.com\n"), []string{"cockpit"}, map[string]any{"label": "studio"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	prof, err := formats.LoadProfileYAML(known)
	if err != nil || prof.Cockpit == nil || prof.Cockpit.Label != "studio" {
		t.Fatalf("patched profile does not load: %+v %v", prof.Cockpit, err)
	}
	// The schema's label pattern still rejects a free-text label.
	if _, err := formats.LoadProfileYAML([]byte("version: 1\ncockpit:\n  api_url: https://cockpit.example.com\n  label: \"has spaces\"\n")); err == nil {
		t.Fatal("schema accepted a label with spaces")
	}
}

// TestGetMetaSendsCredentialsOnlyToTheirHost pins the finding that the API and
// Ingest base URLs can be different hosts: the machine credential is configured
// for the Ingest host and must never be sent to a different API host.
func TestGetMetaSendsCredentialsOnlyToTheirHost(t *testing.T) {
	var apiAuth, ingestAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"contract_version":"1.1","mode":"fleet"}`))
	}))
	defer api.Close()
	ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ingestAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"contract_version":"1.1","mode":"fleet"}`))
	}))
	defer ingest.Close()

	machineOnly := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}
	both := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1", "OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1"}
	split := func(cfg *cockpit.Config) { cfg.APIURL, cfg.IngestURL = api.URL, ingest.URL }

	// Different hosts, machine token only: nothing is sent.
	c := metaClient(t, api.URL, machineOnly, split)
	if _, err := c.GetMeta(context.Background()); err != nil || apiAuth != "" {
		t.Fatalf("machine token reached another host: err=%v auth=%q", err, apiAuth)
	}
	// Different hosts, read token configured: the read token goes to the API host.
	c = metaClient(t, api.URL, both, split)
	if _, err := c.GetMeta(context.Background()); err != nil || apiAuth != "Bearer read-tok-1" {
		t.Fatalf("read credential not preferred: err=%v auth=%q", err, apiAuth)
	}
	// Same origin: the machine token may be used as the fallback (negative control).
	c = metaClient(t, api.URL, machineOnly, nil)
	if _, err := c.GetMeta(context.Background()); err != nil || apiAuth != "Bearer machine-tok-1" {
		t.Fatalf("same-origin fallback lost: err=%v auth=%q", err, apiAuth)
	}
	if ingestAuth != "" {
		t.Fatalf("the Ingest host received a meta request: %q", ingestAuth)
	}
}

func TestHandshakeFullFormIsAuthoritativeForCapabilities(t *testing.T) {
	now := time.Now()
	short := cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: "1.1", Mode: "fleet"}, now)
	full := cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: "1.1", ServerVersion: "2.0.0", Mode: "fleet"}, now)
	fullCap := cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: "1.1", ServerVersion: "2.0.0", Mode: "fleet", Capabilities: []string{cockpitapi.CapabilityFleetNodes}}, now)
	if short.FullForm() || !full.FullForm() || !fullCap.FullForm() {
		t.Fatalf("FullForm: short=%v full=%v fullCap=%v", short.FullForm(), full.FullForm(), fullCap.FullForm())
	}
	if full.Capable(cockpitapi.CapabilityFleetNodes) || !fullCap.Capable(cockpitapi.CapabilityFleetNodes) {
		t.Fatal("Capable must follow the advertised list")
	}
	if cockpit.EvaluateMeta(cockpitapi.Meta{ContractVersion: "9.0", ServerVersion: "x"}, now).FullForm() {
		t.Fatal("an incompatible server is never a usable full form")
	}
}
