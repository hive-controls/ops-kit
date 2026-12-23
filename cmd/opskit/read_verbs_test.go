package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/store"
)

// readFx is one hermetic machine for the read verbs: temp config and data dirs
// behind an injected resolver, and an optional loopback Cockpit stub. http, when
// set, is the HTTP client the verbs reach the Cockpit with.
type readFx struct {
	t        *testing.T
	res      paths.Resolver
	dataDir  string
	srv      *httptest.Server
	requests atomic.Int32
	handler  func(w http.ResponseWriter, r *http.Request)
	http     *http.Client
}

// sentCall is one request a deadlineTransport saw: its path, its context's deadline, when it was sent and what
// ended it (nil for an answer).
type sentCall struct {
	path     string
	deadline time.Time
	sent     time.Time
	ended    error
}

// errNoDeadline ends a request that carries no deadline of its own.
var errNoDeadline = errors.New("the request carried no deadline")

// deadlineTransport records each request's deadline, when it was sent and what ended it, and fails at once a
// request that has no deadline, so a call without a deadline of its own fails the test instead of hanging it. With
// base it sends each request on through base; without one it is a Cockpit that never answers: each request waits
// until its own context ends and fails with that context's error.
type deadlineTransport struct {
	base  http.RoundTripper
	mu    sync.Mutex
	calls []sentCall
}

func (d *deadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := sentCall{path: r.URL.Path, sent: time.Now()}
	ctx := r.Context()
	var ok bool
	if c.deadline, ok = ctx.Deadline(); !ok {
		c.ended = errNoDeadline
		d.record(c)
		return nil, errNoDeadline
	}
	if d.base != nil {
		resp, err := d.base.RoundTrip(r)
		c.ended = err
		d.record(c)
		return resp, err
	}
	<-ctx.Done()
	c.ended = ctx.Err()
	d.record(c)
	return nil, ctx.Err()
}

func (d *deadlineTransport) record(c sentCall) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, c)
}

func (d *deadlineTransport) sentCalls() []sentCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]sentCall(nil), d.calls...)
}

// wantDeadlines fails the test unless the Cockpit was called n times and every call carried the deadline timeout
// after a moment between before (when the verb began) and the call's send: the deadline the code set, not how long
// the machine took to fail.
func wantDeadlines(t *testing.T, what string, calls []sentCall, n int, before time.Time, timeout time.Duration) {
	t.Helper()
	if len(calls) != n {
		t.Fatalf("%s: %d Cockpit call(s) %+v, want %d", what, len(calls), calls, n)
	}
	for _, c := range calls {
		if lo, hi := before.Add(timeout), c.sent.Add(timeout); c.deadline.Before(lo) || c.deadline.After(hi) {
			t.Fatalf("%s: the call to %s had the deadline %v (ended by %v), want %s after a moment between the verb's start and the send (between %v and %v)",
				what, c.path, c.deadline, c.ended, timeout, lo, hi)
		}
	}
}

// unreachable points fx at a Cockpit that refuses the connection, through a transport that records each call's
// deadline, and returns the env lookup and the transport.
func (fx *readFx) unreachable() (func(string) (string, bool), *deadlineTransport) {
	env := fx.withCockpit(func(http.ResponseWriter, *http.Request) {})
	fx.srv.Close()
	rec := &deadlineTransport{base: http.DefaultTransport}
	fx.http = &http.Client{Transport: rec}
	return env, rec
}

func newReadFx(t *testing.T) *readFx {
	t.Helper()
	base := t.TempDir()
	home, cfg, data := filepath.Join(base, "home"), filepath.Join(base, "cfg"), filepath.Join(base, "data")
	for _, d := range []string{home, cfg, data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fx := &readFx{t: t, dataDir: data}
	fx.res = paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfg, true
			case "OPSKIT_DATA_DIR":
				return data, true
			}
			return "", false
		},
	}
	return fx
}

// withCockpit starts the stub and returns the env lookup that points at it.
func (fx *readFx) withCockpit(handler func(w http.ResponseWriter, r *http.Request)) func(string) (string, bool) {
	fx.handler = handler
	fx.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.requests.Add(1)
		fx.handler(w, r)
	}))
	fx.t.Cleanup(fx.srv.Close)
	return surfaceCockpitEnv(fx.srv.URL)
}

func (fx *readFx) cacheMeta(meta *cockpitapi.Meta) {
	fx.t.Helper()
	if err := cockpit.WriteMetaCache(fx.dataDir, fx.srv.URL, meta, time.Now()); err != nil {
		fx.t.Fatal(err)
	}
}

func fullMetaWith(caps ...string) *cockpitapi.Meta {
	return &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: caps}
}

var noEnv = func(string) (string, bool) { return "", false }

func (fx *readFx) seedMemory(entries ...store.Entry) {
	fx.t.Helper()
	dbPath, _ := fx.res.MemoryDBPath()
	mem, err := store.OpenMemoryStore(dbPath)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = mem.Close() }()
	for _, e := range entries {
		if _, err := mem.WriteEntry(context.Background(), e); err != nil {
			fx.t.Fatal(err)
		}
	}
}

type verbResult struct {
	code        int
	stdout, err string
	env         parsedEnvelope
}

func (r verbResult) failure(t *testing.T, wantCode string) {
	t.Helper()
	if r.code == 0 || r.env.OK || r.env.Error == nil || r.env.Error.Code != wantCode {
		t.Fatalf("want a failed envelope with code %q, got exit=%d env=%+v\nstdout=%s\nstderr=%s", wantCode, r.code, r.env.Error, r.stdout, r.err)
	}
	if string(r.env.Data) != "null" {
		t.Fatalf("a failed read verb carries no data, got %s", r.env.Data)
	}
}

func runVerb(t *testing.T, name string, call func(args []string, out, errw *bytes.Buffer) int, args ...string) verbResult {
	t.Helper()
	var out, errw bytes.Buffer
	code := call(args, &out, &errw)
	res := verbResult{code: code, stdout: out.String(), err: errw.String()}
	for _, a := range args {
		if a == "--json" {
			res.env = requireEnvelope(t, name, out.String())
		}
	}
	return res
}

func (fx *readFx) nodes(env func(string) (string, bool), args ...string) verbResult {
	return runVerb(fx.t, "fleet nodes", func(a []string, out, errw *bytes.Buffer) int {
		return runFleetNodes(fx.res, a, out, errw, env, fx.http)
	}, args...)
}

func (fx *readFx) memory(env func(string) (string, bool), args ...string) verbResult {
	return runVerb(fx.t, "memory", func(a []string, out, errw *bytes.Buffer) int {
		return runMemoryWithDeps(a, out, errw, fx.res, env, fx.http)
	}, args...)
}

func (fx *readFx) bus(env func(string) (string, bool), args ...string) verbResult {
	return runVerb(fx.t, "bus", func(a []string, out, errw *bytes.Buffer) int {
		return runBusWithDeps(a, nil, out, errw, fx.res, env, func() (string, error) { return fx.dataDir, nil }, fx.http)
	}, args...)
}

func nodesBody(now time.Time) cockpitapi.NodeListResponse {
	at := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	return cockpitapi.NodeListResponse{Nodes: []cockpitapi.Node{
		{MachineID: "mac-1", Label: "Studio", LastSeen: at(-time.Minute), InventoryReceivedAt: at(-10 * time.Minute),
			Inventory: &cockpitapi.NodeInventory{Version: 1, OpskitVersion: "v0.2.0", OS: "darwin", Arch: "arm64", CollectedAt: at(-11 * time.Minute),
				Repos: []cockpitapi.RepoInventory{{Slug: "ops-kit", Projection: "local", Exists: true}}},
			Doctor: &cockpitapi.DoctorSummary{GeneratedAt: at(-time.Hour), Summary: cockpitapi.DoctorCounts{Total: 1, Pass: 1},
				Checks: []cockpitapi.DoctorCheck{{ID: "budget", Status: "pass", Mechanism: "live"}}}},
		{MachineID: "old-box", LastSeen: at(-72 * time.Hour), InventoryReceivedAt: at(-6 * time.Hour)},
		{MachineID: "skew-box", LastSeen: at(30 * time.Hour), InventoryReceivedAt: at(30 * time.Hour)},
	}}
}

func TestFleetNodesListAndDetailHumanAndJSON(t *testing.T) {
	fx := newReadFx(t)
	body := nodesBody(time.Now())
	env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/v1/fleet/nodes":
			_ = json.NewEncoder(w).Encode(body)
		case "/v1/fleet/nodes/mac-1":
			_ = json.NewEncoder(w).Encode(body.Nodes[0])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	res := fx.nodes(env)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.err)
	}
	for _, want := range []string{"mac-1", "Studio", "old-box", "STALE", "clock differs", "not reported", "liveness only, not health"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("list output lacks %q:\n%s", want, res.stdout)
		}
	}

	res = fx.nodes(env, "mac-1")
	for _, want := range []string{"Machine mac-1", "ops-kit", "projection: local", "budget", "live", "opskit doctor --board"} {
		if res.code != 0 || !strings.Contains(res.stdout, want) {
			t.Errorf("detail output lacks %q (exit %d):\n%s", want, res.code, res.stdout)
		}
	}

	res = fx.nodes(env, "--json")
	if res.code != 0 || res.env.Kind != kindFleetNodes || !res.env.OK {
		t.Fatalf("json list: %+v", res)
	}
	var list cockpitapi.NodeListResponse
	if err := json.Unmarshal(res.env.Data, &list); err != nil || len(list.Nodes) != 3 || list.Nodes[0].MachineID != "mac-1" {
		t.Fatalf("data must be the contract's {nodes:[Node]} shape: %s (%v)", res.env.Data, err)
	}
	var stale, skew bool
	for _, w := range res.env.Warnings {
		stale = stale || strings.HasPrefix(w, "old-box: inventory is stale")
		skew = skew || strings.HasPrefix(w, "skew-box:") && strings.Contains(w, "clock differs")
	}
	if !stale || !skew {
		t.Fatalf("warnings must name the stale and clock-skewed machines: %q", res.env.Warnings)
	}

	res = fx.nodes(env, "mac-1", "--json")
	var one cockpitapi.Node
	if res.code != 0 || json.Unmarshal(res.env.Data, &one) != nil || one.MachineID != "mac-1" || one.Doctor == nil || one.Inventory == nil {
		t.Fatalf("json detail must be one Node: %s", res.env.Data)
	}

	res = fx.nodes(env, "ghost", "--json")
	res.failure(t, errCodeCockpitNotServed) // no cache: a 404 cannot be told from a legacy server
}

func TestFleetNodesCapabilityGatingByCacheState(t *testing.T) {
	cases := []struct {
		name         string
		meta         *cockpitapi.Meta
		cached       bool
		wantCode     string // "" means success
		wantRequests int32
		hint         string
	}{
		{name: "no cache attempts the call", cached: false, wantRequests: 1},
		{name: "full meta advertising fleet.nodes", cached: true, meta: fullMetaWith(cockpitapi.CapabilityFleetNodes), wantRequests: 1},
		{name: "full meta lacking fleet.nodes fails fast", cached: true, meta: fullMetaWith(cockpitapi.CapabilityBus), wantCode: errCodeCockpitNotServed, hint: `"fleet.nodes"`},
		{name: "cached legacy fails fast", cached: true, meta: nil, wantCode: errCodeCockpitNotServed, hint: "legacy (unversioned)"},
	}
	for _, c := range cases {
		fx := newReadFx(t)
		env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(cockpitapi.NodeListResponse{Nodes: []cockpitapi.Node{{MachineID: "m-1", LastSeen: time.Now().UTC().Format(time.RFC3339)}}})
		})
		if c.cached {
			fx.cacheMeta(c.meta)
		}
		res := fx.nodes(env, "--json")
		if c.wantCode == "" {
			if res.code != 0 || !res.env.OK {
				t.Errorf("%s: %+v", c.name, res)
			}
		} else {
			res.failure(t, c.wantCode)
			if !strings.Contains(res.env.Error.Message, c.hint) {
				t.Errorf("%s: message %q does not name %q", c.name, res.env.Error.Message, c.hint)
			}
			if res.env.Error.Hint == "" {
				t.Errorf("%s: the error needs a hint", c.name)
			}
		}
		if got := fx.requests.Load(); got != c.wantRequests {
			t.Errorf("%s: %d requests reached the Cockpit, want %d", c.name, got, c.wantRequests)
		}
	}
}

func TestFleetNodesFailureCodes(t *testing.T) {
	// No Cockpit configured: a distinct code, with a hint.
	fx := newReadFx(t)
	res := fx.nodes(noEnv, "--json")
	res.failure(t, errCodeCockpitUnconfigured)
	if res.env.Error.Hint == "" {
		t.Error("cockpit_unconfigured needs a hint")
	}

	// The Cockpit refuses the credential.
	fx = newReadFx(t)
	env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	fx.nodes(env, "--json").failure(t, errCodeCockpitAuth)

	// The Cockpit errors.
	fx = newReadFx(t)
	env = fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	fx.nodes(env, "--json").failure(t, errCodeCockpitUnreachable)

	// The network is down: a closed port fails with a clear code, in bounded time:
	// the read deadline bounds the call, whatever the machine takes to refuse it.
	fx = newReadFx(t)
	env, rec := fx.unreachable()
	before := time.Now()
	fx.nodes(env, "--json").failure(t, errCodeCockpitUnreachable)
	wantDeadlines(t, "fleet nodes", rec.sentCalls(), 1, before, cockpit.DefaultReadTimeout)

	// More than one machine id is a usage error.
	fx = newReadFx(t)
	res = fx.nodes(noEnv, "a", "b", "--json")
	if res.code != 2 || res.env.Error == nil || res.env.Error.Code != errCodeUsage {
		t.Fatalf("usage: %+v", res)
	}
}

func TestFleetHelpDescribesNodesAsMachines(t *testing.T) {
	var out, errw bytes.Buffer
	if code := runFleet([]string{"help"}, &out, &errw); code != 0 || !strings.Contains(out.String(), "MACHINES") || !strings.Contains(out.String(), "not overlay repositories") {
		t.Fatalf("fleet help must say nodes lists machines: exit %d\n%s", code, out.String())
	}
	out.Reset()
	runFleet([]string{"nodes", "--help"}, &out, &errw)
	if !strings.Contains(errw.String(), "MACHINES") || !strings.Contains(errw.String(), "-json") {
		t.Fatalf("fleet nodes --help must describe machines and list its flags: %s", errw.String())
	}
}

func TestMemorySearchIsLocalWithNoCockpit(t *testing.T) {
	fx := newReadFx(t)
	fx.seedMemory(store.Entry{ID: "local-aaaa1111", Project: "ops-kit", Kind: "decision", Title: "Guard rule", Summary: "MemGuard summary", Body: "body"})

	res := fx.memory(noEnv, "search", "MemGuard")
	if res.code != 0 || !strings.Contains(res.stdout, "local-aaaa1111") || !strings.Contains(res.stdout, "opskit memory show") || !strings.Contains(res.stdout, "[local]") {
		t.Fatalf("local search must work with no Cockpit configured: exit %d\n%s\n%s", res.code, res.stdout, res.err)
	}
	res = fx.memory(noEnv, "search", "MemGuard", "--fleet")
	if res.code != 0 || !strings.Contains(res.err, "no Cockpit is configured") {
		t.Fatalf("--fleet with no Cockpit must say so: exit %d\n%s", res.code, res.err)
	}
	res = fx.memory(noEnv, "search", "MemGuard", "--fleet", "--json")
	if res.code != 0 || len(res.env.Warnings) != 1 || !strings.Contains(res.env.Warnings[0], "no Cockpit is configured") {
		t.Fatalf("json must warn: %+v", res.env.Warnings)
	}
	var data struct {
		FleetRequested bool `json:"fleet_requested"`
		FleetSearched  bool `json:"fleet_searched"`
	}
	if err := json.Unmarshal(res.env.Data, &data); err != nil || !data.FleetRequested || data.FleetSearched {
		t.Fatalf("state must be honest: %s", res.env.Data)
	}

	if r := fx.memory(noEnv, "search", "--json"); r.code != 2 || r.env.Error.Code != errCodeUsage {
		t.Fatalf("no query: %+v", r)
	}
	if r := fx.memory(noEnv, "search", "x", "--limit", "0", "--json"); r.code != 2 || r.env.Error.Code != errCodeUsage {
		t.Fatalf("bad limit: %+v", r)
	}
	if r := fx.memory(noEnv, "nope"); r.code != 2 {
		t.Fatalf("unknown subcommand: %+v", r)
	}
}

func TestMemorySearchFleetArmAndDegrade(t *testing.T) {
	fx := newReadFx(t)
	fx.seedMemory(store.Entry{ID: "local-aaaa1111", Project: "ops-kit", Kind: "decision", Title: "Guard rule", Summary: "MemGuard summary", Body: "body"})
	fail := false
	env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(cockpitapi.FleetMemorySearchResponse{Results: []cockpitapi.FleetMemoryHit{
			{ID: "remote-bbbb2222", Title: "Remote", Repo: "ops-kit", Summary: "MemGuard remote", Action: "decision", MachineLabel: "box", Score: 0.5},
		}})
	})
	res := fx.memory(env, "search", "MemGuard", "--fleet")
	if res.code != 0 || !strings.Contains(res.stdout, "remote-bbbb2222") || !strings.Contains(res.stdout, "[fleet@box]") || !strings.Contains(res.stdout, "local-aaaa1111") {
		t.Fatalf("fleet search: exit %d\n%s\n%s", res.code, res.stdout, res.err)
	}
	if fx.requests.Load() != 1 {
		t.Fatalf("requests = %d", fx.requests.Load())
	}
	// Without --fleet the Cockpit is not asked.
	if res = fx.memory(env, "search", "MemGuard"); res.code != 0 || fx.requests.Load() != 1 || strings.Contains(res.stdout, "remote-bbbb2222") {
		t.Fatalf("local-only by default: exit %d requests=%d\n%s", res.code, fx.requests.Load(), res.stdout)
	}
	// A failing fleet degrades to the local rows with a note, as the MCP tool does.
	fail = true
	res = fx.memory(env, "search", "MemGuard", "--fleet", "--json")
	if res.code != 0 || !res.env.OK || len(res.env.Warnings) != 1 || !strings.Contains(res.env.Warnings[0], "fleet search unavailable; local results only") {
		t.Fatalf("degrade: %+v", res)
	}
	var data struct {
		Results []struct{ ID string } `json:"results"`
	}
	if err := json.Unmarshal(res.env.Data, &data); err != nil || len(data.Results) != 1 || data.Results[0].ID != "local-aaaa1111" {
		t.Fatalf("degraded data: %s", res.env.Data)
	}
}

func TestMemoryShowLocalAndFleet(t *testing.T) {
	fx := newReadFx(t)
	fx.seedMemory(store.Entry{ID: "local-aaaa1111", Project: "ops-kit", Kind: "decision", Title: "Guard rule", Summary: "sum", Body: "local body text"})
	env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == "/v1/memory/remote-bbbb2222" {
			_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "remote-bbbb2222", Title: "Remote", Repo: "ops-kit", Body: "remote body", MachineLabel: "box", Tags: []string{"t"}, CreatedAt: "2026-01-01T00:00:00Z"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	res := fx.memory(env, "show", "local-aaaa")
	if res.code != 0 || !strings.Contains(res.stdout, "local body text") || fx.requests.Load() != 0 {
		t.Fatalf("a local show must not touch the Cockpit: exit %d requests=%d\n%s", res.code, fx.requests.Load(), res.stdout)
	}
	res = fx.memory(env, "show", "local-aaaa1111", "--fleet", "--json")
	res.failure(t, errCodeCockpitNotServed) // --fleet reads the Cockpit only; the local id is not there, and with no cache a 404 is not-served

	res = fx.memory(env, "show", "remote-bbbb2222", "--fleet", "--json")
	var data struct {
		Source      string                  `json:"source"`
		FleetRecord *cockpitapi.MemoryEntry `json:"fleet_record"`
	}
	if res.code != 0 || json.Unmarshal(res.env.Data, &data) != nil || data.Source != "fleet" || data.FleetRecord == nil || data.FleetRecord.CreatedAt != "2026-01-01T00:00:00Z" || data.FleetRecord.Tags[0] != "t" {
		t.Fatalf("fleet show must carry the Cockpit's own record: %+v\n%s", res, res.env.Data)
	}
	if res = fx.memory(env, "show", "remote-bbbb2222", "--fleet"); !strings.Contains(res.stdout, "remote body") {
		t.Fatalf("fleet show text: %s", res.stdout)
	}

	// An id nobody has.
	fx.memory(env, "show", "ghost-ghost", "--json").failure(t, errCodeNotFound)
	// --fleet with no Cockpit.
	fx2 := newReadFx(t)
	fx2.memory(noEnv, "show", "x-1", "--fleet", "--json").failure(t, errCodeCockpitUnconfigured)
	// Usage.
	if r := fx.memory(env, "show", "--json"); r.code != 2 || r.env.Error.Code != errCodeUsage {
		t.Fatalf("no id: %+v", r)
	}
}

func TestMemoryShowFleetGatingByCacheState(t *testing.T) {
	cases := []struct {
		name     string
		meta     *cockpitapi.Meta
		wantCode string
		wantReq  int32
	}{
		{"full meta without memory", fullMetaWith(cockpitapi.CapabilityBus), errCodeCockpitNotServed, 0},
		{"legacy", nil, errCodeCockpitNotServed, 0},
		{"full meta with memory: 404 is a missing entry", fullMetaWith(cockpitapi.CapabilityMemory), errCodeNotFound, 1},
	}
	for _, c := range cases {
		fx := newReadFx(t)
		env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
		fx.cacheMeta(c.meta)
		fx.memory(env, "show", "some-id", "--fleet", "--json").failure(t, c.wantCode)
		if got := fx.requests.Load(); got != c.wantReq {
			t.Errorf("%s: %d requests, want %d", c.name, got, c.wantReq)
		}
	}
}

func TestBusGetLocalAndNotFound(t *testing.T) {
	fx := newReadFx(t)
	msgPath, _ := fx.res.MessagesDBPath()
	ms, err := store.OpenMessageStore(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "ops-kit", ToProject: "repo-a", Subject: "Hello", Body: "body text", CreatedAt: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	_ = ms.Close()

	res := fx.bus(noEnv, "get", "local-msg", "--project", "repo-a")
	if res.code != 0 || !strings.Contains(res.stdout, "Message local-msg-0001") || !strings.Contains(res.stdout, "body text") {
		t.Fatalf("bus get: exit %d\n%s\n%s", res.code, res.stdout, res.err)
	}
	fx.bus(noEnv, "get", "ghost-msg", "--json").failure(t, errCodeNotFound)
	if r := fx.bus(noEnv, "get", "--json"); r.code != 2 || r.env.Error.Code != errCodeUsage {
		t.Fatalf("no id: %+v", r)
	}
}

func TestBusInboxCursorPagesAndGates(t *testing.T) {
	fx := newReadFx(t)
	var cursorSeen atomic.Value
	cursorSeen.Store("")
	env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
		cursorSeen.Store(r.URL.Query().Get(cockpitapi.QueryCursor))
		_ = json.NewEncoder(w).Encode(cockpitapi.BusListResponse{
			Messages:   []cockpitapi.BusEnvelope{{ID: "older-msg-0001", ToProject: "repo-a", Subject: "Older", CreatedAt: "2026-01-01T00:00:00Z", Status: "unread"}},
			NextCursor: "page-3",
		})
	})
	// No cache: the call is attempted and the cursor reaches the server.
	res := fx.bus(env, "inbox", "--project", "repo-a", "--cursor", "page-2", "--json")
	var data struct {
		Messages   []struct{ ID string } `json:"messages"`
		NextCursor string                `json:"next_cursor"`
	}
	if res.code != 0 || json.Unmarshal(res.env.Data, &data) != nil || data.NextCursor != "page-3" || len(data.Messages) != 1 {
		t.Fatalf("cursor page: %+v\n%s", res, res.env.Data)
	}
	if cursorSeen.Load() != "page-2" {
		t.Fatalf("server saw cursor %q", cursorSeen.Load())
	}
	res = fx.bus(env, "inbox", "--project", "repo-a", "--cursor", "page-2")
	if res.code != 0 || !strings.Contains(res.stdout, "More: opskit bus inbox --cursor page-3") {
		t.Fatalf("human output must say how to page: %s", res.stdout)
	}

	// Cached meta without the bus capability, and cached legacy: fail fast, no request.
	for name, meta := range map[string]*cockpitapi.Meta{"lacking": fullMetaWith(cockpitapi.CapabilityMemory), "legacy": nil} {
		before := fx.requests.Load()
		fx.cacheMeta(meta)
		fx.bus(env, "inbox", "--project", "repo-a", "--cursor", "page-2", "--json").failure(t, errCodeCockpitNotServed)
		if fx.requests.Load() != before {
			t.Errorf("%s: a request reached the Cockpit", name)
		}
	}
	// Without --cursor a legacy cache does not gate the inbox.
	if r := fx.bus(env, "inbox", "--project", "repo-a", "--json"); r.code != 0 {
		t.Fatalf("first page must not be gated: %+v", r)
	}

	// No Cockpit configured: a cursor has nothing to page.
	fx2 := newReadFx(t)
	fx2.bus(noEnv, "inbox", "--project", "repo-a", "--cursor", "c", "--json").failure(t, errCodeCockpitUnconfigured)

	// Unreachable: the bus pager's own Cockpit deadline bounds the call.
	fx3 := newReadFx(t)
	env3, rec := fx3.unreachable()
	before := time.Now()
	fx3.bus(env3, "inbox", "--project", "repo-a", "--cursor", "c", "--json").failure(t, errCodeCockpitUnreachable)
	wantDeadlines(t, "bus inbox --cursor", rec.sentCalls(), 1, before, busInboxFleetTimeout)
}

// busInboxFleetTimeout is the deadline bus.Inbox gives its Cockpit calls.
const busInboxFleetTimeout = 2 * time.Second

// An unreachable Cockpit is reported in bounded time: each call carries the read
// deadline the code set (for bus get one deadline over its calls, from the
// verb's start), whatever the machine takes to refuse a connection.
func TestMemoryShowAndBusGetUnreachableAreBounded(t *testing.T) {
	fx := newReadFx(t)
	env, rec := fx.unreachable()
	before := time.Now()
	fx.memory(env, "show", "some-id", "--fleet", "--json").failure(t, errCodeCockpitUnreachable)
	wantDeadlines(t, "memory show --fleet", rec.sentCalls(), 1, before, cockpit.DefaultReadTimeout)
	// bus get falls back to the local store; a miss there, with the Cockpit down, says so.
	rec = &deadlineTransport{base: http.DefaultTransport}
	fx.http = &http.Client{Transport: rec}
	before = time.Now()
	fx.bus(env, "get", "some-id", "--json").failure(t, errCodeCockpitUnreachable)
	wantDeadlines(t, "bus get", rec.sentCalls(), 1, before, cockpit.DefaultReadTimeout)
}

func TestClassifyCockpitError(t *testing.T) {
	api := func(status int) error { return &cockpit.APIError{StatusCode: status, Method: "GET", Path: "/x"} }
	cases := []struct {
		err  error
		want string
	}{
		{cockpit.ErrUnconfigured, errCodeCockpitUnconfigured},
		{&cockpit.NotServedError{Capability: "memory", Reason: "r"}, errCodeCockpitNotServed},
		{store.ErrNotFound, errCodeNotFound},
		{cockpit.ErrNoToken, errCodeCockpitAuth},
		{api(http.StatusUnauthorized), errCodeCockpitAuth},
		{api(http.StatusForbidden), errCodeCockpitAuth},
		{api(http.StatusInternalServerError), errCodeCockpitUnreachable},
		{api(http.StatusServiceUnavailable), errCodeCockpitBusy},
		{fmt.Errorf("%w: %w", bus.ErrFleetUnanswered, api(http.StatusServiceUnavailable)), errCodeCockpitBusy},
		{api(http.StatusTooManyRequests), errCodeCockpitUnreachable},
		{api(http.StatusBadRequest), errCodeCommandFailed},
		{context.DeadlineExceeded, errCodeCockpitUnreachable},
		{os.ErrInvalid, errCodeCommandFailed},
		{&cockpit.DecodeError{Route: "/v1/fleet/nodes", Err: os.ErrInvalid}, errCodeCockpitUnreachable},
		{bus.FleetMiss(bus.GetResult{FleetErr: api(http.StatusNotFound)}, store.ErrNotFound), errCodeCockpitNotServed},
		{fmt.Errorf("%w: %w", bus.ErrFleetUnanswered, api(http.StatusForbidden)), errCodeCockpitAuth},
		{fmt.Errorf("%w: %w", bus.ErrFleetUnanswered, context.DeadlineExceeded), errCodeCockpitUnreachable},
	}
	for _, c := range cases {
		if got, _ := classifyCockpitError(c.err); got != c.want {
			t.Errorf("%v: code %q, want %q", c.err, got, c.want)
		}
	}
}

const hostileText = "x\x1b[2J\x1b[31m\u202ey\x1b]0;PWNED\x07z"

func noTerminalHazard(t *testing.T, label, text string) {
	t.Helper()
	for _, r := range text {
		if r != '\n' && r != '\t' && (r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u202e' || r == '\u2066') {
			t.Errorf("%s carries the control or format character %U:\n%q", label, r, text)
			return
		}
	}
}

func TestTextOutputOfServerAndLocalStringsIsTerminalSafeAndJSONIsNot(t *testing.T) {
	fx := newReadFx(t)
	fx.seedMemory(store.Entry{ID: "local-aaaa1111", Project: "ops-kit", Title: "Local " + hostileText, Summary: "sum " + hostileText, Body: "body\nline2 " + hostileText})
	msgPath, _ := fx.res.MessagesDBPath()
	ms, err := store.OpenMessageStore(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "ops-kit", ToProject: "repo-a", Subject: "Subj " + hostileText, Body: "body " + hostileText, CreatedAt: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	_ = ms.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/fleet/nodes":
			_ = json.NewEncoder(w).Encode(cockpitapi.NodeListResponse{Nodes: []cockpitapi.Node{{MachineID: "m-" + hostileText, Label: hostileText, LastSeen: now,
				Inventory: &cockpitapi.NodeInventory{Repos: []cockpitapi.RepoInventory{{Slug: hostileText}}}}}})
		case strings.HasPrefix(r.URL.Path, "/v1/fleet/nodes/"):
			_ = json.NewEncoder(w).Encode(cockpitapi.Node{MachineID: "m-1", Label: hostileText, LastSeen: now,
				Inventory: &cockpitapi.NodeInventory{Repos: []cockpitapi.RepoInventory{{Slug: hostileText}}}})
		case r.URL.Path == "/v1/memory/search":
			_ = json.NewEncoder(w).Encode(cockpitapi.FleetMemorySearchResponse{Results: []cockpitapi.FleetMemoryHit{{ID: "remote-" + hostileText, Title: hostileText, Summary: hostileText, MachineLabel: hostileText}}})
		case strings.HasPrefix(r.URL.Path, "/v1/memory/"):
			_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "remote-1", Title: hostileText, Body: "line1\n" + hostileText, MachineLabel: hostileText})
		case r.URL.Path == "/v1/bus/messages" && r.URL.Query().Get("cursor") == "boom":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"bad \u001b[31mred \u202e","hint":"h"}`))
		case r.URL.Path == "/v1/bus/messages":
			_ = json.NewEncoder(w).Encode(cockpitapi.BusListResponse{Messages: []cockpitapi.BusEnvelope{{ID: "fleet-msg-0001", FromProject: hostileText, ToProject: "repo-a", Subject: hostileText, Body: hostileText}}, NextCursor: "c-" + hostileText})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	texts := map[string]verbResult{
		"fleet nodes":          fx.nodes(env),
		"fleet nodes m-1":      fx.nodes(env, "m-1"),
		"memory search":        fx.memory(env, "search", "Local", "--fleet"),
		"memory show local":    fx.memory(env, "show", "local-aaaa1111"),
		"memory show --fleet":  fx.memory(env, "show", "remote-1", "--fleet"),
		"bus get local":        fx.bus(env, "get", "local-msg-0001"),
		"bus inbox":            fx.bus(env, "inbox", "--project", "repo-a", "--include-read"),
		"bus inbox --cursor":   fx.bus(env, "inbox", "--project", "repo-a", "--cursor", "boom"),
		"memory show not-here": fx.memory(env, "show", "nothing-here-"+hostileText),
	}
	for label, res := range texts {
		noTerminalHazard(t, label+" stdout", res.stdout)
		noTerminalHazard(t, label+" stderr", res.err)
	}
	if got := texts["bus inbox --cursor"]; got.code == 0 || !strings.Contains(got.err, "red") {
		t.Fatalf("the Cockpit's error text must still be shown, neutralised: %+v", got)
	}
	if !strings.Contains(texts["memory show --fleet"].stdout, "line1\n") {
		t.Fatalf("a multi-line body keeps its newlines: %q", texts["memory show --fleet"].stdout)
	}

	// JSON is the data, escaped by the encoder and not rewritten.
	res := fx.nodes(env, "--json")
	if !strings.Contains(res.stdout, `\u001b[2J`) || !strings.Contains(res.stdout, `\u0007`) {
		t.Fatalf("--json must keep the raw strings (escaped): %s", res.stdout)
	}
	var list cockpitapi.NodeListResponse
	if err := json.Unmarshal(res.env.Data, &list); err != nil || list.Nodes[0].Label != hostileText {
		t.Fatalf("label must round-trip unmodified: %q (%v)", list.Nodes[0].Label, err)
	}
	res = fx.bus(env, "inbox", "--project", "repo-a", "--cursor", "boom", "--json")
	res.failure(t, errCodeCockpitUnreachable)
	if !strings.Contains(res.env.Error.Message, "bad") {
		t.Fatalf("error message: %q", res.env.Error.Message)
	}
	noTerminalHazard(t, "error.message", res.env.Error.Message)
}

// A hung Cockpit must not break a local answer, and every Cockpit read of the
// CLI sits under the one read deadline (the bus pager under its own, shorter
// one). Each verb makes one read, which its deadline ends. The test reads the
// number of reads, the deadline each carried and what ended it, not how long the
// machine took: the local work around the read (opening a store, finding the
// project) is not the read's.
func TestAHungCockpitDoesNotBreakLocalAnswersAndEveryReadIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a hung Cockpit does not break local answers and every read is bounded (waits for each deadline)")
	}
	t.Parallel()
	type run struct {
		name   string
		seed   func(fx *readFx) // not timed: creating a database can take seconds on a busy machine
		do     func(fx *readFx, env func(string) (string, bool)) verbResult
		ok     bool
		code   string
		within time.Duration // the deadline of each Cockpit call from the verb's start
	}
	runs := []run{
		{"bus get local id", func(fx *readFx) {
			msgPath, _ := fx.res.MessagesDBPath()
			ms, _ := store.OpenMessageStore(msgPath)
			_, _ = ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "a", ToProject: "repo-a", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z"})
			_ = ms.Close()
		}, func(fx *readFx, env func(string) (string, bool)) verbResult {
			return fx.bus(env, "get", "local-msg-0001", "--json")
		}, true, "", cockpit.DefaultReadTimeout},
		{"bus get unknown id", nil, func(fx *readFx, env func(string) (string, bool)) verbResult {
			return fx.bus(env, "get", "ghost-msg", "--json")
		}, false, errCodeCockpitUnreachable, cockpit.DefaultReadTimeout},
		{"memory search --fleet", func(fx *readFx) {
			fx.seedMemory(store.Entry{ID: "local-aaaa1111", Title: "Guard rule", Summary: "MemGuard", Body: "b"})
		}, func(fx *readFx, env func(string) (string, bool)) verbResult {
			return fx.memory(env, "search", "MemGuard", "--fleet", "--json")
		}, true, "", cockpit.DefaultReadTimeout},
		{"memory show --fleet", nil, func(fx *readFx, env func(string) (string, bool)) verbResult {
			return fx.memory(env, "show", "x-1", "--fleet", "--json")
		}, false, errCodeCockpitUnreachable, cockpit.DefaultReadTimeout},
		{"fleet nodes", nil, func(fx *readFx, env func(string) (string, bool)) verbResult { return fx.nodes(env, "--json") }, false, errCodeCockpitUnreachable, cockpit.DefaultReadTimeout},
		{"bus inbox --cursor", nil, func(fx *readFx, env func(string) (string, bool)) verbResult {
			return fx.bus(env, "inbox", "--project", "repo-a", "--cursor", "c", "--json")
		}, false, errCodeCockpitUnreachable, busInboxFleetTimeout},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			fx := newReadFx(t)
			release := make(chan struct{})
			env := fx.withCockpit(func(http.ResponseWriter, *http.Request) { <-release })
			defer close(release)
			rec := &deadlineTransport{base: http.DefaultTransport}
			fx.http = &http.Client{Transport: rec}
			if r.seed != nil {
				r.seed(fx)
			}
			before := time.Now()
			res := r.do(fx, env)
			if r.ok && (res.code != 0 || !res.env.OK) {
				t.Fatalf("must succeed from local data: exit %d\n%s\n%s", res.code, res.stdout, res.err)
			}
			if !r.ok {
				res.failure(t, r.code)
			}
			calls := rec.sentCalls()
			wantDeadlines(t, r.name, calls, 1, before, r.within)
			for _, c := range calls {
				if !errors.Is(c.ended, context.DeadlineExceeded) {
					t.Fatalf("the call to %s was ended by %v, want its deadline", c.path, c.ended)
				}
			}
		})
	}
}

func TestBusGetClassifiesAnUnansweringCockpitWhenTheIdIsNotLocal(t *testing.T) {
	cases := []struct {
		name    string
		handler func(w http.ResponseWriter, r *http.Request)
		code    string
	}{
		{"429", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, errCodeCockpitUnreachable},
		{"500", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, errCodeCockpitUnreachable},
		{"malformed JSON", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"messages": [ {"id": `)) }, errCodeCockpitUnreachable},
		{"401", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }, errCodeCockpitAuth},
		{"403", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, errCodeCockpitAuth},
		{"answers, no such message", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"messages":[]}`)) }, errCodeNotFound},
	}
	for _, c := range cases {
		fx := newReadFx(t)
		env := fx.withCockpit(c.handler)
		res := fx.bus(env, "get", "fleet-msg-0001", "--json")
		res.failure(t, c.code)
		if n := strings.Count(res.env.Error.Message, "did not answer"); n > 1 {
			t.Errorf("%s: the cause is stated %d times: %q", c.name, n, res.env.Error.Message)
		}
	}
	// An ambiguous local prefix is not a Cockpit problem, whatever the Cockpit does.
	fx := newReadFx(t)
	msgPath, _ := fx.res.MessagesDBPath()
	ms, _ := store.OpenMessageStore(msgPath)
	for _, id := range []string{"amb-msg-0001", "amb-msg-0002"} {
		_, _ = ms.Send(context.Background(), store.Message{ID: id, FromProject: "a", ToProject: "repo-a", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z"})
	}
	_ = ms.Close()
	env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	res := fx.bus(env, "get", "amb-msg", "--json")
	res.failure(t, errCodeCommandFailed)
	if strings.Contains(res.env.Error.Message, "did not answer") {
		t.Errorf("an ambiguous prefix must not blame the Cockpit: %q", res.env.Error.Message)
	}
}

func TestA404WithoutCachedProofIsToldApartByOneHandshakeCall(t *testing.T) {
	type want struct {
		code  string
		reqs  int32
		cache string // "", "short", "corrupt"
		meta  func(w http.ResponseWriter)
	}
	v2 := func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"contract_version":"1.2","server_version":"2","mode":"fleet","capabilities":["memory","fleet.nodes"]}`))
	}
	lacking := func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"contract_version":"1.2","server_version":"2","mode":"fleet","capabilities":["bus"]}`))
	}
	legacy := func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }
	down := func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	cases := map[string]want{
		"no cache, V2 server serving the route: no such item": {errCodeNotFound, 2, "", v2},
		"short-form cache, V2 server serving the route":       {errCodeNotFound, 2, "short", v2},
		"corrupt cache, V2 server serving the route":          {errCodeNotFound, 2, "corrupt", v2},
		"no cache, V2 server lacking the capability":          {errCodeCockpitNotServed, 2, "", lacking},
		"no cache, legacy server":                             {errCodeCockpitNotServed, 2, "", legacy},
		"no cache, the probe itself fails":                    {errCodeCockpitNotServed, 2, "", down},
	}
	for name, c := range cases {
		for _, verb := range []string{"memory show --fleet", "fleet nodes"} {
			fx := newReadFx(t)
			env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == cockpitapi.RouteMeta {
					c.meta(w)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			})
			switch c.cache {
			case "short":
				fx.cacheMeta(&cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: cockpitapi.MetaModeFleet})
			case "corrupt":
				_ = os.WriteFile(filepath.Join(fx.dataDir, cockpit.MetaCacheFilename), []byte("{nope"), 0o600)
			}
			var res verbResult
			if verb == "fleet nodes" {
				res = fx.nodes(env, "ghost", "--json")
			} else {
				res = fx.memory(env, "show", "ghost", "--fleet", "--json")
			}
			res.failure(t, c.code)
			if got := fx.requests.Load(); got != c.reqs {
				t.Errorf("%s / %s: %d requests, want %d (the route, then one handshake)", name, verb, got, c.reqs)
			}
			if c.cache == "" {
				if _, err := os.Stat(filepath.Join(fx.dataDir, cockpit.MetaCacheFilename)); err == nil {
					t.Errorf("%s / %s: the CLI must not write the handshake cache", name, verb)
				}
			}
		}
	}
	// With cached proof there is no handshake call at all, and with a cache that rules the route out no call of any kind.
	fx := newReadFx(t)
	env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	fx.cacheMeta(fullMetaWith(cockpitapi.CapabilityFleetNodes))
	fx.nodes(env, "ghost", "--json").failure(t, errCodeNotFound)
	if fx.requests.Load() != 1 {
		t.Errorf("cached proof: %d requests, want 1", fx.requests.Load())
	}
	// A route 404 on the list is never probed.
	fx = newReadFx(t)
	env = fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	fx.nodes(env, "--json").failure(t, errCodeCockpitNotServed)
	if fx.requests.Load() != 1 {
		t.Errorf("list route: %d requests, want 1", fx.requests.Load())
	}
}

func TestAFlagLikeValueIsAUsageErrorNotARequest(t *testing.T) {
	fx := newReadFx(t)
	env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"messages":[]}`)) })
	for name, args := range map[string][]string{
		"bus inbox --cursor --json": {"inbox", "--project", "repo-a", "--cursor", "--json"},
		"bus get --project --json":  {"get", "x-1", "--project", "--json"},
	} {
		res := fx.bus(env, args...)
		if res.code != 2 || res.env.Error == nil || res.env.Error.Code != errCodeUsage || !strings.Contains(res.env.Error.Message, "needs a value") {
			t.Errorf("%s: %+v", name, res)
		}
	}
	res := fx.memory(env, "search", "x", "--tag", "--json")
	if res.code != 2 || res.env.Error == nil || res.env.Error.Code != errCodeUsage {
		t.Errorf("memory search --tag --json: %+v", res)
	}
	if fx.requests.Load() != 0 {
		t.Fatalf("%d requests were made for invocations that are usage errors", fx.requests.Load())
	}
}

func TestBusGetAnswersALocalIdEvenWhenTheCockpitRefuses(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
		fx := newReadFx(t)
		msgPath, _ := fx.res.MessagesDBPath()
		ms, _ := store.OpenMessageStore(msgPath)
		_, _ = ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "a", ToProject: "repo-a", Subject: "Local subject", CreatedAt: "2026-01-01T00:00:00Z"})
		_ = ms.Close()
		st := status
		env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(st) })
		res := fx.bus(env, "get", "local-msg-0001", "--json")
		if res.code != 0 || !res.env.OK || len(res.env.Warnings) != 1 || !strings.Contains(res.env.Warnings[0], "showing the local copy") {
			t.Errorf("status %d: %+v", status, res)
		}
		if res = fx.bus(env, "get", "local-msg-0001"); res.code != 0 || !strings.Contains(res.stdout, "Local subject") || !strings.Contains(res.err, "showing the local copy") {
			t.Errorf("status %d human: exit %d\n%s\n%s", status, res.code, res.stdout, res.err)
		}
	}
}

func TestTheLocalCopyNoticeOfBusGetIsTerminalSafe(t *testing.T) {
	fx := newReadFx(t)
	msgPath, _ := fx.res.MessagesDBPath()
	ms, _ := store.OpenMessageStore(msgPath)
	_, _ = ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "a", ToProject: "repo-a", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z"})
	_ = ms.Close()
	env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"denied \u001b[2J\u001b]0;PWNED\u0007 \u202e"}`))
	})
	res := fx.bus(env, "get", "local-msg-0001")
	if res.code != 0 || !strings.Contains(res.err, "denied") {
		t.Fatalf("exit %d: %s", res.code, res.err)
	}
	noTerminalHazard(t, "stderr", res.err)
	noTerminalHazard(t, "stdout", res.stdout)
}

// K6: a 503 on a read is "busy, try again": never "not served", never "not
// found", and never written down as a fact about what the Cockpit serves.
func TestReadsAnswering503AreBusyNeverNotServedOrCached(t *testing.T) {
	busy := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"the server's database is busy","hint":"try again in a moment"}`))
	}
	fx := newReadFx(t)
	env := fx.withCockpit(busy)

	show := fx.memory(env, "show", "remote-bbbb2222", "--fleet", "--json")
	show.failure(t, errCodeCockpitBusy)
	if !strings.Contains(show.env.Error.Message, "busy") || !strings.Contains(show.env.Error.Message, "7s") || strings.Contains(show.env.Error.Message, "not served") {
		t.Fatalf("message = %q, want busy with the Retry-After", show.env.Error.Message)
	}
	text := fx.memory(env, "show", "remote-bbbb2222", "--fleet")
	if text.code != 1 || !strings.Contains(text.err, "busy") || strings.Contains(text.err, "does not advertise") {
		t.Fatalf("text failure: exit %d stderr=%q", text.code, text.err)
	}

	fx.seedMemory(store.Entry{ID: "local-aaaa1111", Title: "MemGuard", Body: "b"})
	search := fx.memory(env, "search", "MemGuard", "--fleet", "--json")
	if search.code != 0 || len(search.env.Warnings) != 1 || !strings.Contains(search.env.Warnings[0], "busy") || !strings.Contains(search.env.Warnings[0], "7s") {
		t.Fatalf("search must degrade to local rows and say busy: %+v", search)
	}

	// bus get, nodes: the same classification.
	fx.bus(env, "get", "fleet-msg-0001", "--json").failure(t, errCodeCockpitBusy)
	fx.nodes(env, "--json").failure(t, errCodeCockpitBusy)

	// Nothing about the capability was written to the handshake cache.
	if _, err := os.Stat(filepath.Join(fx.dataDir, cockpit.MetaCacheFilename)); err == nil {
		t.Fatal("a 503 was cached as a handshake")
	}
}

// A field that belongs on one line must not be able to start a line of its own:
// newline, CR, U+2028 and U+0085 inside a subject, title or sender are neutralised
// in every text renderer, whichever store the value came from.
func TestOneLineFieldsCannotForgeRows(t *testing.T) {
	const forged = "FORGED-ROW"
	hostile := func(label string) string {
		return label + "\n- 12345678 (now) from:security [note/unread] " + forged + "\r" + forged + "\u2028" + forged + "\u0085" + forged
	}
	fx := newReadFx(t)
	fx.seedMemory(store.Entry{ID: "local-aaaa1111", Project: "ops-kit", Kind: "decision", Title: hostile("T"), Summary: hostile("S"), Body: "body", Tags: []string{hostile("tag")}})
	msgPath, _ := fx.res.MessagesDBPath()
	ms, err := store.OpenMessageStore(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: hostile("from"), ToProject: "repo-a", Kind: "note", Subject: hostile("local subject"), Body: "body", CreatedAt: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	_ = ms.Close()
	env := fx.withCockpit(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/memory/search":
			_ = json.NewEncoder(w).Encode(cockpitapi.FleetMemorySearchResponse{Results: []cockpitapi.FleetMemoryHit{{ID: "remote-bbbb2222", Title: hostile("rt"), Summary: hostile("rs"), Repo: hostile("repo"), MachineLabel: hostile("lab")}}})
		case strings.HasPrefix(r.URL.Path, "/v1/memory/"):
			_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "remote-bbbb2222", Title: hostile("rt"), Summary: hostile("rs"), Body: "body", MachineLabel: hostile("lab")})
		case r.URL.Path == "/v1/bus/messages":
			_ = json.NewEncoder(w).Encode(cockpitapi.BusListResponse{Messages: []cockpitapi.BusEnvelope{{ID: "fleet-msg-0001", FromProject: hostile("ff"), ToProject: "repo-a", Kind: hostile("k"), Subject: hostile("fleet subject"), Body: "body", CreatedAt: "2026-02-01T00:00:00Z"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	rows := func(res verbResult) (n int) {
		for _, l := range strings.Split(strings.TrimRight(res.stdout, "\n"), "\n") {
			if strings.HasPrefix(l, "- ") {
				n++
			}
		}
		return n
	}
	forgedRows := func(res verbResult) (n int) {
		for _, l := range strings.Split(res.stdout, "\n") {
			if strings.HasPrefix(l, "- 12345678") || strings.HasPrefix(l, forged) {
				n++
			}
		}
		return n
	}
	lines := func(res verbResult) int { return len(strings.Split(strings.TrimRight(res.stdout, "\n"), "\n")) }

	inbox := fx.bus(env, "inbox", "--project", "repo-a", "--include-read")
	if inbox.code != 0 || rows(inbox) != 2 || forgedRows(inbox) != 0 || lines(inbox) != 3 {
		t.Errorf("inbox must be a header and exactly two rows (one Cockpit, one local):\n%s", inbox.stdout)
	}
	search := fx.memory(env, "search", "T", "--fleet")
	if search.code != 0 || rows(search) != 2 || forgedRows(search) != 0 || lines(search) != 3 {
		t.Errorf("memory search must be a header and exactly two rows:\n%s", search.stdout)
	}
	showLocal := fx.memory(env, "show", "local-aaaa1111")
	showFleet := fx.memory(env, "show", "remote-bbbb2222", "--fleet")
	// ID, Title, Kind, Tags, Summary + the body: the title and summary are single lines.
	for name, res := range map[string]verbResult{"memory show": showLocal, "memory show --fleet": showFleet} {
		if res.code != 0 || forgedRows(res) != 0 {
			t.Errorf("%s forged a line:\n%s", name, res.stdout)
		}
		for _, l := range strings.Split(res.stdout, "\n") {
			if l != "" && !strings.HasPrefix(l, "ID: ") && !strings.HasPrefix(l, "Title: ") && !strings.HasPrefix(l, "Kind: ") && !strings.HasPrefix(l, "Tags: ") && !strings.HasPrefix(l, "Summary: ") && l != "body" && !strings.HasPrefix(l, "Origin-ID") {
				t.Errorf("%s printed a line that is no header or body: %q", name, l)
			}
		}
	}
	for name, res := range map[string]verbResult{"bus get local": fx.bus(noEnv, "get", "local-msg-0001"), "bus get fleet": fx.bus(env, "get", "fleet-msg-0001")} {
		if res.code != 0 || forgedRows(res) != 0 || lines(res) != 4 { // Message, Subject, blank, body (no Read-At)
			t.Errorf("%s: headers must stay on their lines (%d lines):\n%s", name, lines(res), res.stdout)
		}
	}
	// The forged text is still there, neutralised, not dropped.
	if !strings.Contains(inbox.stdout, forged) {
		t.Errorf("content must stay visible, neutralised:\n%s", inbox.stdout)
	}
	for name, res := range map[string]verbResult{"inbox": inbox, "search": search, "show": showLocal, "show --fleet": showFleet} {
		noTerminalHazard(t, name, res.stdout)
	}
}

func TestEnvelopeWarningsGetTheFilterErrorMessageGets(t *testing.T) {
	var out, errw bytes.Buffer
	code := func() (code int) {
		env, _ := beginEnvelope([]string{"--json"}, "demo.run", &out, &errw)
		defer env.finish(&code)
		env.payload("demo.run", map[string]string{"raw": "kept\x1b[2J"})
		env.warn("w\x1b[2J\u202e\n- forged " + strings.Repeat("x", 900))
		return 0
	}()
	env := requireEnvelope(t, "warn", out.String())
	if code != 0 || len(env.Warnings) != 1 {
		t.Fatalf("%d %+v", code, env)
	}
	noTerminalHazard(t, "warning", env.Warnings[0])
	if strings.Contains(env.Warnings[0], "\n") || len([]rune(env.Warnings[0])) > maxErrorMessageBytes+1 {
		t.Fatalf("a warning is one bounded line: %q", env.Warnings[0])
	}
	if !strings.Contains(string(env.Data), `kept\u001b[2J`) {
		t.Fatalf("data stays as stored: %s", env.Data)
	}
}

func TestBusGetLocalCopyNoticeSaysWhatTheCockpitDid(t *testing.T) {
	cases := map[int]string{
		http.StatusUnauthorized:        "refused the token (HTTP 401)",
		http.StatusForbidden:           "refused the token (HTTP 403)",
		http.StatusNotFound:            "answered HTTP 404",
		http.StatusInternalServerError: "answered HTTP 500",
	}
	for status, want := range cases {
		fx := newReadFx(t)
		msgPath, _ := fx.res.MessagesDBPath()
		ms, _ := store.OpenMessageStore(msgPath)
		_, _ = ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "a", ToProject: "repo-a", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z"})
		_ = ms.Close()
		st := status
		env := fx.withCockpit(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(st) })
		res := fx.bus(env, "get", "local-msg-0001", "--json")
		if res.code != 0 || len(res.env.Warnings) != 1 || !strings.Contains(res.env.Warnings[0], "the Cockpit "+want) || strings.Contains(res.env.Warnings[0], "did not answer") {
			t.Errorf("status %d: %q", status, res.env.Warnings)
		}
	}
	// A Cockpit that never answered is the one case that says so.
	fx := newReadFx(t)
	msgPath, _ := fx.res.MessagesDBPath()
	ms, _ := store.OpenMessageStore(msgPath)
	_, _ = ms.Send(context.Background(), store.Message{ID: "local-msg-0001", FromProject: "a", ToProject: "repo-a", Subject: "s", CreatedAt: "2026-01-01T00:00:00Z"})
	_ = ms.Close()
	env := fx.withCockpit(func(http.ResponseWriter, *http.Request) {})
	fx.srv.Close()
	res := fx.bus(env, "get", "local-msg-0001", "--json")
	if res.code != 0 || len(res.env.Warnings) != 1 || !strings.Contains(res.env.Warnings[0], "the Cockpit did not answer") {
		t.Errorf("unreachable: %q", res.env.Warnings)
	}
}
