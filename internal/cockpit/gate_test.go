package cockpit_test

import (
	"context"
	"errors"
	"fmt"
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
	"github.com/hive-controls/ops-kit/internal/store"
)

func fullMeta(caps ...string) cockpitapi.Meta {
	return cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: caps}
}

func TestHandshakeServesGatesOnTheCachedHandshakeOnly(t *testing.T) {
	now := time.Now()
	short := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: cockpitapi.MetaModeFleet}
	otherMajor := fullMeta(cockpitapi.CapabilityFleetNodes)
	otherMajor.ContractVersion = "9.0"
	cases := []struct {
		name    string
		h       cockpit.Handshake
		wantErr string // substring; "" means the call is allowed
	}{
		{"no cache attempts the call", cockpit.Handshake{Status: cockpit.HandshakeUnknown}, ""},
		{"short form says nothing, so attempt", cockpit.EvaluateMeta(short, now), ""},
		{"full form advertising the capability", cockpit.EvaluateMeta(fullMeta(cockpitapi.CapabilityFleetNodes, cockpitapi.CapabilityBus), now), ""},
		{"full form lacking the capability", cockpit.EvaluateMeta(fullMeta(cockpitapi.CapabilityBus), now), `does not advertise capability "fleet.nodes"`},
		{"full form with no capabilities at all", cockpit.EvaluateMeta(fullMeta(), now), `does not advertise capability "fleet.nodes"`},
		{"legacy server", cockpit.Handshake{Status: cockpit.HandshakeLegacy, FetchedAt: now}, `legacy (unversioned) and does not advertise capability "fleet.nodes"`},
		{"incompatible contract", cockpit.EvaluateMeta(otherMajor, now), "incompatible with kit contract"},
	}
	for _, c := range cases {
		err := c.h.Serves(cockpitapi.CapabilityFleetNodes)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.wantErr != "":
			var ns *cockpit.NotServedError
			if !errors.Is(err, cockpit.ErrNotServed) || !errors.As(err, &ns) || ns.Capability != cockpitapi.CapabilityFleetNodes {
				t.Errorf("%s: want a *NotServedError for fleet.nodes, got %v", c.name, err)
			} else if !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: error %q lacks %q", c.name, err, c.wantErr)
			}
		}
	}
}

func gateClient(url string) *cockpit.Client {
	return cockpit.NewClient(cockpit.Config{APIURL: url, IngestURL: url, EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" }})
}

func TestNewGateReadsTheCacheFileAndNeverTheNetwork(t *testing.T) {
	dir := t.TempDir()
	const apiURL = "http://127.0.0.1:1" // nothing listens here: a network call would fail, not return nil
	client := gateClient(apiURL)
	if _, err := cockpit.NewGate(context.Background(), nil, dir, cockpitapi.CapabilityMemory, false); !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Fatalf("no client: %v", err)
	}
	if _, err := cockpit.NewGate(context.Background(), client, dir, cockpitapi.CapabilityMemory, false); err != nil {
		t.Fatalf("no cache must allow the call, got %v", err)
	}
	meta := fullMeta(cockpitapi.CapabilityBus)
	if err := cockpit.WriteMetaCache(dir, apiURL, &meta, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := cockpit.NewGate(context.Background(), client, dir, cockpitapi.CapabilityMemory, false); !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("cached full meta without memory: %v", err)
	}
	if _, err := cockpit.NewGate(context.Background(), client, dir, cockpitapi.CapabilityBus, false); err != nil {
		t.Fatalf("cached full meta with bus: %v", err)
	}
	// A cache recorded for another server says nothing about this one.
	if _, err := cockpit.NewGate(context.Background(), gateClient("http://127.0.0.1:2"), dir, cockpitapi.CapabilityMemory, false); err != nil {
		t.Fatalf("a cache for another server must not gate: %v", err)
	}
	if err := cockpit.WriteMetaCache(dir, apiURL, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := cockpit.NewGate(context.Background(), client, dir, cockpitapi.CapabilityBus, false); err == nil || !strings.Contains(err.Error(), "legacy (unversioned)") {
		t.Fatalf("cached legacy must fail fast naming it, got %v", err)
	}
}

func notFound() error {
	return &cockpit.APIError{StatusCode: http.StatusNotFound, Method: "GET", Path: "/x"}
}

func TestInterpretRouteAndItem404WithCachedProof(t *testing.T) {
	dir := t.TempDir()
	client := gateClient("http://127.0.0.1:1")
	meta := fullMeta(cockpitapi.CapabilityFleetNodes)
	if err := cockpit.WriteMetaCache(dir, "http://127.0.0.1:1", &meta, time.Now()); err != nil {
		t.Fatal(err)
	}
	g, err := cockpit.NewGate(context.Background(), client, dir, cockpitapi.CapabilityFleetNodes, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// A route 404 is always "not served", even with proof.
	var ns *cockpit.NotServedError
	if err := g.Interpret(ctx, fmt.Errorf("wrapped: %w", notFound()), ""); !errors.As(err, &ns) || ns.Capability != cockpitapi.CapabilityFleetNodes {
		t.Fatalf("route 404: %v", err)
	}
	// An item 404 with proof is "no such item", with no probe (nothing listens at the URL).
	err = g.Interpret(ctx, notFound(), "machine m-9")
	if !errors.Is(err, store.ErrNotFound) || errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), "machine m-9") {
		t.Fatalf("item 404 with proof: %v", err)
	}
	// Anything that is not a 404 passes through unchanged.
	other := &cockpit.APIError{StatusCode: http.StatusInternalServerError}
	if got := g.Interpret(ctx, other, "x"); got != error(other) {
		t.Fatalf("500 must pass through, got %v", got)
	}
	plain := errors.New("dial refused")
	if got := g.Interpret(ctx, plain, ""); got != plain {
		t.Fatalf("transport error must pass through, got %v", got)
	}
	if g.Interpret(ctx, nil, "x") != nil {
		t.Fatal("nil stays nil")
	}
}

// Without cached proof an item 404 is ambiguous. A probing gate asks the
// server's handshake once, under the handshake deadline; a non-probing gate
// (the MCP side) never does.
func TestInterpretItem404WithoutProofProbesOnceWhenAsked(t *testing.T) {
	var metaCalls, otherCalls atomic.Int32
	var metaBody atomic.Value
	metaStatus := atomic.Int32{}
	metaStatus.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != cockpitapi.RouteMeta {
			otherCalls.Add(1)
			return
		}
		metaCalls.Add(1)
		if st := int(metaStatus.Load()); st != http.StatusOK {
			w.WriteHeader(st)
			return
		}
		_, _ = w.Write([]byte(metaBody.Load().(string)))
	}))
	defer srv.Close()
	client := gateClient(srv.URL)
	ctx := context.Background()
	const cap = cockpitapi.CapabilityMemory
	capable := `{"contract_version":"1.2","server_version":"2","mode":"fleet","capabilities":["memory"]}`
	lacking := `{"contract_version":"1.2","server_version":"2","mode":"fleet","capabilities":["bus"]}`
	short := `{"contract_version":"1.2","mode":"fleet"}`

	cases := []struct {
		name        string
		dir         func(t *testing.T) string
		probe       bool
		body        string
		status      int
		wantMissing bool // store.ErrNotFound; otherwise ErrNotServed
		wantCalls   int32
	}{
		{"no cache, V2 server advertising the capability: no such item", nil, true, capable, 200, true, 1},
		{"no cache, V2 server lacking it: not served", nil, true, lacking, 200, false, 1},
		{"no cache, short-form meta from a compatible V2 server: no such item", nil, true, short, 200, true, 1},
		{"no cache, legacy server (meta 404): not served", nil, true, "", 404, false, 1},
		{"no cache, the probe fails: not served", nil, true, "", 503, false, 1},
		{"no cache, probing off (the MCP side): never asks", nil, false, capable, 200, false, 0},
		{"corrupt cache is no cache", func(t *testing.T) string {
			d := t.TempDir()
			_ = os.WriteFile(filepath.Join(d, cockpit.MetaCacheFilename), []byte("{not json"), 0o600)
			return d
		}, true, capable, 200, true, 1},
		{"short-form cache is no proof", func(t *testing.T) string {
			d := t.TempDir()
			m := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: cockpitapi.MetaModeFleet}
			_ = cockpit.WriteMetaCache(d, srv.URL, &m, time.Now())
			return d
		}, true, capable, 200, true, 1},
		{"cached proof needs no probe", func(t *testing.T) string {
			d := t.TempDir()
			m := fullMeta(cap)
			_ = cockpit.WriteMetaCache(d, srv.URL, &m, time.Now())
			return d
		}, true, lacking, 200, true, 0},
	}
	for _, c := range cases {
		metaCalls.Store(0)
		metaBody.Store(c.body)
		metaStatus.Store(int32(c.status))
		dir := t.TempDir()
		if c.dir != nil {
			dir = c.dir(t)
		}
		g, err := cockpit.NewGate(context.Background(), client, dir, cap, c.probe)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := g.Interpret(ctx, notFound(), "entry-1")
		if c.wantMissing && !errors.Is(got, store.ErrNotFound) || !c.wantMissing && !errors.Is(got, cockpit.ErrNotServed) {
			t.Errorf("%s: got %v", c.name, got)
		}
		if metaCalls.Load() != c.wantCalls {
			t.Errorf("%s: %d handshake calls, want %d", c.name, metaCalls.Load(), c.wantCalls)
		}
		if _, statErr := os.Stat(filepath.Join(dir, cockpit.MetaCacheFilename)); c.dir == nil && statErr == nil {
			t.Errorf("%s: the probe must not write the handshake cache", c.name)
		}
	}
	if otherCalls.Load() != 0 {
		t.Fatalf("the probe may only call %s", cockpitapi.RouteMeta)
	}
}

func TestProbeIsBoundedByTheHandshakeDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	g, err := cockpit.NewGate(context.Background(), gateClient(srv.URL), t.TempDir(), cockpitapi.CapabilityMemory, true)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got := g.Interpret(context.Background(), notFound(), "x")
	if !errors.Is(got, cockpit.ErrNotServed) {
		t.Fatalf("a hung probe keeps not-served: %v", got)
	}
	if took := time.Since(start); took > cockpit.HandshakeProbeTimeout+2*time.Second {
		t.Fatalf("probe took %v, deadline is %v", took, cockpit.HandshakeProbeTimeout)
	}
}

// A busy answer is not a verdict about the route or the item.
func TestGateDoesNotReadA503AsNotServedOrNotFound(t *testing.T) {
	busy := &cockpit.APIError{StatusCode: http.StatusServiceUnavailable, Method: "GET", Path: "/v1/memory/x", RetryAfter: 5 * time.Second}
	c := cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1", IngestURL: "http://127.0.0.1:1", TestMode: true})
	for _, item := range []string{"", "x"} {
		for _, probe := range []bool{false, true} {
			g, err := cockpit.NewGate(context.Background(), c, t.TempDir(), cockpitapi.CapabilityMemory, probe)
			if err != nil {
				t.Fatal(err)
			}
			got := g.Interpret(context.Background(), busy, item)
			if got != error(busy) || errors.Is(got, cockpit.ErrNotServed) || errors.Is(got, store.ErrNotFound) {
				t.Fatalf("item %q probe %v: Interpret(503) = %v, want the busy error unchanged", item, probe, got)
			}
		}
	}
	if ra, ok := cockpit.IsBusy(busy); !ok || ra != 5*time.Second {
		t.Fatalf("IsBusy = (%v, %v)", ra, ok)
	}
	for _, st := range []int{200, 404, 429, 500, 502} {
		if _, ok := cockpit.IsBusy(&cockpit.APIError{StatusCode: st}); ok {
			t.Errorf("IsBusy(%d) = true", st)
		}
	}
}
