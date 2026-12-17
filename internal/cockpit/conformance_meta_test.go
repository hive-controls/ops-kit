package cockpit_test

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

var contractVersionShape = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// metaFamily is the handshake (ADR-0007 Decision 3.4).
func (s *suite) metaFamily(t *testing.T) {
	s.sub(t, "unauthenticated-short-form", func(t *testing.T) {
		// The raw form: the client decodes into cockpitapi.Meta, which cannot show
		// a key the short form must not carry.
		r := s.doRaw(t, "", http.MethodGet, cockpitapi.RouteMeta, nil, nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (the sign-in page needs the mode before a session exists): %s", r.Status, clip(r.Body))
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(r.Body, &keys); err != nil {
			t.Fatalf("body is not a JSON object: %v", err)
		}
		for k := range keys {
			if k != "contract_version" && k != "mode" {
				t.Errorf("the unauthenticated form carries %q; it is {contract_version, mode} only", k)
			}
		}
		var m cockpitapi.Meta
		if err := json.Unmarshal(r.Body, &m); err != nil {
			t.Fatal(err)
		}
		if !contractVersionShape.MatchString(m.ContractVersion) {
			t.Errorf("contract_version = %q, want MAJOR.MINOR", m.ContractVersion)
		}
		if m.Mode != cockpitapi.MetaModeFleet && m.Mode != cockpitapi.MetaModeLocal {
			t.Errorf("mode = %q, want %q or %q", m.Mode, cockpitapi.MetaModeFleet, cockpitapi.MetaModeLocal)
		}

		// And through the client with no credential at all.
		got, err := s.client(clientSpec{tag: "anon"}).GetMeta(s.ctx(t))
		if err != nil {
			t.Fatalf("GetMeta without a credential: %v", err)
		}
		if got.ServerVersion != "" || len(got.Capabilities) != 0 {
			t.Errorf("a client with no credential got the full form: %+v", got)
		}
		if got.ContractVersion != m.ContractVersion || got.Mode != m.Mode {
			t.Errorf("client form %+v differs from raw form %+v", got, m)
		}
		// The short form is the one without server_version, and the client's
		// handshake reads it as "says nothing about capabilities".
		hs := cockpit.EvaluateMeta(got, time.Now())
		if hs.FullForm() {
			t.Errorf("the short form was read as a full form")
		}
		if err := hs.Serves("any.capability"); err != nil {
			t.Errorf("a short form must not refuse a capability, got %v", err)
		}
	})

	s.sub(t, "full-form-on-read-tier", func(t *testing.T) {
		got, err := s.readClient().GetMeta(s.ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		checkFullForm(t, got)
		if got.ContractVersion != s.meta.ContractVersion {
			t.Errorf("contract_version changed between reads: %q then %q", s.meta.ContractVersion, got.ContractVersion)
		}
	})

	s.sub(t, "full-form-on-higher-tiers", func(t *testing.T) {
		// A higher tier satisfies a lower requirement (Decision 7.1): the machine and
		// the admin token read the full form too. The client sends a machine
		// credential on the handshake only when no read credential is set and the
		// ingest URL is the same origin.
		for _, c := range []struct {
			name string
			spec clientSpec
		}{
			{"machine", clientSpec{tag: "meta-machine", ingest: s.machine}},
			{"admin-as-read", clientSpec{tag: "meta-admin", read: s.admin}},
		} {
			s.sub(t, c.name, func(t *testing.T) {
				got, err := s.client(c.spec).GetMeta(s.ctx(t))
				if err != nil {
					t.Fatal(err)
				}
				checkFullForm(t, got)
			})
		}
	})

	s.sub(t, "contract-major-compatible", func(t *testing.T) {
		hs := cockpit.EvaluateMeta(s.meta, time.Now())
		if hs.Status != cockpit.HandshakeCompatible {
			t.Fatalf("handshake status = %q for server contract %q, want %q (the MAJOR of cockpitapi.ContractVersion %q must match)",
				hs.Status, s.meta.ContractVersion, cockpit.HandshakeCompatible, cockpitapi.ContractVersion)
		}
		if !contractVersionShape.MatchString(s.meta.ContractVersion) {
			t.Errorf("contract_version = %q, want MAJOR.MINOR", s.meta.ContractVersion)
		}
		t.Logf("server contract %s, client contract %s", s.meta.ContractVersion, cockpitapi.ContractVersion)
	})

	s.sub(t, "capabilities", func(t *testing.T) {
		for _, p := range evalCapabilities(s.meta.Capabilities, s.required) {
			t.Error(p)
		}
		t.Logf("advertised: %s; required: %s", strings.Join(s.meta.Capabilities, ","), strings.Join(s.required, ","))
	})

	s.sub(t, "handshake-cache-and-gate", func(t *testing.T) {
		// What the daemon does at start: fetch, evaluate, cache; and what a CLI verb
		// does next: read the cache and gate a call on a capability.
		dir := t.TempDir()
		c := s.readClient()
		hs, cacheErr, err := cockpit.FetchHandshake(s.ctx(t), c, dir, time.Now())
		if err != nil || cacheErr != nil {
			t.Fatalf("FetchHandshake: %v / cache %v", err, cacheErr)
		}
		if hs.Status != cockpit.HandshakeCompatible || !hs.FullForm() {
			t.Fatalf("handshake = %+v, want a compatible full form", hs)
		}
		cached := cockpit.ReadMetaCache(dir, c.Config().APIURL)
		if cached.Status != cockpit.HandshakeCompatible {
			t.Fatalf("cached handshake status = %q", cached.Status)
		}
		for _, capability := range s.meta.Capabilities {
			if err := cached.Serves(capability); err != nil {
				t.Errorf("Serves(%q) on the cache of the server's own capabilities: %v", capability, err)
			}
		}
		// A full form is authoritative: a capability it does not list is refused
		// without a call. "rooms.owner" is a step-4 capability no step-3 server lists.
		if !s.has(cockpitapi.CapabilityRoomsOwner) {
			if err := cached.Serves(cockpitapi.CapabilityRoomsOwner); err == nil {
				t.Errorf("Serves(%q) allowed a capability the full form does not advertise", cockpitapi.CapabilityRoomsOwner)
			}
		}
	})
}

func checkFullForm(t *testing.T, m cockpitapi.Meta) {
	t.Helper()
	if m.ServerVersion == "" {
		t.Errorf("the full form has no server_version: %+v", m)
	}
	if m.Mode != cockpitapi.MetaModeFleet && m.Mode != cockpitapi.MetaModeLocal {
		t.Errorf("mode = %q", m.Mode)
	}
	if !contractVersionShape.MatchString(m.ContractVersion) {
		t.Errorf("contract_version = %q", m.ContractVersion)
	}
	if len(m.Capabilities) == 0 {
		t.Errorf("the full form advertises no capabilities: %+v", m)
	}
}
