package cockpit_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// authRefused reports whether err is a 401 or 403 answer.
func authRefused(err error) bool {
	var ae *cockpit.APIError
	return errors.As(err, &ae) && (ae.StatusCode == http.StatusUnauthorized || ae.StatusCode == http.StatusForbidden)
}

// tierOp is one client call that needs a tier, for the tier matrix. The
// capability that gates it is its family's.
type tierOp struct {
	name  string
	write bool
	call  func(ctx context.Context, s *suite, c *cockpit.Client) error
	caps  []string // set from the family
}

func (s *suite) busTierOps() []tierOp {
	return []tierOp{
		{name: "bus-list", call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			_, err := c.ListBusMessages(ctx, cockpitapi.BusListParams{Project: s.uniq("tier-list")})
			return err
		}},
		{name: "bus-send", write: true, call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			return c.SendBusMessages(ctx, []cockpitapi.BusEnvelope{c.BusEnvelopeOf(s.newMessage(s.uniq("tier-msg"), s.uniq("tier-proj")))})
		}},
		{name: "bus-read-receipt", write: true, call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			return c.MarkBusRead(ctx, []string{s.uniq("tier-unknown")})
		}},
	}
}

func (s *suite) memoryTierOps() []tierOp {
	return []tierOp{
		{name: "memory-search", call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			_, err := c.SearchFleetMemory(ctx, s.term("tier"), "", 1)
			return err
		}},
		{name: "memory-entry", call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			_, err := c.GetMemoryEntry(ctx, s.uniq("tier-missing"))
			return err
		}},
		{name: "memory-push", write: true, call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			return c.PushMemory(ctx, s.newEntry(s.uniq("tier-mem"), s.uniq("tier-proj"), s.term("tier")))
		}},
	}
}

func (s *suite) nodeTierOps() []tierOp {
	return []tierOp{
		{name: "nodes-list", call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			_, err := c.ListNodes(ctx)
			return err
		}},
		{name: "node-get", call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			_, err := c.GetNode(ctx, s.machineID)
			return err
		}},
		{name: "node-push", write: true, call: func(ctx context.Context, s *suite, c *cockpit.Client) error {
			return c.PushNode(ctx, s.nodeRequest(s.uniq("tier"), []string{"tier-repo"}, false))
		}},
	}
}

// allTierOps and allTierProbes gather what the families declare.
func (s *suite) allTierOps() []tierOp {
	var out []tierOp
	for _, f := range s.families {
		if f.tierOps == nil {
			continue
		}
		for _, op := range f.tierOps(s) {
			op.caps = f.caps
			out = append(out, op)
		}
	}
	return out
}

// machineWrite is a route that stores a machine_id taken from its body: the
// request body naming machineID (and the resource id id, where the route has
// one), and whether anything under that name was stored.
type machineWrite struct {
	name, route string
	body        func(s *suite, t *testing.T, machineID, id string) []byte
	stored      func(s *suite, t *testing.T, machineID, id string) bool
}

func (s *suite) busMachineWrite() machineWrite {
	return machineWrite{name: "bus send", route: cockpitapi.RouteBusMessages,
		body: func(s *suite, t *testing.T, machineID, id string) []byte {
			return mustJSON(t, []cockpitapi.BusEnvelope{{ID: id, ToProject: s.uniq("proj"), Subject: "s", MachineID: machineID}})
		},
		stored: func(s *suite, t *testing.T, _, id string) bool {
			m, err := s.machineClient().GetBusMessage(s.ctx(t), id)
			return err != nil || m != nil
		}}
}

func (s *suite) memoryMachineWrite() machineWrite {
	return machineWrite{name: "memory push", route: cockpitapi.RouteMemory,
		body: func(s *suite, t *testing.T, machineID, id string) []byte {
			return mustJSON(t, []cockpitapi.MemoryPushEntry{s.pushEntry(s.newEntry(id, s.uniq("proj"), s.term("mw")), machineID)})
		},
		stored: func(s *suite, t *testing.T, _, id string) bool {
			_, err := s.machineClient().GetMemoryEntry(s.ctx(t), id)
			var ae *cockpit.APIError
			return !(errors.As(err, &ae) && ae.StatusCode == http.StatusNotFound)
		}}
}

func (s *suite) nodeMachineWrite() machineWrite {
	return machineWrite{name: "node push", route: cockpitapi.RouteFleetNodes,
		body: func(s *suite, t *testing.T, machineID, id string) []byte {
			req := s.nodeRequest(id, []string{"mw-repo"}, false)
			req.Inventory.MachineID = machineID
			return mustJSON(t, req)
		},
		stored: func(s *suite, t *testing.T, machineID, _ string) bool {
			nodes, err := s.readClient().ListNodes(s.ctx(t))
			if err != nil {
				return true
			}
			for _, n := range nodes {
				if n.MachineID == machineID {
					return true
				}
			}
			return false
		}}
}

type tierProbe struct {
	method, route string
	body          []byte
	write         bool
}

type gatedProbe struct {
	tierProbe
	caps []string
}

func (s *suite) allTierProbes() []gatedProbe {
	var out []gatedProbe
	for _, f := range s.families {
		for _, p := range f.tierProbes {
			out = append(out, gatedProbe{p, f.caps})
		}
	}
	return out
}

// tiersFamily is Decision 7.1: read < machine < admin, a higher tier satisfies
// a lower requirement, and an authorization failure is 403, never 401.
func (s *suite) tiersFamily(t *testing.T) {
	garbage := "conf-" + s.run + "-not-a-token-0123456789abcdef"
	for _, op := range s.allTierOps() {
		s.sub(t, op.name, func(t *testing.T) {
			if m := s.missing(op.caps); len(m) > 0 {
				s.skip(t, needs(m[0]))
			}
			ctx := s.ctx(t)
			as := func(tok string) *cockpit.Client {
				return s.client(clientSpec{tag: "tier-" + op.name, read: tok, ingest: tok, machineID: s.machineID})
			}

			// An unknown credential is 401: "the token is invalid", which the client
			// answers by re-resolving its reference once.
			err := op.call(ctx, s, as(garbage))
			refusedWith(t, err, http.StatusUnauthorized)
			classified(t, err, cockpit.RefreshAuth, cockpit.RowStop)

			readErr := op.call(ctx, s, as(s.read))
			if op.write {
				// The read tier on a write is an authorization failure: 403, which a
				// row queue reads as "stop the batch", since the credential is the
				// same for every row.
				refusedWith(t, readErr, http.StatusForbidden)
				classified(t, readErr, cockpit.DeadLetter, cockpit.RowStop)
				if got := cockpit.StopClass(readErr); got != cockpit.StopCredential {
					t.Errorf("StopClass = %q, want %q", got, cockpit.StopCredential)
				}
			} else if authRefused(readErr) {
				t.Errorf("the read tier is refused on a read route: %v", readErr)
			}

			machineErr := op.call(ctx, s, as(s.machine))
			if op.write {
				if machineErr != nil && authRefused(machineErr) {
					t.Errorf("the machine tier is refused on a write route: %v", machineErr)
				}
				if op.name != "bus-read-receipt" && machineErr != nil {
					t.Errorf("machine-tier write failed: %v", machineErr)
				}
			} else if authRefused(machineErr) {
				t.Errorf("the machine tier does not satisfy a read route (a higher tier satisfies a lower requirement): %v", machineErr)
			}

			if !op.write {
				if adminErr := op.call(ctx, s, as(s.admin)); authRefused(adminErr) {
					t.Errorf("the admin tier does not satisfy a read route: %v", adminErr)
				}
			}
		})
	}

	s.sub(t, "admin-satisfies-a-machine-write", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityFleetNodes) {
			s.skip(t, needs(cockpitapi.CapabilityFleetNodes))
		}
		// An admin credential is bound to no machine, so the body names the machine
		// (Decision 7.1: a higher tier satisfies a lower requirement; the contract is
		// silent on binding for admin, so the case asserts only that the tier is accepted).
		c := s.client(clientSpec{tag: "admin-write", read: s.admin, ingest: s.admin, machineID: s.machineID})
		req := s.nodeRequest(s.uniq("admin"), []string{"admin-repo"}, false)
		req.Inventory.MachineID = s.machineID
		if err := c.PushNode(s.ctx(t), req); err != nil {
			t.Fatalf("an admin-tier push naming its machine was refused: %v", err)
		}
	})

	s.sub(t, "error-body-and-no-bearer-echo", func(t *testing.T) {
		for _, p := range s.allTierProbes() {
			s.sub(t, strings.ToLower(p.method)+"-"+strings.TrimPrefix(p.route, "/v1/"), func(t *testing.T) {
				if m := s.missing(p.caps); len(m) > 0 {
					s.skip(t, needs(m[0]))
				}
				s.checkTierProbe(t, p.tierProbe)
			})
		}
	})
}

// checkTierProbe is the rule of one tier probe: no credential and an unknown one
// are 401 with an error body that does not echo the credential, and the read
// tier on a write route is 403.
func (s *suite) checkTierProbe(t testT, p tierProbe) {
	t.Helper()
	garbage := "conf-" + s.run + "-garbage-credential-0123456789"
	none := s.doRaw(t, "", p.method, p.route, p.body, nil)
	if none.Status != http.StatusUnauthorized {
		t.Errorf("%s: no credential: status %d, want 401", p.route, none.Status)
	}
	s.errorBody(t, none)

	bad := s.doRaw(t, garbage, p.method, p.route, p.body, nil)
	if bad.Status != http.StatusUnauthorized {
		t.Errorf("%s: unknown credential: status %d, want 401", p.route, bad.Status)
	}
	s.errorBody(t, bad, garbage)

	if p.write {
		// Authenticated at the wrong tier is an authorization failure: 403,
		// never 401 (ADR-0007 Decision 3, "401 refresh-once").
		low := s.doRaw(t, s.read, p.method, p.route, p.body, nil)
		if low.Status != http.StatusForbidden {
			t.Errorf("%s: read token on a write route: status %d, want 403", p.route, low.Status)
		}
		s.errorBody(t, low, s.read)
	}
}

// identityFamily is the machine-id rule of Decision 7.1: a machine token is bound
// to one machine id, a write naming another is refused (403), and a write that
// names none is stamped with the bound one.
func (s *suite) identityFamily(t *testing.T) {
	other := s.uniq("other-machine")

	s.sub(t, "bus-send-as-another-machine-is-refused", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityBus) {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		c := s.client(clientSpec{tag: "other-bus", read: s.read, ingest: s.machine, machineID: other})
		id := s.uniq("mismatch")
		err := c.SendBusMessages(s.ctx(t), []cockpitapi.BusEnvelope{c.BusEnvelopeOf(s.newMessage(id, s.uniq("proj")))})
		refusedWith(t, err, http.StatusForbidden)
		// 403 is the credential or its binding, the same for every row of the
		// batch: the queue stops and refuses nothing.
		classified(t, err, cockpit.DeadLetter, cockpit.RowStop)
		if got := cockpit.StopClass(err); got != cockpit.StopCredential {
			t.Errorf("StopClass = %q, want %q", got, cockpit.StopCredential)
		}
		if m, err := s.machineClient().GetBusMessage(s.ctx(t), id); err != nil || m != nil {
			t.Errorf("a refused message was stored: %+v (%v)", m, err)
		}

		// The error body of the same refusal, raw.
		env := cockpitapi.BusEnvelope{ID: s.uniq("mismatch"), ToProject: s.uniq("proj"), Subject: "s", MachineID: other}
		r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteBusMessages, mustJSON(t, []cockpitapi.BusEnvelope{env}), nil)
		if r.Status != http.StatusForbidden {
			t.Errorf("status = %d, want 403", r.Status)
		}
		s.errorBody(t, r, s.machine)
	})

	s.sub(t, "memory-push-as-another-machine-is-refused", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityMemory) {
			s.skip(t, needs(cockpitapi.CapabilityMemory))
		}
		c := s.client(clientSpec{tag: "other-mem", read: s.read, ingest: s.machine, machineID: other})
		e := s.newEntry(s.uniq("mismatch"), s.uniq("proj"), s.term("mm"))
		err := c.PushMemory(s.ctx(t), e)
		refusedWith(t, err, http.StatusForbidden)
		classified(t, err, cockpit.DeadLetter, cockpit.RowStop)
		_, err = s.machineClient().GetMemoryEntry(s.ctx(t), e.ID)
		refusedWith(t, err, http.StatusNotFound)
	})

	s.sub(t, "node-push-as-another-machine-is-refused", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityFleetNodes) {
			s.skip(t, needs(cockpitapi.CapabilityFleetNodes))
		}
		c := s.machineClient()
		req := s.nodeRequest(s.uniq("mismatch"), []string{"r"}, false)
		req.Inventory.MachineID = other
		err := c.PushNode(s.ctx(t), req)
		refusedWith(t, err, http.StatusForbidden)
		classified(t, err, cockpit.DeadLetter, cockpit.RowStop)
		_, err = c.GetNode(s.ctx(t), other)
		refusedWith(t, err, http.StatusNotFound)
	})

	s.sub(t, "node-push-binding-is-checked-before-the-document", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityFleetNodes) {
			s.skip(t, needs(cockpitapi.CapabilityFleetNodes))
		}
		s.caseNodeBindingBeforeDocument(t)
	})

	s.sub(t, "node-push-of-its-own-machine-with-an-invalid-document-is-400", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityFleetNodes) {
			s.skip(t, needs(cockpitapi.CapabilityFleetNodes))
		}
		s.caseNodeOwnInvalidDocument(t)
	})

	s.sub(t, "omitted-machine-id-is-stamped-with-the-bound-one", func(t *testing.T) {
		if s.has(cockpitapi.CapabilityBus) {
			id, proj := s.uniq("stamp"), s.uniq("proj")
			env := cockpitapi.BusEnvelope{ID: id, ToProject: proj, Subject: "stamped"}
			r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteBusMessages, mustJSON(t, []cockpitapi.BusEnvelope{env}), nil)
			if r.Status < 200 || r.Status > 299 {
				t.Fatalf("a bus send with no machine_id was refused: %d %s", r.Status, clip(r.Body))
			}
			m, err := s.machineClient().GetBusMessage(s.ctx(t), id)
			if err != nil || m == nil {
				t.Fatalf("stamped message not found: %v", err)
			}
			if m.MachineID != s.machineID {
				t.Errorf("bus machine_id = %q, want the token's %q", m.MachineID, s.machineID)
			}
		}
		if s.has(cockpitapi.CapabilityMemory) {
			e := s.newEntry(s.uniq("stamp"), s.uniq("proj"), s.term("stamp"))
			p := s.pushEntry(e, "")
			p.MachineID = ""
			r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteMemory, mustJSON(t, []cockpitapi.MemoryPushEntry{p}), nil)
			if r.Status < 200 || r.Status > 299 {
				t.Fatalf("a memory push with no machine_id was refused: %d %s", r.Status, clip(r.Body))
			}
			got, err := s.machineClient().GetMemoryEntry(s.ctx(t), e.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.MachineID != s.machineID {
				t.Errorf("memory machine_id = %q, want the token's %q", got.MachineID, s.machineID)
			}
		}
	})

	s.sub(t, "malformed-machine-id-is-refused", func(t *testing.T) {
		if !s.has(cockpitapi.CapabilityBus) {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		// The kit never sends one (CheckIdentity), so the body is raw. The contract
		// fixes the rule (cockpit.ValidMachineID) and that a write naming another
		// machine than the bound one is 403; it leaves the status of a malformed id
		// open, so any permanent refusal that is not a credential problem is fine.
		for _, bad := range []string{".", "..", "a b", "a/b", "é", strings.Repeat("a", 129), "a\x00b", "a\nb"} {
			s.sub(t, strconv.Quote(bad), func(t *testing.T) {
				id := s.uniq("malformed")
				env := cockpitapi.BusEnvelope{ID: id, ToProject: s.uniq("proj"), Subject: "s", MachineID: bad}
				r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteBusMessages, mustJSON(t, []cockpitapi.BusEnvelope{env}), nil)
				if r.Status < 400 || r.Status > 499 || r.Status == http.StatusUnauthorized {
					t.Fatalf("status = %d, want a permanent 4xx refusal (not 401): %s", r.Status, clip(r.Body))
				}
				if d := cockpit.Classify(r.Status, nil); d != cockpit.DeadLetter {
					t.Errorf("Classify(%d) = %q, want %q", r.Status, d, cockpit.DeadLetter)
				}
				s.errorBody(t, r, s.machine)
				if m, err := s.machineClient().GetBusMessage(s.ctx(t), id); err != nil || m != nil {
					t.Errorf("a message with a malformed machine id was stored: %+v (%v)", m, err)
				}
			})
		}
	})

	s.sub(t, "admin-tier-malformed-machine-id-is-refused", func(t *testing.T) {
		// A malformed machine_id is refused at every writing tier, the admin tier
		// included, where the credential is bound to no machine, on every route that
		// stores one. The routes are the families' machineWrites.
		var writes []machineWrite
		for _, f := range s.families {
			if len(s.missing(f.caps)) == 0 {
				if f.machineWrites != nil {
					writes = append(writes, f.machineWrites(s)...)
				}
			}
		}
		if len(writes) == 0 {
			s.skip(t, needs(cockpitapi.CapabilityBus))
		}
		for _, w := range writes {
			for _, bad := range []string{"a b", "a/b", ".."} {
				id := s.uniq("admin-malformed")
				r := s.doRaw(t, s.admin, http.MethodPost, w.route, w.body(s, t, bad, id), nil)
				if r.Status < 400 || r.Status > 499 || r.Status == http.StatusUnauthorized {
					t.Errorf("%s: machine_id %q with the admin token: status %d, want a permanent 4xx refusal (not 401): %s", w.name, bad, r.Status, clip(r.Body))
					continue
				}
				s.errorBody(t, r, s.admin)
				if w.stored(s, t, bad, id) {
					t.Errorf("%s: an admin write with machine_id %q was stored", w.name, bad)
				}
			}
		}
	})

	s.sub(t, "client-never-sends-with-a-bad-configured-id", func(t *testing.T) {
		// The client refuses before any request: a configuration fault is not a fault
		// of any row, so a queue stops on it and refuses nothing.
		for _, bad := range []string{"", "a b", ".."} {
			tag := "badid-" + strconv.Itoa(len(bad))
			c := s.client(clientSpec{tag: tag, read: s.read, ingest: s.machine, machineID: bad})
			mark := s.rec.mark()
			err := c.SendBusMessages(s.ctx(t), []cockpitapi.BusEnvelope{{ID: s.uniq("bad"), ToProject: "p", Subject: "s"}})
			var fault *cockpit.ConfigFaultError
			if !errors.As(err, &fault) {
				t.Fatalf("machine id %q: want a *ConfigFaultError, got %v", bad, err)
			}
			if got := cockpit.ClassifyRow(err); got.Verdict != cockpit.RowStop {
				t.Errorf("machine id %q: verdict %d, want RowStop", bad, got.Verdict)
			}
			if got := cockpit.StopClass(err); got != cockpit.StopConfig {
				t.Errorf("machine id %q: StopClass = %q, want %q", bad, got, cockpit.StopConfig)
			}
			if n := len(s.rec.since(mark, tag, http.MethodPost, cockpitapi.RouteBusMessages)); n != 0 {
				t.Errorf("machine id %q: %d requests were sent", bad, n)
			}
		}
	})
}

// errorsFamily is the error shape of Decision 3: every non-2xx body is
// {error, hint}, whatever refused the request.
func (s *suite) errorsFamily(t *testing.T) {
	s.sub(t, "unknown-route", func(t *testing.T) {
		for _, tok := range []string{s.read, ""} {
			// The contract names no status for a path it does not define, so the case
			// asserts the refusal and the shape of its body, not the number.
			r := s.doRaw(t, tok, http.MethodGet, cockpitapi.RouteMeta+"/"+s.uniq("no-such-route"), nil, nil)
			if r.Status < 400 || r.Status > 499 {
				t.Errorf("status = %d, want a 4xx refusal", r.Status)
			}
			s.errorBody(t, r, s.read)
		}
	})

	s.sub(t, "wrong-method", func(t *testing.T) {
		// PUT is not served on any contract route.
		r := s.doRaw(t, s.machine, http.MethodPut, cockpitapi.RouteBusClaim, []byte(`{}`), nil)
		if r.Status < 400 || r.Status > 499 {
			t.Fatalf("status = %d, want a 4xx", r.Status)
		}
		s.errorBody(t, r, s.machine)
	})

	s.sub(t, "unusable-authorization-header", func(t *testing.T) {
		for _, h := range []string{"Basic " + s.read, "Bearer", "Bearer ", "token " + s.read} {
			r := s.doRaw(t, "", http.MethodGet, cockpitapi.RouteMemorySearch+"?"+cockpitapi.QuerySearch+"=x", nil, map[string]string{"Authorization": h})
			if r.Status != http.StatusUnauthorized {
				t.Errorf("Authorization %q: status %d, want 401", strings.Split(h, " ")[0], r.Status)
			}
			s.errorBody(t, r, s.read)
		}
	})

	s.sub(t, "malformed-request-bodies", func(t *testing.T) {
		for _, p := range []struct {
			name, route, capability, body string
		}{
			{"bus-truncated-json", cockpitapi.RouteBusMessages, cockpitapi.CapabilityBus, `[{"id":`},
			{"bus-object-not-array", cockpitapi.RouteBusMessages, cockpitapi.CapabilityBus, `{"id":"x","to_project":"p","subject":"s"}`},
			{"bus-claim-garbage", cockpitapi.RouteBusClaim, cockpitapi.CapabilityBus, `not json`},
			{"memory-object-not-array", cockpitapi.RouteMemory, cockpitapi.CapabilityMemory, `{"id":"x"}`},
			{"node-array-not-object", cockpitapi.RouteFleetNodes, cockpitapi.CapabilityFleetNodes, `[]`},
		} {
			s.sub(t, p.name, func(t *testing.T) {
				if !s.has(p.capability) {
					s.skip(t, needs(p.capability))
				}
				r := s.doRaw(t, s.machine, http.MethodPost, p.route, []byte(p.body), nil)
				if r.Status < 400 || r.Status > 499 || r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden {
					t.Fatalf("status = %d, want a permanent refusal of the body: %s", r.Status, clip(r.Body))
				}
				// A refused body is a fault of the row, not of the credential: the
				// queue refuses the row and goes on.
				if d := cockpit.Classify(r.Status, nil); d != cockpit.DeadLetter {
					t.Errorf("Classify(%d) = %q, want %q", r.Status, d, cockpit.DeadLetter)
				}
				s.errorBody(t, r, s.machine)
			})
		}
	})

	s.sub(t, "unknown-resources-are-404", func(t *testing.T) {
		// "404 for an unknown id" is in cockpitapi routes.go for both routes.
		rc := s.readClient()
		if s.has(cockpitapi.CapabilityMemory) {
			_, err := rc.GetMemoryEntry(s.ctx(t), s.uniq("absent"))
			refusedWith(t, err, http.StatusNotFound)
			r := s.doRaw(t, s.read, http.MethodGet, cockpitapi.RouteMemory+"/"+url.PathEscape(s.uniq("absent")), nil, nil)
			s.errorBody(t, r)
		}
		if s.has(cockpitapi.CapabilityFleetNodes) {
			_, err := rc.GetNode(s.ctx(t), s.uniq("absent"))
			refusedWith(t, err, http.StatusNotFound)
			r := s.doRaw(t, s.read, http.MethodGet, cockpitapi.RouteFleetNodes+"/"+url.PathEscape(s.uniq("absent")), nil, nil)
			s.errorBody(t, r)
		}
	})

	s.sub(t, "busy-and-rate-limited-answers", func(t *testing.T) {
		s.skip(t, skipRetryAfter)
	})
}

// newMessage is a bus message as the kit stores it, for BusEnvelopeOf.
func (s *suite) newMessage(id, project string) store.Message {
	return store.Message{
		ID:          id,
		FromProject: "conformance",
		ToProject:   project,
		Kind:        "note",
		Subject:     "subject " + id,
		Body:        "body of " + id,
		CreatedAt:   nowUTC(),
	}
}
