package cockpit_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// nodeRequest is a node push with the given label and repo slugs, and a doctor
// summary when withDoctor. It carries no machine id: the server uses the one the
// token is bound to.
func (s *suite) nodeRequest(label string, repos []string, withDoctor bool) cockpitapi.NodePushRequest {
	inv := cockpitapi.NodeInventory{
		Version:       1,
		OpskitVersion: "conformance-" + s.run,
		OS:            "linux",
		Arch:          "amd64",
		CollectedAt:   nowUTC(),
		Overlays:      []cockpitapi.OverlayInventory{{Name: "overlay-" + s.run, Enabled: true, Exists: true}},
	}
	for _, r := range repos {
		inv.Repos = append(inv.Repos, cockpitapi.RepoInventory{Slug: r, Projection: "full", Exists: true})
	}
	req := cockpitapi.NodePushRequest{Label: label, Inventory: inv}
	if withDoctor {
		req.Doctor = &cockpitapi.DoctorSummary{
			SchemaVersion: 1,
			GeneratedAt:   nowUTC(),
			Summary:       cockpitapi.DoctorCounts{Total: 2, Pass: 1, Warn: 1},
			Checks: []cockpitapi.DoctorCheck{
				{ID: "cockpit.contract", Status: cockpitapi.DoctorStatusPass, Mechanism: cockpitapi.MechanismLive},
				{ID: "cockpit.stream", Status: cockpitapi.DoctorStatusWarn, Mechanism: cockpitapi.MechanismArmed},
			},
		}
	}
	return req
}

func slugs(n *cockpitapi.NodeInventory) []string {
	if n == nil {
		return nil
	}
	var out []string
	for _, r := range n.Repos {
		out = append(out, r.Slug)
	}
	return out
}

func (s *suite) nodesFamily(t *testing.T) {
	c := s.machineClient()
	label := func() string { return s.uniq("node") }

	get := func(t *testing.T) cockpitapi.Node {
		t.Helper()
		n, err := c.GetNode(s.ctx(t), s.machineID)
		if err != nil {
			t.Fatalf("GetNode(%s): %v", s.machineID, err)
		}
		return n
	}
	push := func(t *testing.T, req cockpitapi.NodePushRequest) {
		t.Helper()
		if err := c.PushNode(s.ctx(t), req); err != nil {
			t.Fatalf("PushNode: %v", err)
		}
	}
	count := func(t *testing.T) int {
		t.Helper()
		nodes, err := c.ListNodes(s.ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, x := range nodes {
			if x.MachineID == s.machineID {
				n++
			}
		}
		return n
	}

	s.sub(t, "push-then-visible", func(t *testing.T) {
		before := time.Now().Add(-time.Minute)
		req := s.nodeRequest(label(), []string{"repo-one", "repo-two"}, true)
		push(t, req)
		after := time.Now().Add(time.Minute)
		n := get(t)
		if n.MachineID != s.machineID || n.Label != req.Label {
			t.Errorf("node = %q label %q, want %q label %q", n.MachineID, n.Label, s.machineID, req.Label)
		}
		if n.Inventory == nil {
			t.Fatal("the node has no inventory after a push")
		}
		inv := n.Inventory
		if inv.Version != 1 || inv.OS != req.Inventory.OS || inv.Arch != req.Inventory.Arch || inv.OpskitVersion != req.Inventory.OpskitVersion {
			t.Errorf("inventory = %+v, want the pushed %+v", inv, req.Inventory)
		}
		if !sameInstant(inv.CollectedAt, req.Inventory.CollectedAt) {
			t.Errorf("collected_at = %q, want the machine's own %q", inv.CollectedAt, req.Inventory.CollectedAt)
		}
		if !reflect.DeepEqual(slugs(inv), []string{"repo-one", "repo-two"}) {
			t.Errorf("repos = %v", slugs(inv))
		}
		if !reflect.DeepEqual(inv.Overlays, req.Inventory.Overlays) {
			t.Errorf("overlays = %+v, want %+v", inv.Overlays, req.Inventory.Overlays)
		}
		if n.Doctor == nil || !reflect.DeepEqual(*n.Doctor, *req.Doctor) {
			t.Errorf("doctor = %+v, want %+v", n.Doctor, req.Doctor)
		}
		// Timestamps are RFC 3339 UTC, and only these two are the server's own.
		received, lastSeen := utcTime(t, "inventory_received_at", n.InventoryReceivedAt), utcTime(t, "last_seen", n.LastSeen)
		if received.Before(before) || received.After(after) {
			t.Errorf("inventory_received_at %s is not the time of this push", received)
		}
		if lastSeen.Before(received) {
			t.Errorf("last_seen %s is before inventory_received_at %s, but a push is a contact", lastSeen, received)
		}
		if count(t) != 1 {
			t.Errorf("the node is listed %d times", count(t))
		}
	})

	s.sub(t, "list-and-get-agree", func(t *testing.T) {
		push(t, s.nodeRequest(label(), []string{"agree"}, true))
		nodes, err := c.ListNodes(s.ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		var listed *cockpitapi.Node
		for i := range nodes {
			if nodes[i].MachineID == s.machineID {
				listed = &nodes[i]
			}
		}
		if listed == nil {
			t.Fatal("the pushed node is not listed")
		}
		one := get(t)
		// last_seen moves with every contact; everything else is the stored record.
		listed.LastSeen, one.LastSeen = "", ""
		if !reflect.DeepEqual(*listed, one) {
			a, _ := json.Marshal(listed)
			b, _ := json.Marshal(one)
			t.Errorf("the list and the single read differ:\n list %s\n get  %s", a, b)
		}
	})

	s.sub(t, "second-push-replaces", func(t *testing.T) {
		first := s.nodeRequest(label(), []string{"old-a", "old-b"}, true)
		push(t, first)
		firstAt := utcTime(t, "inventory_received_at", get(t).InventoryReceivedAt)
		second := s.nodeRequest(label(), []string{"new-only"}, true)
		second.Inventory.Overlays = nil
		push(t, second)
		n := get(t)
		if n.Label != second.Label {
			t.Errorf("label = %q, want the second push's %q", n.Label, second.Label)
		}
		if !reflect.DeepEqual(slugs(n.Inventory), []string{"new-only"}) {
			t.Errorf("repos after the second push = %v, want only [new-only] (a push replaces)", slugs(n.Inventory))
		}
		if len(n.Inventory.Overlays) != 0 {
			t.Errorf("overlays survived a push that had none: %+v", n.Inventory.Overlays)
		}
		if !reflect.DeepEqual(*n.Doctor, *second.Doctor) {
			t.Errorf("doctor = %+v, want the second push's", n.Doctor)
		}
		if at := utcTime(t, "inventory_received_at", n.InventoryReceivedAt); at.Before(firstAt) {
			t.Errorf("inventory_received_at went back from %s to %s", firstAt, at)
		}
		if count(t) != 1 {
			t.Errorf("two pushes left %d records for the machine, want 1", count(t))
		}
	})

	s.sub(t, "a-push-without-doctor-or-label-clears-them", func(t *testing.T) {
		push(t, s.nodeRequest(label(), []string{"a"}, true))
		bare := s.nodeRequest("", []string{"b"}, false)
		push(t, bare)
		n := get(t)
		// Doctor is "absent when its push carried no summary"; a label the machine no
		// longer sends is not kept (inventory is last-writer-wins).
		if n.Doctor != nil {
			t.Errorf("doctor survived a push without one: %+v", n.Doctor)
		}
		if n.Label != "" {
			t.Errorf("label = %q after a push with none", n.Label)
		}
		if !reflect.DeepEqual(slugs(n.Inventory), []string{"b"}) {
			t.Errorf("repos = %v", slugs(n.Inventory))
		}
	})

	s.sub(t, "machine-id-is-the-tokens-when-omitted-and-checked-when-given", func(t *testing.T) {
		req := s.nodeRequest(label(), []string{"id-omitted"}, false)
		push(t, req) // no inventory.machine_id
		if n := get(t); n.MachineID != s.machineID {
			t.Errorf("node stored under %q, want the token's %q", n.MachineID, s.machineID)
		}
		req = s.nodeRequest(label(), []string{"id-given"}, false)
		req.Inventory.MachineID = s.machineID
		push(t, req)
		if !reflect.DeepEqual(slugs(get(t).Inventory), []string{"id-given"}) {
			t.Errorf("a push naming its own machine was not stored")
		}
	})

	s.sub(t, "names-follow-the-name-rule", func(t *testing.T) {
		// InventoryNameRule (node.go): 1 to 128 code points; no "/", "\", ":"; no
		// control character, U+FFFD or format character except U+200C and U+200D;
		// not "." or "..". A server refuses the whole push with 400 on one bad name.
		valid := []string{
			"a", "repo.with.dots", ".hidden", "with space", strings.Repeat("a", 128), strings.Repeat("é", 128),
			"zwnj\u200Cok", "zwj\u200Dok", "\U0001F468\u200D\U0001F469\u200D\U0001F467", "日本語", "a-b_c~d@e+f",
		}
		invalid := []string{
			"", strings.Repeat("a", 129), strings.Repeat("é", 129), "a/b", `a\b`, "a:b", "a\x01b", "a\u007Fb", "a\u0085b",
			"a\uFFFDb", "a\u200Eb", "a\u00ADb", "a\uFEFFb", ".", "..",
		}
		baseline := s.nodeRequest(label(), []string{"baseline"}, true)
		push(t, baseline)
		for _, name := range valid {
			req := s.nodeRequest(label(), []string{name}, false)
			req.Inventory.Overlays = []cockpitapi.OverlayInventory{{Name: name, Enabled: true, Exists: true}}
			if err := c.PushNode(s.ctx(t), req); err != nil {
				t.Errorf("valid name %q was refused: %v", clipStr(name), err)
				continue
			}
			n := get(t)
			if got := slugs(n.Inventory); len(got) != 1 || got[0] != name || n.Inventory.Overlays[0].Name != name {
				t.Errorf("name %q came back as repos %q overlays %+v", clipStr(name), got, n.Inventory.Overlays)
			}
		}
		push(t, baseline)
		for _, name := range invalid {
			for _, where := range []string{"repo", "overlay"} {
				req := s.nodeRequest(label(), []string{"fine"}, false)
				if where == "repo" {
					req.Inventory.Repos = append(req.Inventory.Repos, cockpitapi.RepoInventory{Slug: name, Exists: true})
				} else {
					req.Inventory.Overlays = append(req.Inventory.Overlays, cockpitapi.OverlayInventory{Name: name, Exists: true})
				}
				err := c.PushNode(s.ctx(t), req)
				if err == nil {
					t.Errorf("%s name %q was accepted", where, clipStr(name))
					push(t, baseline)
					continue
				}
				ae := refusedWith(t, err, http.StatusBadRequest)
				_ = ae
				// A permanent fault of this document: the push is refused, nothing is
				// retried, and the node keeps what it had.
				classified(t, err, cockpit.DeadLetter, cockpit.RowRefused)
			}
		}
		if got := slugs(get(t).Inventory); !reflect.DeepEqual(got, []string{"baseline"}) {
			t.Errorf("refused pushes changed the stored inventory to %v", got)
		}
	})

	s.sub(t, "body-size-limit", func(t *testing.T) {
		// NodePushMaxBodyBytes is the largest body a server must accept. PushNode does
		// not enforce it, so the real client sends the over-limit body too.
		exact := s.nodeRequestOfSize(t, cockpitapi.NodePushMaxBodyBytes)
		if got := len(mustJSON(t, exact)); got != cockpitapi.NodePushMaxBodyBytes {
			t.Fatalf("test body is %d bytes, want %d", got, cockpitapi.NodePushMaxBodyBytes)
		}
		push(t, exact)
		if got := get(t); got.Inventory == nil || len(got.Inventory.Repos) != len(exact.Inventory.Repos) {
			t.Errorf("a body of exactly NodePushMaxBodyBytes was not stored whole")
		}

		small := s.nodeRequest(label(), []string{"kept-after-oversize"}, false)
		push(t, small)
		over := s.nodeRequestOfSize(t, cockpitapi.NodePushMaxBodyBytes+1)
		if got := len(mustJSON(t, over)); got != cockpitapi.NodePushMaxBodyBytes+1 {
			t.Fatalf("test body is %d bytes, want %d", got, cockpitapi.NodePushMaxBodyBytes+1)
		}
		err := c.PushNode(s.ctx(t), over)
		ae := refusedWith(t, err, 0)
		if ae.StatusCode != http.StatusBadRequest && ae.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("an over-limit body answered %d, want 400 or 413", ae.StatusCode)
		}
		classified(t, err, cockpit.DeadLetter, cockpit.RowRefused)
		r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteFleetNodes, mustJSON(t, over), nil)
		if r.Status != http.StatusBadRequest && r.Status != http.StatusRequestEntityTooLarge {
			t.Errorf("raw: an over-limit body answered %d", r.Status)
		}
		s.errorBody(t, r, s.machine)
		if got := slugs(get(t).Inventory); !reflect.DeepEqual(got, []string{"kept-after-oversize"}) {
			t.Errorf("a refused push changed the inventory to %d repos", len(got))
		}
	})

	s.sub(t, "an-unknown-node-is-404", func(t *testing.T) {
		_, err := c.GetNode(s.ctx(t), s.uniq("no-such-machine"))
		refusedWith(t, err, http.StatusNotFound)
		dispositionOnly(t, err, cockpit.DeadLetter)
	})
}

func clipStr(s string) string { return fmt.Sprintf("%.40q", s) }

func utcTime(t *testing.T, name, v string) time.Time {
	t.Helper()
	got, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		t.Fatalf("%s = %q is not RFC 3339: %v", name, v, err)
	}
	// "All timestamps are RFC 3339 in UTC" (cockpitapi node.go): a zero offset,
	// however the server spells it (Z or +00:00).
	if _, off := got.Zone(); off != 0 {
		t.Errorf("%s = %q: timestamps are RFC 3339 in UTC (a zero offset)", name, v)
	}
	return got
}

// nodeRequestOfSize is a node push that encodes to exactly size bytes, made of
// valid, distinct repo slugs. Each repo adds its slug and a fixed overhead.
func (s *suite) nodeRequestOfSize(t *testing.T, size int) cockpitapi.NodePushRequest {
	t.Helper()
	req := s.nodeRequest(s.uniq("size"), nil, false)
	req.Inventory.Repos = []cockpitapi.RepoInventory{{Slug: "r0-" + strings.Repeat("x", 120), Exists: true}}
	fixed := len(mustJSON(t, cockpitapi.RepoInventory{Slug: "", Exists: true}))
	// slug builds a valid, distinct slug of n code points.
	slug := func(prefix string, n int) string { return padded(prefix, n, "x") }
	for i := 1; ; i++ {
		gap := size - len(mustJSON(t, req))
		if gap < 0 {
			t.Fatalf("test request is already %d bytes over", -gap)
		}
		for n := 1; n <= 3; n++ {
			left := gap - n*(fixed+1) // each added repo: its JSON and a comma
			if left < n || left > 128*n {
				continue
			}
			rem := left
			for k := 0; k < n; k++ {
				l := rem / (n - k)
				if k < n-1 && l > 128 {
					l = 128
				}
				if k == n-1 {
					l = rem
				}
				req.Inventory.Repos = append(req.Inventory.Repos, cockpitapi.RepoInventory{Slug: slug(string(rune('A'+k)), l), Exists: true})
				rem -= l
			}
			if got := len(mustJSON(t, req)); got != size {
				t.Fatalf("sized to %d bytes, wanted %d", got, size)
			}
			return req
		}
		req.Inventory.Repos = append(req.Inventory.Repos, cockpitapi.RepoInventory{Slug: slug(fmt.Sprintf("r%d-", i), 128), Exists: true})
	}
}
