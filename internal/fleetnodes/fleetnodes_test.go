package fleetnodes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/fleetnodes"
	"github.com/hive-controls/ops-kit/internal/store"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func ts(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }

func TestAgeOf(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		state string
		text  string
	}{
		{"absent", "", fleetnodes.AgeAbsent, "not reported"},
		{"unreadable", "yesterday", fleetnodes.AgeUnreadable, "unreadable timestamp"},
		{"seconds", ts(-20 * time.Second), fleetnodes.AgeKnown, "under 1m ago"},
		{"minutes", ts(-12 * time.Minute), fleetnodes.AgeKnown, "12m ago"},
		{"hours", ts(-5*time.Hour - 7*time.Minute), fleetnodes.AgeKnown, "5h07m ago"},
		{"days", ts(-72 * time.Hour), fleetnodes.AgeKnown, "3d ago"},
		{"slightly ahead is not a skew", ts(4 * time.Minute), fleetnodes.AgeKnown, "under 1m ago"},
		{"far ahead", ts(fleetnodes.ClockTolerance + time.Minute), fleetnodes.AgeClockDiffer, "clock differs"},
		{"a day ahead", ts(24 * time.Hour), fleetnodes.AgeClockDiffer, "clock differs"},
	}
	for _, c := range cases {
		got := fleetnodes.AgeOf(c.in, now)
		if got.State != c.state || got.Text() != c.text {
			t.Errorf("%s: state=%q text=%q, want %q / %q", c.name, got.State, got.Text(), c.state, c.text)
		}
		if strings.Contains(got.Text(), "-") && got.State == fleetnodes.AgeKnown {
			t.Errorf("%s: a negative age was shown: %q", c.name, got.Text())
		}
	}
}

func TestStaleIsOlderThanTwoPushIntervalsAndNeverGuessedFromABadClock(t *testing.T) {
	limit := 2 * cockpitapi.InventoryMaxPushInterval
	if fleetnodes.StaleAfter != limit {
		t.Fatalf("StaleAfter = %v, want %v", fleetnodes.StaleAfter, limit)
	}
	at := func(d time.Duration) cockpitapi.Node {
		return cockpitapi.Node{MachineID: "m", InventoryReceivedAt: ts(-d)}
	}
	if fleetnodes.InventoryAge(at(limit), now).Stale() {
		t.Error("exactly two intervals old is not yet stale")
	}
	if !fleetnodes.InventoryAge(at(limit+time.Second), now).Stale() {
		t.Error("older than two intervals is stale")
	}
	if fleetnodes.InventoryAge(cockpitapi.Node{MachineID: "m", InventoryReceivedAt: ts(48 * time.Hour)}, now).Stale() {
		t.Error("a timestamp from the future must not be called stale")
	}
	if fleetnodes.InventoryAge(cockpitapi.Node{MachineID: "m"}, now).Stale() {
		t.Error("an absent timestamp must not be called stale")
	}
}

func TestWarningsNameStaleAndClockDiffersMachines(t *testing.T) {
	nodes := []cockpitapi.Node{
		{MachineID: "fresh", InventoryReceivedAt: ts(-time.Minute)},
		{MachineID: "old", InventoryReceivedAt: ts(-5 * time.Hour)},
		{MachineID: "skewed", InventoryReceivedAt: ts(3 * time.Hour)},
		{MachineID: "silent"},
	}
	w := fleetnodes.Warnings(nodes, now)
	if len(w) != 2 || !strings.HasPrefix(w[0], "old: inventory is stale") || !strings.HasPrefix(w[1], "skewed:") || !strings.Contains(w[1], "clock differs") {
		t.Fatalf("warnings = %q", w)
	}
}

func TestFormatListShowsNotReportedStaleAndLivenessOnly(t *testing.T) {
	nodes := []cockpitapi.Node{
		{
			MachineID: "mac-1", Label: "Studio", LastSeen: ts(-3 * time.Minute), InventoryReceivedAt: ts(-10 * time.Minute),
			Doctor: &cockpitapi.DoctorSummary{GeneratedAt: ts(-time.Hour), Summary: cockpitapi.DoctorCounts{Total: 4, Pass: 2, Warn: 1, Fail: 1}},
		},
		{MachineID: "box-7", LastSeen: ts(-48 * time.Hour), InventoryReceivedAt: ts(-5 * time.Hour)},
		{MachineID: "new-1", LastSeen: ts(-time.Minute)},
		{MachineID: "skew-1", LastSeen: ts(6 * time.Hour), InventoryReceivedAt: ts(6 * time.Hour)},
	}
	var out bytes.Buffer
	fleetnodes.FormatList(&out, nodes, now)
	txt := out.String()
	for _, want := range []string{
		"Last contact is liveness only, not health",
		"mac-1", "Studio", "3m ago", "10m ago", "2 pass, 1 warn, 1 fail, 0 skip",
		"STALE (5h00m ago)",
		"clock differs",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("list lacks %q:\n%s", want, txt)
		}
	}
	rows := map[string]string{}
	for _, line := range strings.Split(txt, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			rows[f[0]] = line
		}
	}
	if strings.Contains(rows["mac-1"], "STALE") || strings.Contains(rows["new-1"], "STALE") || strings.Contains(rows["skew-1"], "STALE") {
		t.Errorf("only box-7 is stale:\n%s", txt)
	}
	// A machine that has not pushed shows "not reported" for label, inventory and doctor, never a zero.
	if got := strings.Count(rows["new-1"], "not reported"); got != 3 {
		t.Errorf("new-1 must report three absent fields as not reported, got %d: %q", got, rows["new-1"])
	}
	if strings.Contains(rows["new-1"], "0 pass") {
		t.Errorf("an absent doctor summary must not be rendered as zero counts: %q", rows["new-1"])
	}

	out.Reset()
	fleetnodes.FormatList(&out, nil, now)
	if !strings.Contains(out.String(), "No machines have reported") {
		t.Errorf("empty list = %q", out.String())
	}
}

func TestFormatNodeDetail(t *testing.T) {
	n := cockpitapi.Node{
		MachineID: "mac-1", Label: "Studio", LastSeen: ts(-time.Minute), InventoryReceivedAt: ts(-30 * time.Minute),
		Inventory: &cockpitapi.NodeInventory{
			Version: 1, OpskitVersion: "v0.2.0", OS: "darwin", Arch: "arm64", CollectedAt: ts(-31 * time.Minute),
			Repos:    []cockpitapi.RepoInventory{{Slug: "ops-kit", Projection: "local", Exists: true}, {Slug: "gone", Exists: false}},
			Overlays: []cockpitapi.OverlayInventory{{Name: "my-fleet", Enabled: true, Exists: false}},
		},
		Doctor: &cockpitapi.DoctorSummary{
			GeneratedAt: ts(-time.Hour), Summary: cockpitapi.DoctorCounts{Total: 2, Pass: 1, Warn: 1},
			Checks: []cockpitapi.DoctorCheck{{ID: "budget", Status: "pass"}, {ID: "daemon", Status: "warn", Mechanism: "armed"}},
		},
	}
	var out bytes.Buffer
	fleetnodes.FormatNode(&out, n, now)
	txt := out.String()
	for _, want := range []string{
		"Machine mac-1", "Studio", "liveness only, not health", "30m ago",
		"v0.2.0 darwin/arm64",
		"Repos (2):", "ops-kit", "projection: local", "exists: yes", "gone", "projection: not reported", "exists: no",
		"Overlays (1):", "my-fleet", "enabled: yes",
		"1 pass, 1 warn, 0 fail, 0 skip (ran 1h00m ago)",
		"budget", "daemon", "armed",
		"run `opskit doctor --board` on that machine",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("detail lacks %q:\n%s", want, txt)
		}
	}

	out.Reset()
	fleetnodes.FormatNode(&out, cockpitapi.Node{MachineID: "bare-1", LastSeen: ts(-time.Minute)}, now)
	txt = out.String()
	for _, want := range []string{"Label:         not reported", "Inventory:     not reported", "Repos:         not reported", "Overlays:      not reported", "Doctor:        not reported", "opskit doctor --board"} {
		if !strings.Contains(txt, want) {
			t.Errorf("bare node lacks %q:\n%s", want, txt)
		}
	}
}

func stubServer(t *testing.T, requests *atomic.Int32, handler func(w http.ResponseWriter, r *http.Request)) *cockpit.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return cockpit.NewClient(cockpit.Config{
		APIURL: srv.URL, IngestURL: srv.URL,
		EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" },
	})
}

func TestListAndGetGateOnTheCachedHandshake(t *testing.T) {
	ctx := context.Background()
	var requests atomic.Int32
	status := http.StatusOK
	client := stubServer(t, &requests, func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		if r.URL.Path == cockpitapi.RouteFleetNodes {
			_ = json.NewEncoder(w).Encode(cockpitapi.NodeListResponse{})
			return
		}
		_ = json.NewEncoder(w).Encode(cockpitapi.Node{MachineID: "m-1"})
	})
	dir := t.TempDir()
	apiURL := client.Config().APIURL

	if _, err := fleetnodes.List(ctx, nil, dir); !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Fatalf("no Cockpit (list): %v", err)
	}
	if _, err := fleetnodes.Get(ctx, nil, dir, "m-1", false); !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Fatalf("no Cockpit (get): %v", err)
	}

	// No cache: the call is made; an empty list is an empty slice, not nil.
	nodes, err := fleetnodes.List(ctx, client, dir)
	if err != nil || nodes == nil || len(nodes) != 0 || requests.Load() != 1 {
		t.Fatalf("no cache: nodes=%v err=%v requests=%d", nodes, err, requests.Load())
	}
	// No cache + 404: not served, for both shapes.
	status = http.StatusNotFound
	if _, err := fleetnodes.List(ctx, client, dir); !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("no cache + 404 (list): %v", err)
	}
	if _, err := fleetnodes.Get(ctx, client, dir, "m-1", false); !errors.Is(err, cockpit.ErrNotServed) || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no cache + 404 (get): %v", err)
	}

	// Cached full meta without fleet.nodes: no request at all.
	requests.Store(0)
	lacking := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityBus}}
	if err := cockpit.WriteMetaCache(dir, apiURL, &lacking, time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"list": func() error { _, err := fleetnodes.List(ctx, client, dir); return err },
		"get":  func() error { _, err := fleetnodes.Get(ctx, client, dir, "m-1", false); return err },
	} {
		err := call()
		if !errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), `"fleet.nodes"`) {
			t.Errorf("%s with a lacking cache: %v", name, err)
		}
	}
	// Cached legacy: same, naming it.
	if err := cockpit.WriteMetaCache(dir, apiURL, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := fleetnodes.List(ctx, client, dir); !errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), "legacy (unversioned)") {
		t.Fatalf("cached legacy: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("%d requests reached the server although the cached handshake ruled the call out", requests.Load())
	}

	// Cached full meta advertising fleet.nodes: the call goes out, and a 404 for
	// one machine means that machine does not exist.
	capable := lacking
	capable.Capabilities = []string{cockpitapi.CapabilityFleetNodes}
	if err := cockpit.WriteMetaCache(dir, apiURL, &capable, time.Now()); err != nil {
		t.Fatal(err)
	}
	status = http.StatusNotFound
	if _, err := fleetnodes.Get(ctx, client, dir, "ghost", false); !errors.Is(err, store.ErrNotFound) || errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("capable + 404 (get) must be not found: %v", err)
	}
	if _, err := fleetnodes.List(ctx, client, dir); !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("a 404 on the list route is not-served even when the cache claims support: %v", err)
	}
	status = http.StatusOK
	if n, err := fleetnodes.Get(ctx, client, dir, "m-1", false); err != nil || n.MachineID != "m-1" {
		t.Fatalf("capable get = %+v, %v", n, err)
	}
}

func TestTextOutputNeverCarriesControlOrFormatCharacters(t *testing.T) {
	hostile := "esc\x1b[2J\x1b[31mred\u202edliob"
	n := cockpitapi.Node{
		MachineID: hostile, Label: "lab\x1b[1A\x1b[Kup\u2066x", LastSeen: ts(-time.Minute), InventoryReceivedAt: ts(-time.Minute),
		Inventory: &cockpitapi.NodeInventory{
			OpskitVersion: "v\x1b[0m1", OS: "li\x07nux", Arch: "amd\x9b64",
			Repos:    []cockpitapi.RepoInventory{{Slug: "r\x1b]0;PWNED\x07", Projection: "pro\x1bj", Exists: true}},
			Overlays: []cockpitapi.OverlayInventory{{Name: "ov\u202e", Enabled: true}},
		},
		Doctor: &cockpitapi.DoctorSummary{GeneratedAt: ts(-time.Minute), Checks: []cockpitapi.DoctorCheck{{ID: "c\x1b[2J", Status: "st\u2066", Mechanism: "me\x1bch"}}},
	}
	long := cockpitapi.Node{MachineID: strings.Repeat("L", 3000), Label: strings.Repeat("W", 3000), LastSeen: ts(-time.Minute)}
	var out bytes.Buffer
	fleetnodes.FormatList(&out, []cockpitapi.Node{n, long}, now)
	fleetnodes.FormatNode(&out, n, now)
	fleetnodes.FormatNode(&out, long, now)
	for _, w := range fleetnodes.Warnings([]cockpitapi.Node{{MachineID: hostile, InventoryReceivedAt: "bad\x1b[2J"}}, now) {
		out.WriteString(w + "\n")
	}
	for _, r := range out.String() {
		if r != '\n' && (r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u202e' || r == '\u2066') {
			t.Fatalf("output carries %U:\n%q", r, out.String())
		}
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if len([]rune(line)) > 400 {
			t.Fatalf("a 3000-character id stretched a line to %d runes", len([]rune(line)))
		}
	}
	if !strings.Contains(out.String(), "PWNED") || !strings.Contains(out.String(), "…") {
		t.Fatalf("content stays (neutralised) and a cut field ends in an ellipsis:\n%s", out.String())
	}
}

func TestDoctorSummaryAgeIsShownWhenItIsStaleOrBehindTheInventory(t *testing.T) {
	doc := func(age time.Duration) *cockpitapi.DoctorSummary {
		return &cockpitapi.DoctorSummary{GeneratedAt: ts(-age), Summary: cockpitapi.DoctorCounts{Total: 2, Pass: 2}}
	}
	nodes := []cockpitapi.Node{
		{MachineID: "fresh", InventoryReceivedAt: ts(-time.Minute), Doctor: doc(20 * time.Minute)},
		{MachineID: "behind", InventoryReceivedAt: ts(-time.Minute), Doctor: doc(90 * time.Minute)},
		{MachineID: "olddoc", InventoryReceivedAt: ts(-time.Minute), Doctor: doc(30 * 24 * time.Hour)},
		{MachineID: "futuredoc", InventoryReceivedAt: ts(-time.Minute), Doctor: doc(-6 * time.Hour)},
		{MachineID: "baddoc", InventoryReceivedAt: ts(-time.Minute), Doctor: &cockpitapi.DoctorSummary{GeneratedAt: "?"}},
	}
	var out bytes.Buffer
	fleetnodes.FormatList(&out, nodes, now)
	rows := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			rows[f[0]] = line
		}
	}
	if strings.Contains(rows["fresh"], "ran") || strings.Contains(rows["fresh"], "STALE") {
		t.Errorf("a doctor summary in step with the inventory needs no age: %q", rows["fresh"])
	}
	if !strings.Contains(rows["behind"], "(ran 1h30m ago)") || strings.Contains(rows["behind"], "STALE") {
		t.Errorf("behind: %q", rows["behind"])
	}
	if !strings.Contains(rows["olddoc"], "(STALE: ran 30d ago)") {
		t.Errorf("a 30-day-old summary must not read as current: %q", rows["olddoc"])
	}
	if !strings.Contains(rows["futuredoc"], "clock differs") || !strings.Contains(rows["baddoc"], "unreadable") {
		t.Errorf("future and unreadable doctor timestamps: %q / %q", rows["futuredoc"], rows["baddoc"])
	}
	w := strings.Join(fleetnodes.Warnings(nodes, now), "\n")
	for _, want := range []string{"olddoc: doctor summary is stale (ran 30d ago", "futuredoc: doctor summary timestamp is ahead", "baddoc: doctor summary timestamp is not a valid RFC 3339 time"} {
		if !strings.Contains(w, want) {
			t.Errorf("warnings lack %q:\n%s", want, w)
		}
	}
	if strings.Contains(w, "fresh:") || strings.Contains(w, "behind:") {
		t.Errorf("no warning for a merely-behind summary:\n%s", w)
	}
	out.Reset()
	fleetnodes.FormatNode(&out, nodes[2], now)
	if !strings.Contains(out.String(), "STALE, ran 30d ago") {
		t.Errorf("detail must mark the old summary: %s", out.String())
	}
}

func TestUnreadableTimestampsAndOneDurationFormat(t *testing.T) {
	w := fleetnodes.Warnings([]cockpitapi.Node{{MachineID: "u", LastSeen: "yesterday", InventoryReceivedAt: "not-a-time"}}, now)
	if len(w) != 2 || !strings.Contains(w[0], "last contact timestamp is not a valid RFC 3339 time") || !strings.Contains(w[1], "inventory timestamp is not a valid RFC 3339 time") {
		t.Fatalf("warnings = %q", w)
	}
	// A last contact that is long ago is liveness, not a staleness warning.
	if w := fleetnodes.Warnings([]cockpitapi.Node{{MachineID: "quiet", LastSeen: ts(-100 * time.Hour)}}, now); len(w) != 0 {
		t.Fatalf("last contact must never be judged: %q", w)
	}
	// Just past the boundary: the received age and the limit are in one format.
	w = fleetnodes.Warnings([]cockpitapi.Node{{MachineID: "b", InventoryReceivedAt: ts(-(2*time.Hour + 30*time.Second))}}, now)
	if len(w) != 1 || !strings.Contains(w[0], "received 2h00m ago, older than 2h00m)") || strings.Contains(w[0], "0s") {
		t.Fatalf("boundary wording = %q", w)
	}
}
