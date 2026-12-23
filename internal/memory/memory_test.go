package memory_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/memory"
	"github.com/hive-controls/ops-kit/internal/store"
)

func openStore(t *testing.T) *store.MemoryStore {
	t.Helper()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Close() })
	if _, err := mem.WriteEntry(context.Background(), store.Entry{ID: "local-1111", Project: "ops-kit", Kind: "decision", Title: "Guard rule", Summary: "MemGuard local", Body: "local body"}); err != nil {
		t.Fatal(err)
	}
	return mem
}

func newClient(t *testing.T, url string, mutate func(*cockpit.Config)) *cockpit.Client {
	t.Helper()
	cfg := cockpit.Config{
		APIURL: url, IngestURL: url,
		EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return cockpit.NewClient(cfg)
}

func TestSearchValidationAndLocalOnly(t *testing.T) {
	ctx := context.Background()
	mem := openStore(t)
	if _, err := memory.Search(ctx, nil, nil, memory.SearchInput{Query: "x"}); !errors.Is(err, memory.ErrUnavailable) {
		t.Fatalf("no store and no fleet: %v", err)
	}
	if _, err := memory.Search(ctx, mem, nil, memory.SearchInput{Query: "  "}); !errors.Is(err, memory.ErrQueryRequired) {
		t.Fatalf("blank query: %v", err)
	}
	zero := 0
	if _, err := memory.Search(ctx, mem, nil, memory.SearchInput{Query: "MemGuard", MaxChars: &zero}); !errors.Is(err, memory.ErrBadMaxChars) {
		t.Fatalf("max_chars 0: %v", err)
	}
	res, err := memory.Search(ctx, mem, nil, memory.SearchInput{Query: "MemGuard"})
	if err != nil || len(res.Rows) != 1 || res.Rows[0].Origin != memory.OriginLocal || res.FleetSearched || res.FleetRequested {
		t.Fatalf("local search = %+v, %v", res, err)
	}
	// Asking for the fleet arm with no Cockpit is visible, not silent.
	yes := true
	res, err = memory.Search(ctx, mem, nil, memory.SearchInput{Query: "MemGuard", Fleet: &yes})
	if err != nil || !res.FleetRequested || res.FleetSearched || len(res.Rows) != 1 {
		t.Fatalf("fleet requested without a Cockpit = %+v, %v", res, err)
	}
	empty, err := memory.Search(ctx, mem, nil, memory.SearchInput{Query: "zzzz-no-match"})
	if err != nil || len(empty.Rows) != 0 || empty.FormatText() != "No memory entries matched." {
		t.Fatalf("empty = %+v %q, %v", empty, empty.FormatText(), err)
	}
}

func TestSearchFleetArmMergesAndDegradesToLocal(t *testing.T) {
	ctx := context.Background()
	mem := openStore(t)
	var fail atomic.Bool
	var gotRepo string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRepo = r.URL.Query().Get("repo")
		if fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(cockpitapi.FleetMemorySearchResponse{Results: []cockpitapi.FleetMemoryHit{
			{ID: "fleet-copy", OriginID: "local-1111", Title: "Guard rule", Repo: "ops-kit", Summary: "same", Action: "decision", Score: 0.9},
			{ID: "fleet-new", Title: "Remote", Repo: "ops-kit", Summary: "remote summary", Action: "decision", MachineLabel: "box", Score: 0.4},
			{ID: "fleet-old", Title: "Gone", Summary: "x", SupersededBy: "newer"},
		}})
	}))
	defer srv.Close()
	client := newClient(t, srv.URL, nil)
	yes := true
	res, err := memory.Search(ctx, mem, client, memory.SearchInput{Query: "MemGuard", Fleet: &yes, Project: "ops-kit"})
	if err != nil || !res.FleetSearched || gotRepo != "ops-kit" {
		t.Fatalf("fleet search = %+v, repo=%q, %v", res, gotRepo, err)
	}
	origins := map[string]string{}
	for _, r := range res.Rows {
		origins[r.ID] = r.Origin
	}
	if origins["local-1111"] != memory.OriginLocalFleet || origins["fleet-new"] != memory.OriginFleet || len(res.Rows) != 2 {
		t.Fatalf("origins = %v", origins)
	}
	if len(res.FleetHits) != 2 {
		t.Fatalf("FleetHits must exclude the superseded hit: %+v", res.FleetHits)
	}

	fail.Store(true)
	res, err = memory.Search(ctx, mem, client, memory.SearchInput{Query: "MemGuard", Fleet: &yes})
	if err != nil || res.FleetSearched || len(res.Rows) != 1 || !strings.Contains(res.Note, "fleet search unavailable; local results only") {
		t.Fatalf("a failing fleet must degrade to the local rows with a note: %+v, %v", res, err)
	}
	if !strings.HasSuffix(res.FormatText(), res.Note) {
		t.Fatalf("the note must end the text: %q", res.FormatText())
	}
}

func TestSearchFleetDefaultFromProfileAndOverride(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()
	mem := openStore(t)
	client := newClient(t, srv.URL, func(c *cockpit.Config) { c.FleetSearchDefault = true })
	if _, err := memory.Search(context.Background(), mem, client, memory.SearchInput{Query: "MemGuard"}); err != nil || calls.Load() != 1 {
		t.Fatalf("default-on fleet arm: calls=%d err=%v", calls.Load(), err)
	}
	no := false
	if _, err := memory.Search(context.Background(), mem, client, memory.SearchInput{Query: "MemGuard", Fleet: &no}); err != nil || calls.Load() != 1 {
		t.Fatalf("an explicit false must switch the arm off: calls=%d err=%v", calls.Load(), err)
	}
}

func TestShowLocalFleetOnlyAndFallbackOrder(t *testing.T) {
	ctx := context.Background()
	mem := openStore(t)
	rec := cockpitapi.MemoryEntry{ID: "remote-9999", Title: "Remote", Repo: "ops-kit", Body: "remote body", MachineLabel: "box", Action: "decision", Tags: []string{"t"}}
	fleet := func(_ context.Context, id string) (cockpitapi.MemoryEntry, error) {
		if id == "remote-9999" {
			return rec, nil
		}
		return cockpitapi.MemoryEntry{}, store.ErrNotFound
	}

	res, err := memory.Show(ctx, memory.ShowInput{ID: "local-1111", Memory: mem, Fleet: fleet})
	if err != nil || res.Source != memory.SourceLocal || res.FleetRecord != nil || !strings.Contains(res.FormatText(), "Title: Guard rule") {
		t.Fatalf("local show = %+v, %v", res, err)
	}
	res, err = memory.Show(ctx, memory.ShowInput{ID: "remote-9999", Memory: mem, Fleet: fleet})
	if err != nil || res.Source != memory.SourceFleet || res.FleetRecord == nil || res.FleetRecord.Tags[0] != "t" || !strings.Contains(res.FormatText(), "[fleet@box]") {
		t.Fatalf("fleet fallback = %+v, %v", res, err)
	}
	if _, err := memory.Show(ctx, memory.ShowInput{ID: "nope-nope", Memory: mem, Fleet: fleet}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	// FleetOnly never reads the local store, even for an id it has.
	if _, err := memory.Show(ctx, memory.ShowInput{ID: "local-1111", Memory: mem, Fleet: fleet, FleetOnly: true}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("fleet-only must not fall back to the local entry: %v", err)
	}
	if _, err := memory.Show(ctx, memory.ShowInput{ID: "x-1", FleetOnly: true}); !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Fatalf("fleet-only without a source: %v", err)
	}
	if _, err := memory.Show(ctx, memory.ShowInput{ID: "x/../y", Memory: mem}); err == nil || !strings.Contains(err.Error(), "invalid identifier") {
		t.Fatalf("unsafe id: %v", err)
	}
	if _, err := memory.Show(ctx, memory.ShowInput{ID: "x-1"}); !errors.Is(err, memory.ErrStoreUnavailable) {
		t.Fatalf("no sources: %v", err)
	}
	ambiguous := func(context.Context, string) (cockpitapi.MemoryEntry, error) {
		return cockpitapi.MemoryEntry{}, store.ErrAmbiguousPrefix
	}
	if _, err := memory.Show(ctx, memory.ShowInput{ID: "x-1", Memory: mem, Fleet: ambiguous}); !errors.Is(err, store.ErrAmbiguousPrefix) {
		t.Fatalf("ambiguous fleet prefix: %v", err)
	}
}

func TestFleetSourceGatesOnTheCachedHandshake(t *testing.T) {
	var requests atomic.Int32
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(cockpitapi.MemoryEntry{ID: "e-1", Title: "T", Body: "B"})
	}))
	defer srv.Close()
	client := newClient(t, srv.URL, nil)
	dir := t.TempDir()
	src := memory.FleetSource(client, dir, false)
	ctx := context.Background()

	if _, err := memory.FleetSource(nil, dir, false)(ctx, "e-1"); !errors.Is(err, cockpit.ErrUnconfigured) {
		t.Fatalf("no Cockpit: %v", err)
	}

	// No cache: the call is attempted; 404 is "not served" (it cannot be told from a missing entry).
	status = http.StatusNotFound
	if _, err := src(ctx, "e-1"); !errors.Is(err, cockpit.ErrNotServed) || requests.Load() != 1 {
		t.Fatalf("no cache + 404: err=%v requests=%d", err, requests.Load())
	}
	status = http.StatusOK
	if rec, err := src(ctx, "e-1"); err != nil || rec.ID != "e-1" {
		t.Fatalf("no cache + 200: %+v, %v", rec, err)
	}

	// Cached full meta lacking memory: fail fast, no request at all.
	requests.Store(0)
	lacking := cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2", Mode: cockpitapi.MetaModeFleet, Capabilities: []string{cockpitapi.CapabilityBus}}
	if err := cockpit.WriteMetaCache(dir, srv.URL, &lacking, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := src(ctx, "e-1"); !errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), `"memory"`) || requests.Load() != 0 {
		t.Fatalf("cached without memory: err=%v requests=%d", err, requests.Load())
	}
	// Cached legacy: same.
	if err := cockpit.WriteMetaCache(dir, srv.URL, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := src(ctx, "e-1"); !errors.Is(err, cockpit.ErrNotServed) || !strings.Contains(err.Error(), "legacy (unversioned)") || requests.Load() != 0 {
		t.Fatalf("cached legacy: err=%v requests=%d", err, requests.Load())
	}
	// Cached full meta advertising memory: a 404 is a missing entry, not a missing route.
	capable := lacking
	capable.Capabilities = []string{cockpitapi.CapabilityMemory}
	if err := cockpit.WriteMetaCache(dir, srv.URL, &capable, time.Now()); err != nil {
		t.Fatal(err)
	}
	status = http.StatusNotFound
	if _, err := src(ctx, "ghost"); !errors.Is(err, store.ErrNotFound) || errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("capable + 404 must be not found: %v", err)
	}
}

// EntryFromHit must carry every field the entry shape has: fill every field of a
// hit through reflection and require each one to arrive.
func TestEntryFromHitCopiesEveryField(t *testing.T) {
	var hit cockpitapi.FleetMemoryHit
	hv := reflect.ValueOf(&hit).Elem()
	for i := 0; i < hv.NumField(); i++ {
		switch f := hv.Field(i); f.Kind() {
		case reflect.String:
			f.SetString("v-" + hv.Type().Field(i).Name)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"tag"}))
		case reflect.Float64:
			f.SetFloat(0.5)
		}
	}
	entry := memory.EntryFromHit(hit)
	ev := reflect.ValueOf(entry)
	for i := 0; i < ev.NumField(); i++ {
		name := ev.Type().Field(i).Name
		want := hv.FieldByName(name)
		if !want.IsValid() {
			t.Fatalf("MemoryEntry.%s has no FleetMemoryHit counterpart", name)
		}
		if !reflect.DeepEqual(ev.Field(i).Interface(), want.Interface()) {
			t.Errorf("MemoryEntry.%s = %v, want %v", name, ev.Field(i).Interface(), want.Interface())
		}
	}
}

func TestSearchJSONLeavesAMissingSummaryEmptyAndTextKeepsThePlaceholder(t *testing.T) {
	ctx := context.Background()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mem.Close() }()
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "nosum-0001", Project: "ops-kit", Title: "Title only entry", Body: "body mentions nosummarytoken"}); err != nil {
		t.Fatal(err)
	}
	res, err := memory.Search(ctx, mem, nil, memory.SearchInput{Query: "nosummarytoken"})
	if err != nil || len(res.Rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(res.Rows), err)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "(no summary)") || strings.Contains(string(raw), `"summary"`) {
		t.Fatalf("JSON must carry no placeholder: %s", raw)
	}
	if !strings.Contains(res.FormatText(), "Title only entry — (no summary)") {
		t.Fatalf("text keeps the placeholder: %s", res.FormatText())
	}
}

// hangingTransport is a Cockpit that never answers: each request waits until its own context ends and fails with
// that context's error. It records each request's deadline, when it was sent and what ended it, and fails at once a
// request that has no deadline, so a fleet arm without one fails the test instead of hanging it.
type hangingTransport struct {
	mu        sync.Mutex
	deadlines []time.Time
	sent      []time.Time
	reasons   []error
}

func (h *hangingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := time.Now()
	ctx := r.Context()
	d, ok := ctx.Deadline()
	if !ok {
		h.record(d, sent, errors.New("no deadline"))
		return nil, errors.New("the request carried no deadline")
	}
	<-ctx.Done()
	h.record(d, sent, ctx.Err())
	return nil, ctx.Err()
}

func (h *hangingTransport) record(d, sent time.Time, reason error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.deadlines = append(h.deadlines, d)
	h.sent = append(h.sent, sent)
	h.reasons = append(h.reasons, reason)
}

// A Cockpit that never answers: the fleet arm runs under a deadline of its own, FleetTimeout from the moment Search
// began, which ends it; the local rows are then returned, from a caller's context with no deadline at all. The test
// reads the deadline the code set, not how long the machine took.
func TestSearchFleetArmHasItsOwnDeadline(t *testing.T) {
	hang := &hangingTransport{}
	mem := openStore(t)
	client := newClient(t, "http://127.0.0.1:1", func(c *cockpit.Config) { c.HTTPClient = &http.Client{Transport: hang} })
	yes := true
	const fleetTimeout = 200 * time.Millisecond
	type result struct {
		res memory.SearchResult
		err error
	}
	done := make(chan result, 1)
	before := time.Now()
	go func() {
		res, err := memory.Search(context.Background(), mem, client, memory.SearchInput{Query: "MemGuard", Fleet: &yes, FleetTimeout: fleetTimeout})
		done <- result{res, err}
	}()
	var got result
	select {
	case got = <-done:
	case <-time.After(time.Minute):
		t.Fatal("Search hung: a Cockpit that never answers was waited for past the fleet timeout")
	}
	if res, err := got.res, got.err; err != nil || len(res.Rows) != 1 || res.FleetSearched || !strings.Contains(res.Note, "fleet search unavailable") {
		t.Fatalf("a hung Cockpit must degrade to the local rows: %+v, %v", res, err)
	}
	hang.mu.Lock()
	defer hang.mu.Unlock()
	if len(hang.deadlines) == 0 {
		t.Fatal("no Cockpit call was made")
	}
	for i, d := range hang.deadlines {
		if !errors.Is(hang.reasons[i], context.DeadlineExceeded) {
			t.Fatalf("Cockpit call %d was ended by %v, want its deadline", i, hang.reasons[i])
		}
		// The deadline was set once Search began and before the call went out: fleetTimeout after a moment in between.
		if lo, hi := before.Add(fleetTimeout), hang.sent[i].Add(fleetTimeout); d.Before(lo) || d.After(hi) {
			t.Fatalf("Cockpit call %d's deadline %v is not %s after Search began (between %v and %v)", i, d, fleetTimeout, lo, hi)
		}
	}
}

// A busy Cockpit is not "no such entry": when the local store has no entry and
// the fleet fallback answers 503, Show says so.
func TestShowFleetFallbackBusyIsNotNotFound(t *testing.T) {
	ctx := context.Background()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	busy := &cockpit.APIError{StatusCode: http.StatusServiceUnavailable}
	_, err = memory.Show(ctx, memory.ShowInput{
		ID: "absent-entry", Memory: mem,
		Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) { return cockpitapi.MemoryEntry{}, busy },
	})
	if _, isBusy := cockpit.IsBusy(err); !isBusy || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Show = %v, want the busy error and not ErrNotFound", err)
	}
	// Any other fleet failure still reads as the local miss.
	_, err = memory.Show(ctx, memory.ShowInput{
		ID: "absent-entry", Memory: mem,
		Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) {
			return cockpitapi.MemoryEntry{}, &cockpit.APIError{StatusCode: http.StatusBadGateway}
		},
	})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Show = %v, want ErrNotFound", err)
	}
}

// A fleet hit the server shortened is marked in the text and in the rows; a
// local row that the fleet also holds shows the local entry's text, so it is not.
func TestSearchMarksTruncatedFleetHits(t *testing.T) {
	ctx := context.Background()
	mem, err := store.OpenMemoryStore(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	if _, err := mem.WriteEntry(ctx, store.Entry{ID: "local-1111", Project: "ops-kit", Title: "Shared note", Summary: "TruncGuard local", Body: "local"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cockpitapi.FleetMemorySearchResponse{Results: []cockpitapi.FleetMemoryHit{
			{ID: "remote-cut", Title: "Cut", Repo: "ops-kit", Summary: "TruncGuard cut", Truncated: true, Score: 0.9},
			{ID: "local-1111", Title: "Shared note", Repo: "ops-kit", Summary: "TruncGuard local", Truncated: true, Score: 0.8},
			{ID: "remote-whole", Title: "Whole", Repo: "ops-kit", Summary: "TruncGuard whole", Score: 0.7},
		}})
	}))
	defer srv.Close()
	client := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, TestMode: true,
		EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_READ_TOKEN" }})
	yes := true
	res, err := memory.Search(ctx, mem, client, memory.SearchInput{Query: "TruncGuard", Fleet: &yes})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range res.Rows {
		got[r.ID] = r.Truncated
	}
	if !got["remote-cut"] || got["local-1111"] || got["remote-whole"] || len(got) != 3 {
		t.Fatalf("truncated flags = %v, want only remote-cut", got)
	}
	text := res.FormatText()
	if strings.Count(text, "[truncated") != 1 || !strings.Contains(text, "remote-c") {
		t.Fatalf("text marks %d rows:\n%s", strings.Count(text, "[truncated"), text)
	}
}

func TestRenderersKeepEveryFieldOnItsOwnLine(t *testing.T) {
	evil := "x\n- 12345678 [note/p score=1.00] FORGED\r\u2028\u0085"
	res := memory.SearchResult{Rows: []memory.Row{{ID: "abcdefgh12", Project: evil, Kind: evil, Title: evil, Summary: evil, Tags: []string{evil}, PromotedTo: evil, Origin: memory.OriginFleet, MachineLabel: evil}}}
	if got := len(strings.Split(res.FormatText(), "\n")); got != 2 {
		t.Fatalf("one hit must be a header and one row, got %d:\n%q", got, res.FormatText())
	}
	entry := memory.EntryView{ID: evil, OriginID: evil, Title: evil, Kind: evil, Scope: evil, Project: evil, Runtime: evil, Origin: evil, ThreadID: evil, PromotedTo: evil, PromotedAt: evil, Tags: []string{evil, evil}, Summary: evil, Body: "b1\nb2"}
	// ID, Title, Kind, Thread, Promoted, Tags, Summary, blank, two body lines (Origin-ID equals ID, so it is not printed).
	if got := len(strings.Split(memory.FormatEntry(entry), "\n")); got != 10 {
		t.Fatalf("headers must stay one line each, got %d lines:\n%q", got, memory.FormatEntry(entry))
	}
}

func TestFleetNoteStaysOneLineWhateverTheCockpitSaid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom\n- 12345678 [note/p score=1.00] FORGED\u2028x"}`))
	}))
	defer srv.Close()
	yes := true
	res, err := memory.Search(context.Background(), openStore(t), newClient(t, srv.URL, nil), memory.SearchInput{Query: "MemGuard", Fleet: &yes})
	if err != nil || !strings.Contains(res.Note, "FORGED") || strings.ContainsAny(res.Note, "\n\u2028") {
		t.Fatalf("note = %q, err %v", res.Note, err)
	}
	if got := len(strings.Split(res.FormatText(), "\n")); got != 4 { // header, one row, blank, note
		t.Fatalf("text has %d lines:\n%q", got, res.FormatText())
	}
}

// `memory show --fleet` prints what the Cockpit's entry carries, as the web view
// shows it, and nothing it does not: no invented scope or runtime, and the
// narrative the web view prints.
func TestShowFleetPrintsEveryFieldTheEntryCarriesAndInventsNone(t *testing.T) {
	var rec cockpitapi.MemoryEntry
	rv := reflect.ValueOf(&rec).Elem()
	for i := 0; i < rv.NumField(); i++ {
		switch f := rv.Field(i); f.Kind() {
		case reflect.String:
			f.SetString("v-" + rv.Type().Field(i).Name)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"tag-one", "tag-two"}))
		}
	}
	rec.MachineID = "" // the label is what is shown; the id is the fallback
	res, err := memory.Show(context.Background(), memory.ShowInput{ID: "v-ID", FleetOnly: true,
		Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) { return rec, nil }})
	if err != nil {
		t.Fatal(err)
	}
	text := res.FormatText()
	for i := 0; i < rv.NumField(); i++ {
		name := rv.Type().Field(i).Name
		if name == "MachineID" {
			continue // the label stands for it; the id is the fallback, checked below
		}
		if rv.Field(i).Kind() == reflect.Slice {
			for _, tag := range []string{"tag-one", "tag-two"} {
				if !strings.Contains(text, tag) {
					t.Errorf("tag %q is not printed:\n%s", tag, text)
				}
			}
			continue
		}
		if !strings.Contains(text, "v-"+name) {
			t.Errorf("field %s (%q) is not printed:\n%s", name, "v-"+name, text)
		}
	}
	for _, invented := range []string{"Scope:", "Runtime:", "fleet |", "global"} {
		if strings.Contains(text, invented) {
			t.Errorf("a fleet entry prints %q, which the Cockpit did not say:\n%s", invented, text)
		}
	}

	// With no label the machine id names the machine.
	rec.MachineLabel, rec.MachineID = "", "ws-example-01"
	byID, _ := memory.Show(context.Background(), memory.ShowInput{ID: "v-ID", FleetOnly: true,
		Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) { return rec, nil }})
	if !strings.Contains(byID.FormatText(), "[fleet@ws-example-01]") {
		t.Errorf("machine id fallback missing:\n%s", byID.FormatText())
	}

	// An entry with nothing but an id, a title and a body prints only those.
	min, err := memory.Show(context.Background(), memory.ShowInput{ID: "m1", FleetOnly: true,
		Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) {
			return cockpitapi.MemoryEntry{ID: "m1", Title: "T", Body: "B"}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := min.FormatText(), "ID: m1 [fleet]\nTitle: T\n\nB"; got != want {
		t.Errorf("minimal fleet entry = %q, want %q", got, want)
	}
	// A narrative with no body is still printed.
	nar, _ := memory.Show(context.Background(), memory.ShowInput{ID: "m2", FleetOnly: true,
		Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) {
			return cockpitapi.MemoryEntry{ID: "m2", Title: "T", Narrative: "the story"}, nil
		}})
	if !strings.Contains(nar.FormatText(), "Narrative:\nthe story") {
		t.Errorf("narrative missing:\n%s", nar.FormatText())
	}
}

// The --json shape of an entry is a contract for scripts: a change may add keys
// and never remove one or change what a legacy key carries. A fleet entry keeps
// the values main always printed (kind from the action, scope and runtime
// "fleet", project from the repo, body falling back to the narrative), and the
// new facts arrive under new keys. Removing the invented values is a separate,
// deliberate decision: if this test is edited to do it, that is the decision.
func TestEntryJSONKeysArePinned(t *testing.T) {
	keys := func(t *testing.T, v any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	show := func(rec cockpitapi.MemoryEntry) memory.ShowResult {
		res, err := memory.Show(context.Background(), memory.ShowInput{ID: rec.ID, FleetOnly: true,
			Fleet: func(context.Context, string) (cockpitapi.MemoryEntry, error) { return rec, nil }})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	legacy := []string{"id", "title", "kind", "scope", "project", "runtime", "origin", "body"}
	want := func(m map[string]any, wantVals map[string]string) {
		t.Helper()
		for _, k := range legacy {
			if _, ok := m[k]; !ok {
				t.Errorf("legacy key %q is gone from %v", k, m)
			}
		}
		for k, v := range wantVals {
			if m[k] != v {
				t.Errorf("%s = %v, want %q", k, m[k], v)
			}
		}
	}

	// A sparse fleet entry: only what the Cockpit stored, legacy values as before.
	sparse := keys(t, show(cockpitapi.MemoryEntry{ID: "f1", Title: "T", Summary: "S", Narrative: "N", Body: "B", Action: "decision", Repo: "r", Project: "p"}).Entry)
	want(sparse, map[string]string{"kind": "decision", "scope": "fleet", "runtime": "fleet", "project": "r", "body": "B", "summary": "S", "narrative": "N", "action": "decision", "repo": "r"})
	bare := keys(t, show(cockpitapi.MemoryEntry{ID: "f2", Title: "T"}).Entry)
	want(bare, map[string]string{"kind": "fleet", "scope": "fleet", "runtime": "fleet", "project": "global", "body": ""})
	fallback := keys(t, show(cockpitapi.MemoryEntry{ID: "f3", Title: "T", Narrative: "the story"}).Entry)
	want(fallback, map[string]string{"body": "the story"})
	sub := keys(t, show(cockpitapi.MemoryEntry{ID: "f4", Title: "T", Kind: "note", Body: "B"}).Entry)
	want(sub, map[string]string{"subtype": "note", "kind": "fleet"})

	// A local entry's key set is exactly what it was.
	mem := openStore(t)
	local, err := memory.Show(context.Background(), memory.ShowInput{ID: "local-1111", Memory: mem})
	if err != nil {
		t.Fatal(err)
	}
	lm := keys(t, local.Entry)
	for _, k := range legacy[:len(legacy)-1] {
		if k == "origin" {
			continue
		}
		if _, ok := lm[k]; !ok {
			t.Errorf("local entry lost key %q: %v", k, lm)
		}
	}
	for _, added := range []string{"repo", "top_type", "action", "created_at", "narrative", "superseded_by", "content_hash", "subtype"} {
		if _, ok := lm[added]; ok {
			t.Errorf("a local entry must not grow the fleet-only key %q: %v", added, lm)
		}
	}
}
