package cockpit_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// These tests need no server. They are the negative controls of the suite's own
// guards: the capability rule, the loopback rule and the exact-size builders the
// size-limit cases depend on. They run in every `make check`; the conformance
// run itself (TestCockpitConformance) is skipped without OPSKIT_CONFORMANCE_URL.

func TestConformanceRequireDefaultsToStep3AndRejectsTypos(t *testing.T) {
	got, err := parseRequire("", false)
	if err != nil || strings.Join(got, ",") != strings.Join(step3Capabilities, ",") {
		t.Fatalf("unset = %v, %v; want the step-3 set", got, err)
	}
	for _, bad := range []string{"", "  ", "bus,", ",bus", "bus,memmory", "Bus"} {
		if _, err := parseRequire(bad, true); err == nil {
			t.Errorf("OPSKIT_CONFORMANCE_REQUIRE=%q was accepted", bad)
		}
	}
	got, err = parseRequire(" bus , memory,bus ", true)
	if err != nil || strings.Join(got, ",") != "bus,memory" {
		t.Errorf("list = %v, %v; want bus,memory without the repeat", got, err)
	}
}

func TestConformanceCapabilityRuleFailsWhenACapabilityGoesMissingOrUntested(t *testing.T) {
	step3 := step3Capabilities
	if p := evalCapabilities(step3, step3); len(p) != 0 {
		t.Fatalf("a server with exactly the required capabilities has problems: %v", p)
	}
	// A server that stops advertising one required capability must fail the run.
	for i, dropped := range step3 {
		rest := append(append([]string(nil), step3[:i]...), step3[i+1:]...)
		p := evalCapabilities(rest, step3)
		if len(p) != 1 || !strings.Contains(p[0], dropped) {
			t.Errorf("dropping %q gave %v, want one problem naming it", dropped, p)
		}
	}
	// A capability the server advertises on top of the required ones is tested when
	// the suite has cases for it, and fails the run when it has none.
	if p := evalCapabilities(append(append([]string(nil), step3...), cockpitapi.CapabilityFleetIndex), step3); len(p) != 0 {
		t.Errorf("an extra tested capability is a problem: %v", p)
	}
	const untested = "artifacts.architecture" // a later step's capability, which the suite has no cases for
	if p := evalCapabilities(append(append([]string(nil), step3...), untested), step3); len(p) != 1 {
		t.Errorf("an advertised capability with no cases gave %v, want one problem", p)
	}
	// Requiring a capability the suite cannot test fails even when the server has it.
	if p := evalCapabilities(append(append([]string(nil), step3...), untested), append(append([]string(nil), step3...), untested)); len(p) != 2 {
		t.Errorf("requiring an untested capability gave %v, want two problems", p)
	}
	if p := evalCapabilities(append(append([]string(nil), step3...), "bus"), step3); len(p) != 1 {
		t.Errorf("a repeated capability gave %v, want one problem", p)
	}
}

func TestConformanceRefusesAServerOffLoopback(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8740", "http://localhost:1", "https://127.0.0.1:1", "http://[::1]:9"} {
		if err := requireLoopback(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "https://cockpit.example.test", "http://example.test:80", "http://0.0.0.0:1",
		"http://127.0.0.1@cockpit.example.test", "http://127.0.0.1.example.test", "ftp://127.0.0.1", "127.0.0.1:8740",
	} {
		if err := requireLoopback(bad); err == nil {
			t.Errorf("%q was accepted: the suite writes to its server and must refuse anything off loopback", bad)
		}
	}
}

func TestConformanceSizedRequestsAreExact(t *testing.T) {
	s := &suite{run: "deadbeef", machineID: "m"}
	for _, size := range []int{cockpitapi.MaxRequestBytes - 1, cockpitapi.MaxRequestBytes, cockpitapi.MaxRequestBytes + 1} {
		body, ids := s.busBatchOfSize(t, size, "p")
		if len(body) != size || len(ids) == 0 {
			t.Errorf("bus batch of %d bytes is %d bytes", size, len(body))
		}
	}
	for _, size := range []int{cockpitapi.NodePushMaxBodyBytes, cockpitapi.NodePushMaxBodyBytes + 1} {
		req := s.nodeRequestOfSize(t, size)
		if got := len(mustJSON(t, req)); got != size {
			t.Errorf("node push of %d bytes is %d bytes", size, got)
		}
		seen := map[string]bool{}
		for _, r := range req.Inventory.Repos {
			if n := len([]rune(r.Slug)); n < 1 || n > 128 || seen[r.Slug] || strings.ContainsAny(r.Slug, `/\:`) {
				t.Errorf("repo slug %q breaks the name rule or repeats", r.Slug)
			}
			seen[r.Slug] = true
		}
	}
}

func TestConformanceSkipsMustBeOnTheAllowlist(t *testing.T) {
	for _, reason := range []string{skipRetryAfter, skipSignInRateLimit, skipSupersession, skipNoRegistrylessMachine,
		skipNoLoginSecret, skipSubtestFilter, skipNoFleetIndex, "needs bus", "needs fleet.nodes", "needs rooms"} {
		if !skipPermitted(reason) {
			t.Errorf("a permitted skip reason was refused: %q", reason)
		}
	}
	// Exact strings only: a prefix, a suffix or an extension of a permitted reason
	// is not permitted, and neither is a capability the contract does not define.
	for _, reason := range []string{"", "flaky on this machine", "not covered: something new", "TODO",
		"needs ", "needs", "needs bus (and it is flaky)", "needs nonsense", "Needs bus", " needs bus",
		"sign-in is rate limited (429): rerun later", "sign-in is rate limited (Retry-After 5s): rerun later", skipNoLoginSecret + ": a server may answer 501", skipRetryAfter + " TODO",
		"the server does not advertise rooms (x)"} {
		if skipPermitted(reason) {
			t.Errorf("a skip for %q passed the allowlist", reason)
		}
	}
	line, rejected := skipSummary([]skipRecord{{"a/b", skipSupersession}, {"c/d", "flaky"}})
	if len(rejected) != 1 || rejected[0].name != "c/d" {
		t.Errorf("rejected = %v, want only c/d", rejected)
	}
	if !strings.Contains(line, "2 case(s) skipped") || !strings.Contains(line, "a/b") || !strings.Contains(line, "c/d") {
		t.Errorf("summary line = %q", line)
	}
	if line, _ := skipSummary(nil); !strings.Contains(line, "no case was skipped") {
		t.Errorf("empty summary = %q", line)
	}
}

// A case skipped by anything but suite.skip is caught by the check every case
// registers (suite.sub): the negative control, with a recorder that did not see it.
func TestConformanceUnrecordedSkipIsCaught(t *testing.T) {
	s := &suite{}
	never := func(string) bool { return false }
	if !unrecordedSkip(true, "x/y", never) {
		t.Error("a skip the recorder never saw was not flagged")
	}
	if unrecordedSkip(false, "x/y", never) {
		t.Error("a case that ran was flagged")
	}
	s.skips = append(s.skips, skipRecord{name: "x/y", reason: skipSupersession})
	if unrecordedSkip(true, "x/y", s.skipRecorded) {
		t.Error("a skip made through suite.skip was flagged")
	}
	if !unrecordedSkip(true, "x/z", s.skipRecorded) {
		t.Error("a skip of another case was taken as recorded")
	}
}

// bareSkipOrRun matches a skip or a nested run on ANY receiver: a variable that
// is not called t (tt, u, sub) skips just as unrecorded.
var bareSkipOrRun = regexp.MustCompile(`\.(Skip|Skipf|SkipNow|Run)\(`)

func TestConformanceSkipGuardMatchesAnyReceiver(t *testing.T) {
	for _, line := range []string{
		`tt.Run("inner", func(u *testing.T){ u.Skip("x") })`,
		`u.Skip("x")`, `sub.SkipNow()`, `tb.Skipf("x %d", 1)`, `t.Run("a", f)`, `x.y.Run("a", f)`,
	} {
		if !bareSkipOrRun.MatchString(line) {
			t.Errorf("the guard missed %q", line)
		}
	}
	for _, line := range []string{`s.skip(t, skipSupersession)`, `s.sub(t, "a", f)`, `t.Skipped()`, `skipPermitted(r)`} {
		if bareSkipOrRun.MatchString(line) {
			t.Errorf("the guard flags %q", line)
		}
	}
}

// Every case starts through suite.sub and every skip goes through suite.skip,
// which record it. A bare t.Run would not register the unrecorded-skip check; a
// bare t.Skip would not reach the summary or the allowlist.
func TestConformanceHasNoUnrecordedSkips(t *testing.T) {
	files, err := filepath.Glob("conformance*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no conformance files: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "selftest_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			code, _, _ := strings.Cut(line, "//")
			if bareSkipOrRun.MatchString(code) && !strings.Contains(line, "// skip-ok") {
				t.Errorf("%s:%d starts a case or skips without recording it (use suite.sub / suite.skip): %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// R2: servers are strict, clients lenient: an extra key in an error body is
// ignored, and the rule's other parts still fail.
func TestConformanceErrorBodyRule(t *testing.T) {
	const js = "application/json"
	if p, _ := errorBodyProblems(403, js, []byte(`{"error":"no","hint":"h","trace_id":"abc","extra":{"a":1}}`)); len(p) != 0 {
		t.Errorf("extra keys must be ignored, got %v", p)
	}
	if p, _ := errorBodyProblems(404, js+"; charset=utf-8", []byte(`{"error":"no"}`)); len(p) != 0 {
		t.Errorf("a body with no hint is valid, got %v", p)
	}
	for name, tc := range map[string]struct {
		status int
		ct     string
		body   string
	}{
		"no error text":      {400, js, `{"hint":"only here"}`},
		"empty error text":   {400, js, `{"error":"  "}`},
		"not json":           {400, js, `plain text`},
		"not an object":      {400, js, `["error"]`},
		"wrong content type": {400, "text/plain", `{"error":"x"}`},
		"success":            {200, js, `{"error":"x"}`},
	} {
		if p, _ := errorBodyProblems(tc.status, tc.ct, []byte(tc.body)); len(p) == 0 {
			t.Errorf("%s: passed the rule", name)
		}
	}
	if p, _ := errorBodyProblems(401, js, []byte(`{"error":"bad token secret-123"}`), "secret-123"); len(p) == 0 {
		t.Error("an error body that echoes the credential passed")
	}
}

// A refusal to run against a non-loopback URL does not print what was in it.
func TestConformanceLoopbackRefusalDoesNotEchoCredentials(t *testing.T) {
	for _, raw := range []string{
		"https://user:hunter2@cockpit.example.test/path?token=hunter2",
		"http://user:hunter2@192.0.2.9:80",
	} {
		err := requireLoopback(raw)
		if err == nil {
			t.Fatalf("%q was accepted", raw)
		}
		if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "token=") || strings.Contains(err.Error(), "user:") {
			t.Errorf("the refusal echoes the URL's credentials: %v", err)
		}
	}
}

// R3: what the suite requires of the answer to a stale cursor.
func TestConformanceStaleAnswerRule(t *testing.T) {
	ev := func(typ, data string, id ...string) sseEvent {
		e := sseEvent{Event: typ, Data: data}
		if len(id) > 0 {
			e.ID, e.HasID = id[0], true
		}
		return e
	}
	published := map[string]bool{"bus": true, "fleet-nodes": true}
	ok := [][]sseEvent{
		{ev("fleet-nodes", "{}"), ev("bus", "{}", "7-1")},
		{ev("bus", "{}", "7-1"), ev("fleet-nodes", "{}")},
		{ev("relay", "{}"), ev("bus", "{}"), ev("fleet-nodes", "{}", "7-1")}, // an extra contract type
	}
	for i, all := range ok {
		if p := staleAnswerProblems(all, published); len(p) != 0 {
			t.Errorf("valid answer %d rejected: %v", i, p)
		}
	}
	bad := map[string][]sseEvent{
		"first message only (a type missing)": {ev("bus", "{}", "7-1")},
		"a type twice":                        {ev("bus", "{}", "7-1"), ev("fleet-nodes", "{}"), ev("bus", "{}")},
		"no cursor":                           {ev("bus", "{}"), ev("fleet-nodes", "{}")},
		"two cursors":                         {ev("bus", "{}", "7-1"), ev("fleet-nodes", "{}", "7-2")},
		"a type the contract does not define": {ev("bus", "{}", "7-1"), ev("fleet-nodes", "{}"), ev("rooms-x", "{}")},
		"an id in the data":                   {ev("bus", `{"id":"m1"}`, "7-1"), ev("fleet-nodes", "{}")},
	}
	for name, all := range bad {
		if p := staleAnswerProblems(all, published); len(p) == 0 {
			t.Errorf("%s: passed", name)
		}
	}
}

var crlfStream = "id: 7-1\r\n\r\n" + // the id-only cursor block: not an event
	": hello\r\n\r\n" +
	"event: ping\r\ndata: {}\r\n\r\n" +
	"event: bus\r\nid: 7-2\r\ndata: {\"id\":\"m1\"}\r\n\r\n" +
	"event: fleet-nodes\r\ndata: {}\r\n\r\n"

// The suite reads the stream with the client's parser only; a server that ends
// its lines with CRLF is read like any other (the raw-byte reading the suite once
// had would have missed the frames).
func TestConformanceStreamIsReadWithCRLFFrames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("Last-Event-ID") != "6-9" || r.Header.Get("Accept") != "text/event-stream" {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, crlfStream)
	}))
	defer srv.Close()
	conn, body, err := openStream(srv.Client(), srv.URL, "tok", "6-9", nil)
	if err != nil || conn == nil || conn.status != http.StatusOK {
		t.Fatalf("open: %v %v %s", conn, err, body)
	}
	defer conn.close(t)
	var got []sseEvent
	for ev, ok := conn.next(time.Now().Add(3 * time.Second)); ok; ev, ok = conn.next(time.Now().Add(3 * time.Second)) {
		got = append(got, ev)
	}
	if len(got) != 2 {
		t.Fatalf("read %d event(s) from CRLF frames, want 2 (bus, fleet-nodes): %+v", len(got), got)
	}
	if b := got[0]; b.Event != "bus" || b.ID != "7-2" || !b.HasID || b.Data != `{"id":"m1"}` || b.Cursor != "7-2" {
		t.Errorf("bus event = %+v", b)
	}
	if n := got[1]; n.Event != "fleet-nodes" || n.HasID || n.Data != "{}" || n.Cursor != "7-2" {
		t.Errorf("fleet-nodes event = %+v", n)
	}
}

// An error that carries the base URL must not print it: it may hold a query with
// a credential.
func TestConformanceErrorsDoNotEchoTheURL(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "http://127.0.0.1:1/v1/meta?token=hunter2", Err: errors.New("connection refused")}
	got := errWithoutURL(fmt.Errorf("wrapped: %w", err))
	if strings.Contains(got, "hunter2") || strings.Contains(got, "127.0.0.1") {
		t.Errorf("errWithoutURL = %q", got)
	}
	if !strings.Contains(got, "connection refused") {
		t.Errorf("errWithoutURL dropped the cause: %q", got)
	}
	if got := redactedURL("http://u:hunter2@127.0.0.1:8740/x?token=hunter2"); got != "http://127.0.0.1:8740" {
		t.Errorf("redactedURL = %q", got)
	}
}
