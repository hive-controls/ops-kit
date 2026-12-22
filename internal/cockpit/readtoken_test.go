package cockpit_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

const (
	fakeMachineTok = "machine-tok-reads-test"
	fakeReadTok    = "read-tok-reads-test"
)

// readRoute is one read the client makes through the API base URL, with the
// path the server must see for it.
type readRoute struct {
	fn   string // the Client method, for the coverage check
	path string
	call func(context.Context, *cockpit.Client) error
}

func readRoutes() []readRoute {
	return []readRoute{
		{"ListBusMessagesPage", cockpitapi.RouteBusMessages, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListBusMessages(ctx, cockpitapi.BusListParams{})
			return err
		}},
		{"ListRooms", cockpitapi.RouteRooms, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListRooms(ctx, "seat-a", false)
			return err
		}},
		{"ListRooms", cockpitapi.RouteRoomsListed, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListRooms(ctx, "", true)
			return err
		}},
		{"ListRoomRequests", cockpitapi.RouteRoomsRequests, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListRoomRequests(ctx, "seat-a")
			return err
		}},
		{"ListClosedRooms", cockpitapi.RouteRooms, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListClosedRooms(ctx)
			return err
		}},
		{"GetRoom", cockpitapi.RouteRooms + "/room-1", func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.GetRoom(ctx, "room-1")
			return err
		}},
		{"GetFleetIndex", cockpitapi.RouteFleetIndex, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.GetFleetIndex(ctx)
			return err
		}},
		{"SearchFleetMemory", cockpitapi.RouteMemorySearch, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.SearchFleetMemory(ctx, "query", "", 5)
			return err
		}},
		{"GetEnrolment", cockpitapi.RouteApprovalEnrolments + "/enr-1", func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.GetEnrolment(ctx, "enr-1")
			return err
		}},
		{"ListApprovals", cockpitapi.RouteApprovals, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListApprovals(ctx, "test-machine", "", 0)
			return err
		}},
		{"GetMemoryEntry", cockpitapi.RouteMemory + "/mem-1", func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.GetMemoryEntry(ctx, "mem-1")
			return err
		}},
		{"ListNodes", cockpitapi.RouteFleetNodes, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.ListNodes(ctx)
			return err
		}},
		{"GetNode", cockpitapi.RouteFleetNodes + "/node-1", func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.GetNode(ctx, "node-1")
			return err
		}},
		{"GetRoomMessages", cockpitapi.RouteRooms + "/room-1" + cockpitapi.RoomsMessagesSuffix, func(ctx context.Context, c *cockpit.Client) error {
			_, err := c.GetRoomMessages(ctx, "room-1", cockpit.RoomMessagesQuery{})
			return err
		}},
	}
}

// authRecorder is a Cockpit that answers every request with an empty JSON
// object and records the path and Authorization value of each.
type authRecorder struct {
	mu   sync.Mutex
	seen []string // "path auth"
}

func (a *authRecorder) handler(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.seen = append(a.seen, r.URL.Path+" "+r.Header.Get("Authorization"))
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{}`))
}

func (a *authRecorder) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.seen
	a.seen = nil
	return out
}

func tokenEnv(vals map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := vals[k]; return v, ok }
}

// Every read through the API base URL works on a machine that holds only its
// machine token (the server's read tier accepts the machine tier), and a
// configured read token is still the one sent when both are set.
func TestReadRoutesUseTheMachineTokenOnlyWhenNoReadTokenIsSet(t *testing.T) {
	rec := &authRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()

	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"machine-token-only", map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": fakeMachineTok}, "Bearer " + fakeMachineTok},
		{"both-tokens-read-preferred", map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": fakeMachineTok, "OPSKIT_COCKPIT_READ_TOKEN": fakeReadTok}, "Bearer " + fakeReadTok},
	}
	for _, tc := range cases {
		for _, rt := range readRoutes() {
			t.Run(tc.name+"/"+rt.fn+rt.path, func(t *testing.T) {
				c := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, MachineID: "test-machine", EnvLookup: tokenEnv(tc.env), TestMode: true})
				if err := rt.call(context.Background(), c); err != nil {
					t.Fatalf("read failed: %v", err)
				}
				seen := rec.take()
				if len(seen) != 1 || seen[0] != rt.path+" "+tc.want {
					t.Fatalf("server saw %q, want one request %q", seen, rt.path+" "+tc.want)
				}
			})
		}
	}
}

// The table above names every read the package makes through doAPIJSON: a new
// read route without a row fails here. It counts call sites against distinct
// methods, so it cannot see a new route behind an existing call site.
func TestReadRouteTableCoversEveryAPIRead(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sites := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sites += strings.Count(string(src), "c.doAPIJSON(")
	}
	fns := map[string]bool{}
	for _, rt := range readRoutes() {
		fns[rt.fn] = true
	}
	if sites == 0 || len(fns) != sites {
		t.Fatalf("%d doAPIJSON call sites, %d Client methods in readRoutes: add the new read to the table", sites, len(fns))
	}
}

// The machine token goes only to the origin (scheme and host) it is configured
// for: an API base URL on another host, or on the same host over plain http
// while writes use https, gets no machine token, and the read fails with
// ErrNoToken before anything is sent.
func TestReadsNeverSendTheMachineTokenToAnotherOrigin(t *testing.T) {
	rec := &authRecorder{}
	api := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer api.Close()
	ingest := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer ingest.Close()

	env := tokenEnv(map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": fakeMachineTok})
	ingestOverHTTPS := "https://" + strings.TrimPrefix(api.URL, "http://")
	for name, ingestURL := range map[string]string{"another-host": ingest.URL, "https-writes-http-reads": ingestOverHTTPS} {
		t.Run(name, func(t *testing.T) {
			c := cockpit.NewClient(cockpit.Config{APIURL: api.URL, IngestURL: ingestURL, MachineID: "test-machine", EnvLookup: env, TestMode: true})
			for _, rt := range readRoutes() {
				err := rt.call(context.Background(), c)
				if !errors.Is(err, cockpit.ErrNoToken) {
					t.Fatalf("%s %s: err = %v, want ErrNoToken", rt.fn, rt.path, err)
				}
			}
			if seen := rec.take(); len(seen) != 0 {
				t.Fatalf("requests were sent: %q", seen)
			}
		})
	}
}

// A read that carries the machine token never follows a redirect: the target,
// on the same host and another port (where Go's default client keeps the
// Authorization header), receives nothing.
func TestMachineTokenReadsNeverFollowRedirects(t *testing.T) {
	target := &authRecorder{}
	targetSrv := httptest.NewServer(http.HandlerFunc(target.handler))
	defer targetSrv.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	env := tokenEnv(map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": fakeMachineTok})
	c := cockpit.NewClient(cockpit.Config{APIURL: redirector.URL, IngestURL: redirector.URL, MachineID: "test-machine", EnvLookup: env, TestMode: true})
	for _, rt := range readRoutes() {
		err := rt.call(context.Background(), c)
		var apiErr *cockpit.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
			t.Fatalf("%s %s: err = %v, want *APIError(307)", rt.fn, rt.path, err)
		}
	}
	if seen := target.take(); len(seen) != 0 {
		t.Fatalf("the redirect target received %q", seen)
	}
}

// With no token at all, a read fails with ErrNoToken and today's message; the
// write path still takes only the machine token, never the read token.
func TestNoTokenErrorAndWritePathUnchanged(t *testing.T) {
	rec := &authRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	newClient := func(env map[string]string) *cockpit.Client {
		return cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, MachineID: "test-machine", EnvLookup: tokenEnv(env), TestMode: true})
	}
	write := func(c *cockpit.Client) error {
		return c.SendBusMessages(context.Background(), []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "p", Subject: "s"}})
	}

	none := newClient(nil)
	for _, rt := range readRoutes() {
		err := rt.call(context.Background(), none)
		if !errors.Is(err, cockpit.ErrNoToken) || err.Error() != "no Cockpit token configured" {
			t.Fatalf("%s %s: err = %v, want ErrNoToken %q", rt.fn, rt.path, err, "no Cockpit token configured")
		}
	}
	if err := write(none); !errors.Is(err, cockpit.ErrNoToken) || err.Error() != "no Cockpit token configured" {
		t.Fatalf("write with no token: err = %v", err)
	}

	if err := write(newClient(map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": fakeReadTok})); !errors.Is(err, cockpit.ErrNoToken) {
		t.Fatalf("write with only a read token: err = %v, want ErrNoToken", err)
	}
	if seen := rec.take(); len(seen) != 0 {
		t.Fatalf("requests were sent without a usable credential: %q", seen)
	}

	both := newClient(map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": fakeMachineTok, "OPSKIT_COCKPIT_READ_TOKEN": fakeReadTok})
	if err := write(both); err != nil {
		t.Fatalf("write: %v", err)
	}
	if seen := rec.take(); len(seen) != 1 || seen[0] != cockpitapi.RouteBusMessages+" Bearer "+fakeMachineTok {
		t.Fatalf("write sent %q, want the machine token", seen)
	}
}

// countingEnv answers each key with the next value in its list ("" means unset;
// the last value repeats), so a token can stop resolving, or change, between
// the first resolve and the forced refresh after a 401.
func countingEnv(vals map[string][]string) func(string) (string, bool) {
	var mu sync.Mutex
	n := map[string]int{}
	return func(k string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		list, ok := vals[k]
		if !ok || len(list) == 0 {
			return "", false
		}
		i := min(n[k], len(list)-1)
		n[k]++
		if list[i] == "" {
			return "", false
		}
		return list[i], true
	}
}

// After a 401 the forced refresh stays on the tier the request was sent with. A
// refused read token that no longer resolves is not replaced by the machine
// token in the same request: the server sees one request and the read fails. A
// request sent with the machine token refreshes the machine token, even when a
// read token resolves by then. The handshake follows the same rule.
func TestReadRefreshAfter401StaysOnTheTierSent(t *testing.T) {
	const rotatedMachineTok = "machine-tok-reads-rotated"
	rec := &authRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		rec.mu.Lock()
		rec.seen = append(rec.seen, r.URL.Path+" "+auth)
		rec.mu.Unlock()
		// Only the rotated machine token is accepted.
		if auth != "Bearer "+rotatedMachineTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"contract_version":"1.1"}`))
	}))
	defer srv.Close()

	routes := append(readRoutes(), readRoute{"GetMeta", cockpitapi.RouteMeta, func(ctx context.Context, c *cockpit.Client) error {
		_, err := c.GetMeta(ctx)
		return err
	}})
	for _, rt := range routes {
		t.Run("read-token-refused/"+rt.fn+rt.path, func(t *testing.T) {
			env := countingEnv(map[string][]string{
				"OPSKIT_COCKPIT_READ_TOKEN":   {fakeReadTok, ""},
				"OPSKIT_COCKPIT_INGEST_TOKEN": {fakeMachineTok},
			})
			c := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, MachineID: "test-machine", EnvLookup: env, TestMode: true})
			err := rt.call(context.Background(), c)
			var apiErr *cockpit.APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
				t.Fatalf("err = %v, want *APIError(401)", err)
			}
			if seen := rec.take(); len(seen) != 1 || seen[0] != rt.path+" Bearer "+fakeReadTok {
				t.Fatalf("server saw %q, want one request with the read token", seen)
			}
		})
		t.Run("machine-token-refreshed/"+rt.fn+rt.path, func(t *testing.T) {
			env := countingEnv(map[string][]string{
				"OPSKIT_COCKPIT_READ_TOKEN":   {"", fakeReadTok},
				"OPSKIT_COCKPIT_INGEST_TOKEN": {fakeMachineTok, rotatedMachineTok},
			})
			c := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, MachineID: "test-machine", EnvLookup: env, TestMode: true})
			if err := rt.call(context.Background(), c); err != nil {
				t.Fatalf("read failed: %v", err)
			}
			want := []string{rt.path + " Bearer " + fakeMachineTok, rt.path + " Bearer " + rotatedMachineTok}
			if seen := rec.take(); len(seen) != 2 || seen[0] != want[0] || seen[1] != want[1] {
				t.Fatalf("server saw %q, want %q", seen, want)
			}
		})
	}
}
