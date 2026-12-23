package cockpit_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/store"
)

// hangGuard is how long a test in this package waits before it calls the code hung. It only catches a hang: no test
// asserts how fast the code is.
const hangGuard = time.Minute

func TestCockpitLoopbackGuardAndZeroSecretErrorLeak(t *testing.T) {
	secret := "tok_test_" + "supersecretvalue123"
	c := cockpit.NewClient(cockpit.Config{
		APIURL:    "https://api.example.com",
		IngestURL: "https://ingest.example.com",
		TestMode:  true,
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return secret, true
			}
			return "", false
		},
	})

	_, err := c.ListRooms(context.Background(), "", false)
	if !errors.Is(err, cockpit.ErrNonLoopbackInTestMode) {
		t.Fatalf("expected ErrNonLoopbackInTestMode, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked bearer secret: %v", err)
	}
}

func TestCockpitBusRoomsRetry401AndOutboxRedeliver(t *testing.T) {
	ctx := context.Background()
	var postCount atomic.Int32
	var readAuthAttempts atomic.Int32
	var busSent, busCompleted int32
	var lastPostID string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/rooms":
			n := readAuthAttempts.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"stale token"}`))
				return
			}
			if r.Header.Get("Authorization") != "Bearer read-tok-v2" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rooms": []map[string]any{{"id": "rm-1", "name": "Ops Room", "state": "open"}},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/rooms/post":
			var body struct {
				ID string `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastPostID = body.ID
			_ = json.NewEncoder(w).Encode(map[string]any{"seq": 7, "duplicate": false})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/messages":
			atomic.AddInt32(&busSent, 1)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":1,"deduped":0}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/complete":
			atomic.AddInt32(&busCompleted, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"completed":1,"status":"done"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	t.Setenv("TEST_READ_TOK", "read-tok-v1")
	var once401 atomic.Bool
	rtClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodPost && req.URL.Path == "/v1/rooms/post" && postCount.Add(1) == 1 {
				// Simulate dropped network response before HTTP headers arrive.
				return nil, io.EOF
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			resp := rec.Result()
			if resp.StatusCode == http.StatusUnauthorized && !once401.Swap(true) {
				t.Setenv("TEST_READ_TOK", "read-tok-v2")
			}
			return resp, nil
		}),
	}
	client := cockpit.NewClient(cockpit.Config{
		APIURL:       "http://127.0.0.1:8090",
		IngestURL:    "http://127.0.0.1:8091",
		MachineID:    "test-machine",
		ReadTokenRef: "env.TEST_READ_TOK",
		HTTPClient:   rtClient,
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "write-tok-v1", true
			}
			return "", false
		},
		TestMode: true,
	})

	rooms, err := client.ListRooms(ctx, "", false)
	if err != nil || len(rooms) != 1 || rooms[0].ID != "rm-1" {
		t.Fatalf("ListRooms with 401 retry failed: %+v, err=%v", rooms, err)
	}
	if readAuthAttempts.Load() != 2 {
		t.Fatalf("expected exactly 2 read attempts on 401 retry, got %d", readAuthAttempts.Load())
	}

	// PostRoom retry preserves exact message ID after connection drop.
	postResp, err := client.PostRoom(ctx, cockpitapi.PostRoomRequest{
		RoomTarget: cockpitapi.RoomTarget{Room: "rm-1", Seat: "mac-claude"},
		ID:         "msg-fixed-id",
		Text:       "hello pc",
		Doing:      "testing",
	})
	if err != nil || postResp.Seq != 7 || lastPostID != "msg-fixed-id" || postCount.Load() != 2 {
		t.Fatalf("PostRoom retry unexpected: resp=%+v postCount=%d lastID=%q err=%v", postResp, postCount.Load(), lastPostID, err)
	}

	// Outbox redelivery sends terminal done row via 2 legs before stamping synced_at.
	msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer msgStore.Close()

	if _, err := msgStore.Send(ctx, store.Message{
		ID: "out-1", ToProject: "ops-kit", Subject: "Offline msg", Status: "unread",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := msgStore.Complete(ctx, "out-1", "mac-claude", "finished offline"); err != nil {
		t.Fatal(err)
	}

	outRes, err := client.RedeliverLocalOutbox(ctx, msgStore, 2*time.Second)
	if err != nil || outRes.Synced != 1 {
		t.Fatalf("RedeliverLocalOutbox = (%+v, %v), want (1 synced, nil)", outRes, err)
	}
	if atomic.LoadInt32(&busSent) != 1 || atomic.LoadInt32(&busCompleted) != 1 {
		t.Fatalf("expected 1 envelope POST + 1 complete POST, got sent=%d completed=%d", busSent, busCompleted)
	}
	rem, _ := msgStore.UnsyncedOutbox(ctx, 10)
	if len(rem) != 0 {
		t.Fatalf("expected 0 unsynced outbox rows after redeliver, got %d", len(rem))
	}
}

func TestCockpitLiveWireContracts(t *testing.T) {
	ctx := context.Background()
	const fullID = "11111111-2222-3333-4444-555555555555"

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/bus/messages":
			q := r.URL.Query()
			if q.Get("to_project") == "" && q.Get("id") == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"at least one filter required: to_project or id"}`))
				return
			}
			if q.Get("include_read") != "true" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"expected include_read=true"}`))
				return
			}
			if q.Get("id") == "11111111" {
				// The live Cockpit uses exact id match, so short prefix returns empty.
				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{{"id": fullID, "to_project": "ops-kit", "subject": "Hi"}},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/claim":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if v, has := body["lease_seconds"]; has && v == float64(0) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"lease_seconds must be >= 1"}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if body["agent"] == "loser" {
				_, _ = w.Write([]byte(`{"claimed":0,"status":"in_progress","claimed_by":"winner"}`))
				return
			}
			_, _ = w.Write([]byte(`{"claimed":1,"status":"in_progress","claimed_by":"winner"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/memory":
			var arr []map[string]any
			if err := json.NewDecoder(r.Body).Decode(&arr); err != nil || len(arr) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"body must be a JSON array of memory entries"}`))
				return
			}
			if arr[0]["top_type"] != "memory" || arr[0]["repo"] != "ops-kit" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"missing top_type or repo"}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":1,"deduped":0}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/memory/search":
			if r.URL.Query().Get("repo") != "ops-kit" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{
					"id":        "mem-1",
					"repo":      "ops-kit",
					"narrative": "Wire narrative text",
					"title":     "Wire Title",
					"score":     0.9,
				}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/rooms":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html><body>502 Bad Gateway</body></html>`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	c := cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "mac-studio",
		Label:     "mac",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		})},
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
				return "tok-test", true
			}
			return "", false
		},
		TestMode: true,
	})

	// M1 + M4: Resolve prefix -> Claim race loss returns store.ErrAlreadyClaimed; win returns nil.
	resolved, err := c.ResolveBusMessageID(ctx, "11111111", "ops-kit")
	if err != nil || resolved != fullID {
		t.Fatalf("ResolveBusMessageID = (%q, %v), want %q", resolved, err, fullID)
	}
	if err := c.ClaimBusMessage(ctx, resolved, "loser", 0); !errors.Is(err, store.ErrAlreadyClaimed) {
		t.Fatalf("expected ErrAlreadyClaimed on HTTP 202 {claimed:0}, got %v", err)
	}
	if err := c.ClaimBusMessage(ctx, resolved, "winner", 0); err != nil {
		t.Fatalf("ClaimBusMessage winner failed: %v", err)
	}

	// M2: PushMemory marshals 1-element array with top_type/repo/narrative.
	if err := c.PushMemory(ctx, store.Entry{
		ID: "mem-1", Project: "ops-kit", Kind: "decision", Title: "Wire Title", Summary: "Wire narrative", Body: "Body", CreatedAt: "2026-12-01T00:00:00Z", ContentHash: "abc",
	}); err != nil {
		t.Fatalf("PushMemory failed: %v", err)
	}

	// M3: SearchFleetMemory passes repo= and decodes Repo + Narrative.
	hits, err := c.SearchFleetMemory(ctx, "Wire", "ops-kit", 5)
	if err != nil || len(hits) != 1 || hits[0].Repo != "ops-kit" || hits[0].Narrative != "Wire narrative text" {
		t.Fatalf("SearchFleetMemory unexpected: %+v err=%v", hits, err)
	}

	// S5: Non-JSON 502 captures truncated non-secret snippet.
	if _, err := c.ListRooms(ctx, "", false); err == nil || !strings.Contains(err.Error(), "502 Bad Gateway") {
		t.Fatalf("expected non-JSON 502 snippet in error, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCockpitAdminTokenCacheRefreshAndUnlockDuringResolve(t *testing.T) {
	ctx := context.Background()
	var adminCalls atomic.Int32
	slowEntered := make(chan struct{})
	slowRelease := make(chan struct{})

	reg := secrets.NewRegistry(nil, nil, secrets.NewKeychainResolver(func(_ context.Context, svc, acct string) ([]byte, error) {
		switch svc + "/" + acct {
		case "opskit/slow-read":
			close(slowEntered)
			<-slowRelease
			return []byte("read-tok"), nil
		case "opskit/admin":
			n := adminCalls.Add(1)
			if n == 1 {
				return []byte("admin-v1"), nil
			}
			return []byte("admin-v2"), nil
		default:
			return nil, errors.New("not found")
		}
	}))

	c := cockpit.NewClient(cockpit.Config{
		APIURL:         "http://127.0.0.1:8090",
		ReadTokenRef:   "keychain:opskit/slow-read",
		AdminTokenRef:  "keychain:opskit/admin",
		SecretRegistry: reg,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString(`{"rooms":[]}`)
			return rec.Result(), nil
		})},
		TestMode: true,
	})

	// Cache AdminToken and verify RefreshAdminToken updates it.
	tok1, err := c.AdminToken(ctx)
	if err != nil || tok1 != "admin-v1" {
		t.Fatalf("AdminToken 1 = (%q, %v), want admin-v1", tok1, err)
	}
	tok2, err := c.AdminToken(ctx)
	if err != nil || tok2 != "admin-v1" || adminCalls.Load() != 1 {
		t.Fatalf("expected cached AdminToken call=1, got (%q, %v, calls=%d)", tok2, err, adminCalls.Load())
	}
	tok3, err := c.RefreshAdminToken(ctx)
	if err != nil || tok3 != "admin-v2" || adminCalls.Load() != 2 {
		t.Fatalf("RefreshAdminToken = (%q, %v, calls=%d), want admin-v2", tok3, err, adminCalls.Load())
	}

	// Prove c.mu is released during c.reg.Resolve so concurrent AdminToken never deadlocks behind slow ListRooms.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = c.ListRooms(ctx, "", false)
	}()

	// The timer only catches a ListRooms that never reaches the resolver.
	select {
	case <-slowEntered:
	case <-time.After(hangGuard):
		close(slowRelease)
		t.Fatal("ListRooms hung: it never reached the resolver")
	}

	// The slow resolver is not released before AdminToken answers, so an AdminToken blocked behind it never answers:
	// the timer only catches that hang.
	doneAdmin := make(chan error, 1)
	go func() {
		_, err := c.AdminToken(ctx)
		doneAdmin <- err
	}()
	select {
	case err := <-doneAdmin:
		if err != nil {
			t.Fatalf("concurrent AdminToken failed: %v", err)
		}
	case <-time.After(hangGuard):
		close(slowRelease)
		t.Fatal("concurrent AdminToken hung while the slow resolver ran (c.mu was held across Resolve)")
	}
	close(slowRelease)
	wg.Wait()
}

func TestRedeliverLocalOutboxErrorHonestyAndEarlyAbort(t *testing.T) {
	ctx := context.Background()

	t.Run("skips poisoned 400 and delivers healthy row returning joined error", func(t *testing.T) {
		msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer msgStore.Close()

		_, _ = msgStore.Send(ctx, store.Message{ID: "poison-1", ToProject: "ops-kit", Subject: "bad", CreatedAt: "2026-01-01T00:00:00Z"})
		_, _ = msgStore.Send(ctx, store.Message{ID: "good-2", ToProject: "ops-kit", Subject: "ok", CreatedAt: "2026-01-01T00:01:00Z"})

		var attempted []string
		c := cockpit.NewClient(cockpit.Config{
			APIURL:    "http://127.0.0.1:8090",
			IngestURL: "http://127.0.0.1:8091",
			MachineID: "test-machine",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var envs []cockpitapi.BusEnvelope
				_ = json.NewDecoder(req.Body).Decode(&envs)
				attempted = append(attempted, envs[0].ID)
				rec := httptest.NewRecorder()
				if envs[0].ID == "poison-1" {
					rec.WriteHeader(http.StatusBadRequest)
					_, _ = rec.WriteString(`{"error":"invalid envelope"}`)
				} else {
					rec.WriteHeader(http.StatusAccepted)
					_, _ = rec.WriteString(`{"accepted":1}`)
				}
				return rec.Result(), nil
			})},
			EnvLookup: func(k string) (string, bool) {
				if k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
					return "ingest-tok", true
				}
				return "", false
			},
			TestMode: true,
		})

		res, rerr := c.RedeliverLocalOutbox(ctx, msgStore, 2*time.Second)
		// A permanent refusal is the row's terminal state, not an error of the batch.
		if res.Synced != 1 || rerr != nil {
			t.Fatalf("RedeliverLocalOutbox = (%+v, %v), want (1 synced, nil)", res, rerr)
		}
		if len(res.Refused) != 1 || res.Refused[0].ID != "poison-1" || res.Refused[0].Status != http.StatusBadRequest || !strings.Contains(res.Refused[0].Reason, "invalid envelope") {
			t.Fatalf("refused = %+v, want poison-1 with status 400 and the server's reason", res.Refused)
		}
		if left, _ := msgStore.UnsyncedOutbox(ctx, 10); len(left) != 0 {
			t.Fatalf("unsynced outbox after refusal = %+v, want none: the refused row left the queue", left)
		}
		if len(attempted) != 2 || attempted[0] != "poison-1" || attempted[1] != "good-2" {
			t.Fatalf("expected both rows attempted after poisoned 400, got %v", attempted)
		}
	})

	for _, tc := range []struct {
		name   string
		status int
		txErr  error
	}{
		{"abort_on_503", http.StatusServiceUnavailable, nil},
		{"abort_on_401", http.StatusUnauthorized, nil},
		{"abort_on_403", http.StatusForbidden, nil},
		{"abort_on_transport", 0, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer msgStore.Close()

			_, _ = msgStore.Send(ctx, store.Message{ID: "item-1", ToProject: "ops-kit", Subject: "1", CreatedAt: "2026-01-01T00:00:00Z"})
			_, _ = msgStore.Send(ctx, store.Message{ID: "item-2", ToProject: "ops-kit", Subject: "2", CreatedAt: "2026-01-01T00:01:00Z"})
			_, _ = msgStore.Send(ctx, store.Message{ID: "item-3", ToProject: "ops-kit", Subject: "3", CreatedAt: "2026-01-01T00:02:00Z"})

			var attempted []string
			c := cockpit.NewClient(cockpit.Config{
				APIURL:    "http://127.0.0.1:8090",
				IngestURL: "http://127.0.0.1:8091",
				MachineID: "test-machine",
				HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					var envs []cockpitapi.BusEnvelope
					_ = json.NewDecoder(req.Body).Decode(&envs)
					attempted = append(attempted, envs[0].ID)
					if envs[0].ID == "item-1" {
						rec := httptest.NewRecorder()
						rec.WriteHeader(http.StatusAccepted)
						_, _ = rec.WriteString(`{"accepted":1}`)
						return rec.Result(), nil
					}
					if tc.txErr != nil {
						return nil, tc.txErr
					}
					rec := httptest.NewRecorder()
					rec.WriteHeader(tc.status)
					_, _ = rec.WriteString(`{"error":"boom"}`)
					return rec.Result(), nil
				})},
				EnvLookup: func(k string) (string, bool) {
					if k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
						return "ingest-tok", true
					}
					return "", false
				},
				TestMode: true,
			})

			res, rerr := c.RedeliverLocalOutbox(ctx, msgStore, 2*time.Second)
			if res.Synced != 1 || rerr == nil || len(res.Refused) != 0 {
				t.Fatalf("%s: RedeliverLocalOutbox = (%+v, %v), want (1 synced, non-nil, nothing refused)", tc.name, res, rerr)
			}
			if len(attempted) != 2 || attempted[0] != "item-1" || attempted[1] != "item-2" {
				t.Fatalf("%s: expected early abort before item-3, attempted=%v", tc.name, attempted)
			}
		})
	}

	t.Run("abort_on_canceled_context", func(t *testing.T) {
		msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer msgStore.Close()
		_, _ = msgStore.Send(ctx, store.Message{ID: "ctx-1", ToProject: "ops-kit", Subject: "1"})

		cctx, cancel := context.WithCancel(ctx)
		cancel()

		var calls int
		c := cockpit.NewClient(cockpit.Config{
			APIURL:    "http://127.0.0.1:8090",
			IngestURL: "http://127.0.0.1:8091",
			MachineID: "test-machine",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				return rec.Result(), nil
			})},
			EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_INGEST_TOKEN" },
			TestMode:  true,
		})
		res, rerr := c.RedeliverLocalOutbox(cctx, msgStore, 2*time.Second)
		if res.Synced != 0 || !errors.Is(rerr, context.Canceled) || calls != 0 {
			t.Fatalf("expected (0, context.Canceled, 0 calls), got (%+v, %v, %d)", res, rerr, calls)
		}
	})

	t.Run("surfaces_mark_synced_error", func(t *testing.T) {
		msgStore, err := store.OpenMessageStore(filepath.Join(t.TempDir(), "messages.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = msgStore.Send(ctx, store.Message{ID: "mark-1", ToProject: "ops-kit", Subject: "1"})

		c := cockpit.NewClient(cockpit.Config{
			APIURL:    "http://127.0.0.1:8090",
			IngestURL: "http://127.0.0.1:8091",
			MachineID: "test-machine",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				// Close store right before MarkSynced runs to trigger a genuine MarkSynced failure.
				_ = msgStore.Close()
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusAccepted)
				_, _ = rec.WriteString(`{"accepted":1}`)
				return rec.Result(), nil
			})},
			EnvLookup: func(k string) (string, bool) { return "tok", k == "OPSKIT_COCKPIT_INGEST_TOKEN" },
			TestMode:  true,
		})

		res, rerr := c.RedeliverLocalOutbox(ctx, msgStore, 2*time.Second)
		if res.Synced != 0 || rerr == nil || !strings.Contains(rerr.Error(), "mark outbox mark-1 synced") {
			t.Fatalf("expected MarkSynced error surfaced with synced=0, got (%+v, %v)", res, rerr)
		}
	})
}

func TestCockpit401And403TierDiagnosticsAndEquipErrorsZeroLeak(t *testing.T) {
	ctx := context.Background()
	const secretVal = "super_secret_bearer_token_987654321"

	// 1. 401 on read tier where refresh via EquipSecrets fails -> *APIError intact + tier + refresh error in Hint + zero secret leak.
	var resolveCalls atomic.Int32
	reg := secrets.NewRegistry(nil, nil, secrets.NewKeychainResolver(func(_ context.Context, _, _ string) ([]byte, error) {
		if resolveCalls.Add(1) == 1 {
			return []byte(secretVal), nil
		}
		return nil, errors.New("vault locked while refreshing " + secretVal)
	}))
	cRead := cockpit.NewClient(cockpit.Config{
		APIURL: "http://127.0.0.1:8090",
		EquipSecrets: map[string]string{
			"OPSKIT_COCKPIT_READ_TOKEN": "keychain:opskit/read",
		},
		SecretRegistry: reg,
		EnvLookup:      func(string) (string, bool) { return "", false },
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusUnauthorized)
			_, _ = rec.WriteString(`{"error":"bad token ` + secretVal + `"}`)
			return rec.Result(), nil
		})},
		TestMode: true,
	})
	_, err := cRead.ListRooms(ctx, "", false)
	var apiErr *cockpit.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected *APIError(401), got %v", err)
	}
	if !strings.Contains(apiErr.Hint, "expected read bearer token") {
		t.Fatalf("expected read tier diagnostic in Hint, got %q", apiErr.Hint)
	}
	if !strings.Contains(apiErr.Hint, "token refresh failed") || !strings.Contains(apiErr.Hint, "vault locked") {
		t.Fatalf("expected preserved refresh/EquipSecrets error in Hint, got %q", apiErr.Hint)
	}
	if strings.Contains(err.Error(), secretVal) {
		t.Fatalf("401 diagnostic leaked secret value: %v", err)
	}

	// 2. 403 on ingest tier -> *APIError(403) includes expected ingest bearer token.
	cIngest := cockpit.NewClient(cockpit.Config{
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		EnvLookup: func(k string) (string, bool) { return secretVal, k == "OPSKIT_COCKPIT_INGEST_TOKEN" },
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusForbidden)
			_, _ = rec.WriteString(`{"error":"forbidden"}`)
			return rec.Result(), nil
		})},
		TestMode: true,
	})
	err = cIngest.SendBusMessages(ctx, []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "ops-kit", Subject: "hi"}})
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected *APIError(403), got %v", err)
	}
	if !strings.Contains(apiErr.Hint, "expected ingest bearer token") {
		t.Fatalf("expected ingest tier diagnostic in Hint, got %q", apiErr.Hint)
	}
	if strings.Contains(err.Error(), secretVal) {
		t.Fatalf("403 diagnostic leaked secret value: %v", err)
	}

	// 3. A 403 with the server's own hint is a refusal: no token hint.
	cHinted := cockpit.NewClient(cockpit.Config{
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		EnvLookup: func(k string) (string, bool) { return secretVal, k == "OPSKIT_COCKPIT_INGEST_TOKEN" },
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusForbidden)
			_, _ = rec.WriteString(`{"error":"this seat is muted","hint":"ask the owner to unmute it"}`)
			return rec.Result(), nil
		})},
		TestMode: true,
	})
	err = cHinted.SendBusMessages(ctx, []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "ops-kit", Subject: "hi"}})
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected *APIError(403), got %v", err)
	}
	if apiErr.Hint != "ask the owner to unmute it" {
		t.Fatalf("a 403 with a server hint has Hint %q, want only the server's hint", apiErr.Hint)
	}

	// 3. Initial EquipSecrets resolution failure wraps ErrNoToken and preserves cause.
	failReg := secrets.NewRegistry(nil, nil, secrets.NewKeychainResolver(func(_ context.Context, _, _ string) ([]byte, error) {
		return nil, errors.New("keychain entry missing")
	}))
	cFailEquip := cockpit.NewClient(cockpit.Config{
		IngestURL: "http://127.0.0.1:8091",
		MachineID: "test-machine",
		EquipSecrets: map[string]string{
			"OPSKIT_COCKPIT_INGEST_TOKEN": "keychain:opskit/ingest",
		},
		SecretRegistry: failReg,
		EnvLookup:      func(string) (string, bool) { return "", false },
		TestMode:       true,
	})
	err = cFailEquip.SendBusMessages(ctx, []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "ops-kit", Subject: "hi"}})
	if !errors.Is(err, cockpit.ErrNoToken) || !strings.Contains(err.Error(), "keychain entry missing") {
		t.Fatalf("expected ErrNoToken wrapping EquipSecrets failure cause, got %v", err)
	}
}
