package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/store"
)

type fakeRichAdapter struct {
	kind      string
	available bool
	wakeRich  func(ctx context.Context, payload harness.WakePayload) (harness.WakeResult, error)
}

func (f *fakeRichAdapter) Kind() string { return f.kind }
func (f *fakeRichAdapter) Available(ctx context.Context) bool {
	return f.available
}
func (f *fakeRichAdapter) Wake(ctx context.Context, payload harness.WakePayload) error {
	res, err := f.WakeRich(ctx, payload)
	if err != nil {
		return err
	}
	if !res.OK {
		return errors.New(res.Reason)
	}
	return nil
}
func (f *fakeRichAdapter) WakeRich(ctx context.Context, payload harness.WakePayload) (harness.WakeResult, error) {
	return f.wakeRich(ctx, payload)
}

type fakeNotifyAdapter struct {
	mu       sync.Mutex
	payloads []harness.WakePayload
}

func (n *fakeNotifyAdapter) Kind() string { return "notify" }
func (n *fakeNotifyAdapter) Available(context.Context) bool {
	return true
}
func (n *fakeNotifyAdapter) Wake(_ context.Context, p harness.WakePayload) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.payloads = append(n.payloads, p)
	return nil
}

func newTestCockpitClient(t *testing.T, rt http.RoundTripper, streamURL string, adminToken string, dataDir ...string) *cockpit.Client {
	t.Helper()
	cacheDir := ""
	if len(dataDir) > 0 {
		cacheDir = dataDir[0] // where the daemon caches the handshake; with it the client gates route families
	}
	env := map[string]string{
		"OPSKIT_COCKPIT_READ_TOKEN":   "read-tok-test",
		"OPSKIT_COCKPIT_INGEST_TOKEN": "ingest-tok-test",
	}
	if adminToken != "" {
		env["OPSKIT_COCKPIT_ADMIN_TOKEN"] = adminToken
	}
	return cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:18080",
		IngestURL: "http://127.0.0.1:18080",
		StreamURL: streamURL,
		MachineID: "mac-test-1",
		Label:     "Test Machine",
		DataDir:   cacheDir,
		TestMode:  true,
		EnvLookup: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
		HTTPClient: &http.Client{Transport: rt},
	})
}

func jsonResponse(status int, body any) *http.Response {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func TestCheckStatusReadOnlyNoLockOrClaim(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("CheckStatus must never perform HTTP requests, got %s %s", r.Method, r.URL.Path)
		return nil, errors.New("unexpected http call")
	})
	cp := newTestCockpitClient(t, rt, "http://127.0.0.1:18080", "admin-tok-test")

	// Empty dataDir: CheckStatus must not create daemon.lock or spool dirs.
	snap, err := CheckStatus(context.Background(), dataDir, homeDir, cp)
	if err != nil {
		t.Fatalf("CheckStatus empty: %v", err)
	}
	if snap.LockHeld || snap.DaemonState != nil || snap.PendingSpool != 0 || snap.DeadLetterSpool != 0 || snap.LegacyRelayActive {
		t.Fatalf("unexpected initial snapshot: %+v", snap)
	}
	if !snap.CockpitConfigured || !snap.StreamEnabled {
		t.Fatalf("expected CockpitConfigured and StreamEnabled true, got %+v", snap)
	}
	if _, err := os.Stat(StatePaths(dataDir).Lock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CheckStatus must not create daemon.lock, stat err=%v", err)
	}

	// Populate lock, state, spool counts, and active legacy relay lock.
	paths := StatePaths(dataDir)
	lock, err := AcquireDaemonLock(paths.Lock)
	if err != nil {
		t.Fatalf("AcquireDaemonLock: %v", err)
	}
	t.Cleanup(func() { _ = lock.Release() })

	if _, err := WriteTokenAndState(dataDir, DaemonState{
		PID:       os.Getpid(),
		Port:      44001,
		StartedAt: "2026-12-02T00:00:00Z",
		MachineID: "mac-test-1",
		BaseURL:   "http://127.0.0.1:44001",
	}); err != nil {
		t.Fatalf("WriteTokenAndState: %v", err)
	}

	sp, err := NewSpool(paths.SpoolDir)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	if err := sp.CommitPending(SpooledDone{TurnID: "t-pend", MachineID: "mac-test-1", OK: true}); err != nil {
		t.Fatalf("CommitPending: %v", err)
	}
	if err := sp.MoveDeadLetter(SpooledDone{TurnID: "t-dead", MachineID: "mac-test-1", LastHTTP: 400}); err != nil {
		t.Fatalf("MoveDeadLetter: %v", err)
	}

	_, _, legacyDir := DetectLegacyRelayLock(homeDir)
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("mkdir legacyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "pid"), []byte("123456789\n"), 0o600); err != nil {
		t.Fatalf("write dead legacy pid: %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "pid"), []byte(strings.TrimSpace(
		func() string { return jsonNumber(os.Getpid()) }(),
	)+"\n"), 0o600); err != nil {
		t.Fatalf("write live legacy pid: %v", err)
	}

	snap2, err := CheckStatus(context.Background(), dataDir, homeDir, cp)
	if err != nil {
		t.Fatalf("CheckStatus active: %v", err)
	}
	if !snap2.LockHeld || snap2.DaemonState == nil || snap2.DaemonState.Port != 44001 {
		t.Fatalf("expected held lock and state, got %+v", snap2)
	}
	if snap2.PendingSpool != 1 || snap2.DeadLetterSpool != 1 {
		t.Fatalf("expected spool counts 1/1, got %+v", snap2)
	}
	if !snap2.LegacyRelayActive || snap2.LegacyRelayPID != os.Getpid() {
		t.Fatalf("expected legacy relay active with pid=%d, got %+v", os.Getpid(), snap2)
	}
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestDaemonStartupLockAndLegacyRelayGuards(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("relay/claim must NOT be called when startup guard fails: %s %s", r.Method, r.URL.Path)
		return nil, errors.New("unexpected http")
	})
	cp := newTestCockpitClient(t, rt, "", "")

	// 1. Daemon lock held -> ErrDaemonAlreadyRunning on Run(ctx, true).
	dataDir1 := t.TempDir()
	homeDir1 := t.TempDir()
	heldLock, err := AcquireDaemonLock(StatePaths(dataDir1).Lock)
	if err != nil {
		t.Fatalf("AcquireDaemonLock: %v", err)
	}
	t.Cleanup(func() { _ = heldLock.Release() })

	d1, err := New(Options{
		DataDir:        dataDir1,
		HomeDir:        homeDir1,
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New d1: %v", err)
	}
	if err := d1.Run(context.Background(), true); !errors.Is(err, ErrDaemonAlreadyRunning) {
		t.Fatalf("Run with held lock = %v, want ErrDaemonAlreadyRunning", err)
	}

	// 2. Active legacy rooms-relay.sh lock -> refused before lock or relay/claim.
	dataDir2 := t.TempDir()
	homeDir2 := t.TempDir()
	_, _, legacyDir := DetectLegacyRelayLock(homeDir2)
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("mkdir legacyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "pid"), []byte(jsonNumber(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy pid: %v", err)
	}
	d2, err := New(Options{
		DataDir:        dataDir2,
		HomeDir:        homeDir2,
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New d2: %v", err)
	}
	if err := d2.Run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "rooms-relay.sh") {
		t.Fatalf("Run with active legacy lock = %v, want rooms-relay.sh error", err)
	}
}

func TestBuildClaimPayloadValidation(t *testing.T) {
	validRepo := t.TempDir()
	fileNotDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(fileNotDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	dBad, err := New(Options{
		DataDir:        t.TempDir(),
		HomeDir:        t.TempDir(),
		MachineID:      "bad machine id!",
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New dBad: %v", err)
	}
	if _, err := dBad.buildClaimPayload(); err == nil {
		t.Fatalf("expected invalid machine_id error")
	}

	dGood, err := New(Options{
		DataDir:   t.TempDir(),
		HomeDir:   t.TempDir(),
		MachineID: "mac.studio_01:host+dev~1",
		Label:     "Studio",
		Repos: map[string]string{
			"ops-kit":      validRepo,
			"missing-repo": filepath.Join(t.TempDir(), "does-not-exist"),
			"file-repo":    fileNotDir,
			"../escape":    validRepo,
			"-badflag":     validRepo,
		},
		Runtimes: []string{"codex"},
		Adapters: map[string]harness.WakeAdapter{
			"t3": &fakeRichAdapter{kind: "t3", available: true},
		},
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New dGood: %v", err)
	}
	payload, err := dGood.buildClaimPayload()
	if err != nil {
		t.Fatalf("buildClaimPayload: %v", err)
	}
	reposList := payload.Repos
	if len(reposList) != 1 || reposList[0] != "ops-kit" {
		t.Fatalf("unexpected filtered repos: %+v", reposList)
	}
	rts := payload.Runtimes
	if len(rts) != 2 || rts[0] != "codex" || rts[1] != "t3" {
		t.Fatalf("unexpected runtimes: %+v", rts)
	}
}

func TestDaemonRunOnceFullCycle(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	validRepo := t.TempDir()

	fixedNow := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	memStore, err := store.OpenMemoryStore(filepath.Join(dataDir, "memory.db"))
	if err != nil {
		t.Fatalf("OpenMemoryStore: %v", err)
	}
	t.Cleanup(func() { _ = memStore.Close() })

	msgStore, err := store.OpenMessageStore(filepath.Join(dataDir, "messages.db"))
	if err != nil {
		t.Fatalf("OpenMessageStore: %v", err)
	}
	t.Cleanup(func() { _ = msgStore.Close() })

	// Seed 1 unsynced memory entry and 1 checkpoint (must NEVER be purged).
	unsyncedEntry, err := memStore.WriteEntry(ctx, store.Entry{
		ID:      "mem-unsynced-1",
		Project: "ops-kit",
		Title:   "Daemon retry note",
		Body:    "Spool recovers interrupted turns cleanly.",
	})
	if err != nil {
		t.Fatalf("WriteEntry: %v", err)
	}
	if _, err := memStore.SaveCheckpoint(ctx, store.Checkpoint{
		ID:        "cp-keep-1",
		Project:   "ops-kit",
		Summary:   "checkpoint preserved",
		CreatedAt: fixedNow.Add(-60 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}

	// Seed Bus v2 rows: 1 unsynced outbox, 1 old synced terminal (>30d), 1 old unsynced terminal, 1 recent synced terminal.
	oldTime := fixedNow.Add(-35 * 24 * time.Hour).Format(time.RFC3339)
	recentTime := fixedNow.Add(-2 * 24 * time.Hour).Format(time.RFC3339)

	if _, err := msgStore.Send(ctx, store.Message{
		ID:        "bus-outbox-1",
		ToProject: "ops-kit",
		Subject:   "local unsynced",
		CreatedAt: recentTime,
	}); err != nil {
		t.Fatalf("Send outbox: %v", err)
	}
	if _, err := msgStore.Send(ctx, store.Message{
		ID:          "bus-old-synced",
		ToProject:   "ops-kit",
		Subject:     "old synced done",
		Status:      "done",
		CreatedAt:   oldTime,
		CompletedAt: oldTime,
		SyncedAt:    oldTime,
	}); err != nil {
		t.Fatalf("Send old synced: %v", err)
	}
	if _, err := msgStore.Send(ctx, store.Message{
		ID:          "bus-old-unsynced",
		ToProject:   "ops-kit",
		Subject:     "old unsynced done",
		Status:      "done",
		CreatedAt:   oldTime,
		CompletedAt: oldTime,
	}); err != nil {
		t.Fatalf("Send old unsynced: %v", err)
	}
	if _, err := msgStore.Send(ctx, store.Message{
		ID:          "bus-recent-synced",
		ToProject:   "ops-kit",
		Subject:     "recent synced done",
		Status:      "done",
		CreatedAt:   recentTime,
		CompletedAt: recentTime,
		SyncedAt:    recentTime,
	}); err != nil {
		t.Fatalf("Send recent synced: %v", err)
	}

	// Pre-seed orphaned running turn in spool so RecoverInterrupted picks it up.
	paths := StatePaths(dataDir)
	preSpool, err := NewSpool(paths.SpoolDir)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	if err := preSpool.SaveRunning("1000", map[string]any{
		"turn_id": "1000",
		"room":    "ops-room",
		"handle":  "mac-t3",
	}); err != nil {
		t.Fatalf("SaveRunning orphan: %v", err)
	}

	var (
		mu              sync.Mutex
		doneAttempts    = make(map[int64]int)
		donePayloads    = make(map[int64][]cockpitapi.RelayDonePayload)
		pushedMemoryIDs []string
		nodePushes      []cockpitapi.NodePushRequest
		busOutboxSent   []string
		closedRoomCalls int
		getRoomCalls    int
	)

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/rooms/relay/claim":
			var reqBody map[string]any
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				t.Fatalf("decode relay/claim: %v", err)
			}
			reposRaw, _ := reqBody["repos"].([]any)
			if len(reposRaw) != 1 || reposRaw[0] != "ops-kit" {
				t.Fatalf("unexpected relay/claim repos: %+v", reqBody["repos"])
			}
			return jsonResponse(http.StatusOK, map[string]any{
				"turns": []cockpitapi.RelayTurn{
					{
						TurnID:      1001,
						Room:        "ops-room",
						Handle:      "mac-t3",
						Repo:        "ops-kit",
						Runtime:     "t3",
						WakeAddress: "thr-existing",
						Prompt:      "inspect build status",
					},
					{
						TurnID:   1002,
						Room:     "ops-room",
						Handle:   "mac-poll",
						Runtime:  "t3",
						WakeKind: "poll",
						Prompt:   "invalid poll turn",
					},
					{
						TurnID:  1003,
						Room:    "ops-room",
						Handle:  "mac-lane",
						Runtime: "t3",
						Lane:    "review",
						Prompt:  "missing wake_address",
					},
					{
						TurnID:   1004,
						Room:     "ops-room",
						Handle:   "mac-codex",
						Runtime:  "codex",
						WakeKind: "wait",
						Prompt:   "local seat turn",
					},
				},
			}), nil

		case r.Method == http.MethodPost && r.URL.Path == "/v1/rooms/relay/done":
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read relay/done: %v", err)
			}
			var p cockpitapi.RelayDonePayload
			if err := json.Unmarshal(rawBody, &p); err != nil {
				t.Fatalf("decode relay/done (%s): %v", string(rawBody), err)
			}
			doneAttempts[p.TurnID]++
			donePayloads[p.TurnID] = append(donePayloads[p.TurnID], p)
			attempt := doneAttempts[p.TurnID]

			switch p.TurnID {
			case 1000:
				if attempt == 1 {
					return jsonResponse(http.StatusServiceUnavailable, map[string]string{"error": "temporary 503"}), nil
				}
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			case 1001:
				if attempt == 1 {
					return jsonResponse(http.StatusUnauthorized, map[string]string{"error": "expired token"}), nil
				}
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			case 1002:
				return jsonResponse(http.StatusBadRequest, map[string]string{"error": "permanent 400"}), nil
			default:
				return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
			}

		case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/messages":
			var envs []cockpitapi.BusEnvelope
			if err := json.NewDecoder(r.Body).Decode(&envs); err != nil {
				t.Fatalf("decode bus/messages: %v", err)
			}
			for _, env := range envs {
				if env.ID == "bus-old-unsynced" {
					// Return poisoned per-item 400 so RedeliverLocalOutbox skips it and still delivers bus-outbox-1.
					return jsonResponse(http.StatusBadRequest, map[string]string{"error": "skip unsynced old row"}), nil
				}
				busOutboxSent = append(busOutboxSent, env.ID)
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil

		case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/complete":
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil

		case r.Method == http.MethodPost && r.URL.Path == "/v1/memory":
			var entries []map[string]any
			if err := json.NewDecoder(r.Body).Decode(&entries); err != nil {
				t.Fatalf("decode memory push: %v", err)
			}
			for _, e := range entries {
				id, _ := e["id"].(string)
				pushedMemoryIDs = append(pushedMemoryIDs, id)
			}
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil

		case r.Method == http.MethodGet && r.URL.Path == "/v1/rooms" && r.URL.RawQuery == "status=closed":
			closedRoomCalls++
			return jsonResponse(http.StatusOK, map[string]any{
				"rooms": []cockpitapi.RoomSummary{
					{ID: "room-closed-1", Name: "Release Sync", Status: "closed"},
				},
			}), nil

		case r.Method == http.MethodGet && r.URL.Path == "/v1/rooms/room-closed-1":
			getRoomCalls++
			return jsonResponse(http.StatusOK, cockpitapi.RoomDetailResponse{
				Room: cockpitapi.RoomSummary{ID: "room-closed-1", Name: "Release Sync"},
				Brief: &cockpitapi.RoomBrief{
					Summary: "Agreed on v2 daemon rollout steps.",
				},
				Members: []cockpitapi.SeatInfo{
					{Handle: "mac-t3", Repo: "ops-kit"},
				},
			}), nil

		case r.Method == http.MethodGet && r.URL.Path == "/v1/fleet/index":
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "not implemented"}), nil

		case r.Method == http.MethodGet && r.URL.Path == cockpitapi.RouteMeta:
			return jsonResponse(http.StatusOK, cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, Mode: cockpitapi.MetaModeFleet}), nil

		case r.Method == http.MethodPost && r.URL.Path == cockpitapi.RouteFleetNodes:
			var push cockpitapi.NodePushRequest
			if err := json.NewDecoder(r.Body).Decode(&push); err != nil {
				t.Errorf("decode node push: %v", err)
			}
			nodePushes = append(nodePushes, push)
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil

		default:
			t.Fatalf("unexpected HTTP request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
			return nil, errors.New("unexpected")
		}
	})

	cp := newTestCockpitClient(t, rt, "", "")

	var gotT3Payloads []harness.WakePayload
	var adapterMu sync.Mutex
	t3Adapter := &fakeRichAdapter{
		kind:      "t3",
		available: true,
		wakeRich: func(_ context.Context, p harness.WakePayload) (harness.WakeResult, error) {
			adapterMu.Lock()
			gotT3Payloads = append(gotT3Payloads, p)
			adapterMu.Unlock()
			return harness.WakeResult{
				OK:       true,
				Status:   "completed",
				ThreadID: "thr-existing",
				Said:     "build green",
			}, nil
		},
	}

	notifyAdapter := &fakeNotifyAdapter{}
	wakeHub := NewWakeHub("", "mac-test-1")

	d, err := New(Options{
		DataDir:            dataDir,
		HomeDir:            homeDir,
		MachineID:          "mac-test-1",
		Label:              "Test Machine",
		Cockpit:            cp,
		Memory:             memStore,
		Messages:           msgStore,
		Repos:              map[string]string{"ops-kit": validRepo, "dead": "/nonexistent-dir-check"},
		Adapters:           map[string]harness.WakeAdapter{"t3": t3Adapter},
		Notify:             notifyAdapter,
		WakeHub:            wakeHub,
		SkipWakeHTTPListen: true,
		Now:                func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := d.Run(ctx, true); err != nil {
		t.Fatalf("Run(once=true): %v", err)
	}

	// Verify the start-up node inventory push and its handshake cache.
	mu.Lock()
	if len(nodePushes) != 1 || nodePushes[0].Label != "Test-Machine" || nodePushes[0].Inventory.MachineID != "mac-test-1" {
		t.Errorf("node pushes = %+v, want one push labelled Test-Machine for mac-test-1", nodePushes)
	}
	mu.Unlock()
	if hs := cockpit.ReadMetaCache(dataDir, "http://127.0.0.1:18080"); hs.Status != cockpit.HandshakeCompatible {
		t.Errorf("handshake cache status = %q, want compatible", hs.Status)
	}
	if _, ok := cockpit.ReadPushState(dataDir, "http://127.0.0.1:18080"); !ok {
		t.Errorf("expected an acknowledged node push recorded in %s", cockpit.PushStateFilename)
	}

	// Verify T3 RichWakeAdapter invocation.
	if len(gotT3Payloads) != 1 {
		t.Fatalf("t3 WakeRich calls = %d, want 1", len(gotT3Payloads))
	}
	if gotT3Payloads[0].WorkingDir != validRepo || gotT3Payloads[0].ThreadID != "thr-existing" || gotT3Payloads[0].Message != "inspect build status" {
		t.Fatalf("unexpected t3 WakePayload: %+v", gotT3Payloads[0])
	}

	// Verify WakeHub notified for local seat and Tier-2 notify fired.
	seq, room, reason, _ := wakeHub.snapshotSeat("mac-codex")
	if seq != 1 || room != "ops-room" || reason != "turn" {
		t.Fatalf("unexpected wakeHub seat state: seq=%d room=%q reason=%q", seq, room, reason)
	}
	if len(notifyAdapter.payloads) != 1 || notifyAdapter.payloads[0].Message != "local seat turn" {
		t.Fatalf("unexpected Tier-2 notify payloads: %+v", notifyAdapter.payloads)
	}

	// Verify spool states: 0 pending, 1 deadletter (1002).
	pendingAfter, err := preSpool.ListPending()
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	if len(pendingAfter) != 0 {
		t.Fatalf("expected 0 pending turns after final drain, got %+v", pendingAfter)
	}
	deadAfter, err := preSpool.ListDeadLetters()
	if err != nil {
		t.Fatalf("ListDeadLetters: %v", err)
	}
	if len(deadAfter) != 1 || deadAfter[0].TurnID != "1002" || deadAfter[0].LastHTTP != 400 || deadAfter[0].Attempts < 1 {
		t.Fatalf("unexpected deadletter entries: %+v", deadAfter)
	}

	// Verify 503 retry succeeded on 1000 and 401 refresh succeeded on 1001.
	mu.Lock()
	if doneAttempts[1000] != 2 {
		t.Errorf("turn 1000 doneAttempts = %d, want 2 (503 then 200)", doneAttempts[1000])
	}
	if doneAttempts[1001] != 2 {
		t.Errorf("turn 1001 doneAttempts = %d, want 2 (401 refresh then 200)", doneAttempts[1001])
	}
	if len(donePayloads[1003]) == 0 || donePayloads[1003][0].OK {
		t.Errorf("expected turn 1003 rejected with OK=false, got %+v", donePayloads[1003])
	}
	if len(pushedMemoryIDs) != 1 || pushedMemoryIDs[0] != unsyncedEntry.ID {
		t.Errorf("pushedMemoryIDs = %v, want [%s]", pushedMemoryIDs, unsyncedEntry.ID)
	}
	if len(busOutboxSent) != 1 || busOutboxSent[0] != "bus-outbox-1" {
		t.Errorf("busOutboxSent = %v, want [bus-outbox-1]", busOutboxSent)
	}
	mu.Unlock()

	// Verify memory entry synced_at updated and briefing written with synced_at stamped.
	unsyncedRem, err := memStore.UnsyncedEntries(ctx, 20)
	if err != nil {
		t.Fatalf("UnsyncedEntries after janitor: %v", err)
	}
	if len(unsyncedRem) != 0 {
		t.Fatalf("expected 0 unsynced memory entries, got %+v", unsyncedRem)
	}
	briefEntry, err := memStore.GetEntry(ctx, "room-briefing-room-closed-1")
	if err != nil {
		t.Fatalf("GetEntry room briefing: %v", err)
	}
	if briefEntry.Kind != "briefing" || briefEntry.Project != "ops-kit" || briefEntry.SyncedAt == "" {
		t.Fatalf("unexpected room briefing entry: %+v", briefEntry)
	}

	// Verify PurgeExpired removed only bus-old-synced, keeping others and checkpoint.
	if _, err := msgStore.Get(ctx, "bus-old-synced"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected bus-old-synced purged, got err=%v", err)
	}
	for _, keepID := range []string{"bus-old-unsynced", "bus-recent-synced", "bus-outbox-1"} {
		if _, err := msgStore.Get(ctx, keepID); err != nil {
			t.Fatalf("expected bus row %s preserved, got err=%v", keepID, err)
		}
	}
	cpKeep, err := memStore.LatestCheckpoint(ctx, "ops-kit", "")
	if err != nil || cpKeep == nil || cpKeep.ID != "cp-keep-1" {
		t.Fatalf("expected checkpoint preserved, got cp=%+v err=%v", cpKeep, err)
	}

	// Second BriefingSweeper after interval reset must NOT re-fetch room-closed-1 due to ledger.
	d.lastBriefingSweep = time.Time{}
	d.sweepClosedRoomBriefings(ctx)
	mu.Lock()
	if closedRoomCalls != 2 || getRoomCalls != 1 {
		t.Fatalf("expected closedRoomCalls=2 and getRoomCalls=1 (deduped via ledger), got %d/%d", closedRoomCalls, getRoomCalls)
	}
	mu.Unlock()
}

func TestDaemon422ClockSkewDiagnostic(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/rooms/relay/claim" {
			return jsonResponse(http.StatusUnprocessableEntity, map[string]string{
				"error": "timestamp skew exceeds tolerance",
			}), nil
		}
		return jsonResponse(http.StatusOK, map[string]any{}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "")

	d, err := New(Options{
		DataDir:        dataDir,
		HomeDir:        homeDir,
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = d.Run(context.Background(), true)
	if err == nil {
		t.Fatalf("expected 422 error from Run(once=true)")
	}
	var apiErr *cockpit.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 422 {
		t.Fatalf("expected *cockpit.APIError(422), got %v", err)
	}

	logBytes, readErr := os.ReadFile(StatePaths(dataDir).Log)
	if readErr != nil {
		t.Fatalf("read daemon.log: %v", readErr)
	}
	if !strings.Contains(string(logBytes), "CLOCK SKEW") {
		t.Fatalf("expected CLOCK SKEW diagnostic in daemon.log, got %q", string(logBytes))
	}
}

// TestDaemonPerSeatSerialization proves two properties without relying on how the
// scheduler interleaves four turns:
//
//   - distinct seats run concurrently: the turn that starts first is held open
//     until a turn of another seat has started, so the overlap is forced whenever
//     the code allows it, and the test fails (by that wait's timeout) only if
//     distinct seats are wrongly serialised;
//   - two turns on the same seat never overlap: while the held turn is open, a
//     second turn of its seat is given a window to start. The code makes it wait
//     for the seat lock; if it did not, it would start inside the window and be
//     counted as an overlap.
func TestDaemonPerSeatSerialization(t *testing.T) {
	const (
		overlapWait = hangGuard              // how long a held turn waits for another seat's turn to start
		sameSeatWin = 250 * time.Millisecond // how long the held turn leaves a same-seat turn to (wrongly) start
	)
	var (
		mu                 sync.Mutex
		activeBySeat       = make(map[string]int)
		maxBySeat          = make(map[string]int)
		totalActive        int
		maxTotalConcurrent int
		completedCount     int
		heldSeat           string
		haveHeld           bool
		otherSeatStarted   = make(chan struct{})
		sameSeatStarted    = make(chan struct{})
		otherOnce          sync.Once
		sameOnce           sync.Once
		overlapNeverCame   bool
	)

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/rooms/relay/claim":
			return jsonResponse(http.StatusOK, map[string]any{
				"turns": []cockpitapi.RelayTurn{
					{TurnID: 2001, Handle: "seat-alpha", Runtime: "t3", WakeAddress: "t-a1", Prompt: "1"},
					{TurnID: 2002, Handle: "seat-alpha", Runtime: "t3", WakeAddress: "t-a2", Prompt: "2"},
					{TurnID: 2003, Handle: "seat-beta", Runtime: "t3", WakeAddress: "t-b1", Prompt: "3"},
					{TurnID: 2004, Handle: "seat-beta", Runtime: "t3", WakeAddress: "t-b2", Prompt: "4"},
				},
			}), nil
		case "/v1/rooms/relay/done":
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		default:
			return jsonResponse(http.StatusOK, map[string]any{}), nil
		}
	})
	cp := newTestCockpitClient(t, rt, "", "")

	adapter := &fakeRichAdapter{
		kind:      "t3",
		available: true,
		wakeRich: func(_ context.Context, p harness.WakePayload) (harness.WakeResult, error) {
			mu.Lock()
			activeBySeat[p.SeatID]++
			if activeBySeat[p.SeatID] > maxBySeat[p.SeatID] {
				maxBySeat[p.SeatID] = activeBySeat[p.SeatID]
			}
			totalActive++
			if totalActive > maxTotalConcurrent {
				maxTotalConcurrent = totalActive
			}
			held := false
			switch {
			case !haveHeld:
				haveHeld, heldSeat, held = true, p.SeatID, true
			case p.SeatID != heldSeat:
				otherOnce.Do(func() { close(otherSeatStarted) })
			default:
				sameOnce.Do(func() { close(sameSeatStarted) })
			}
			mu.Unlock()

			if held {
				select {
				case <-otherSeatStarted:
				case <-time.After(overlapWait):
					mu.Lock()
					overlapNeverCame = true
					mu.Unlock()
				}
				select {
				case <-sameSeatStarted:
				case <-time.After(sameSeatWin):
				}
			}

			mu.Lock()
			activeBySeat[p.SeatID]--
			totalActive--
			completedCount++
			mu.Unlock()

			return harness.WakeResult{OK: true, Status: "completed"}, nil
		},
	}

	d, err := New(Options{
		DataDir:          t.TempDir(),
		HomeDir:          t.TempDir(),
		MachineID:        "mac-test-1",
		Cockpit:          cp,
		MaxParallelTurns: 4,
		Adapters:         map[string]harness.WakeAdapter{"t3": adapter},
		DisableWakeHub:   true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Run(context.Background(), true); err != nil {
		t.Fatalf("Run: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if overlapNeverCame {
		t.Fatalf("hung: a turn of a distinct seat never started while the held turn waited %v for it: distinct seats are serialised", overlapWait)
	}
	if completedCount != 4 {
		t.Fatalf("completedCount = %d, want 4", completedCount)
	}
	if maxBySeat["seat-alpha"] != 1 || maxBySeat["seat-beta"] != 1 {
		t.Fatalf("per-seat concurrency violated: maxBySeat=%+v", maxBySeat)
	}
	if maxTotalConcurrent < 2 {
		t.Fatalf("expected distinct seats to run concurrently, maxTotalConcurrent=%d", maxTotalConcurrent)
	}
}

func TestStreamLoop401And404DegradeGracefully(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusNotFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var calls atomic.Int32
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				if r.URL.Path != "/v1/fleet-events/stream" {
					t.Fatalf("unexpected path %s", r.URL.Path)
				}
				return jsonResponse(code, map[string]string{"error": "nope"}), nil
			})
			cp := newTestCockpitClient(t, rt, "http://127.0.0.1:18080", "")
			dataDir := t.TempDir()
			logger, err := NewRotatingLogger(StatePaths(dataDir).Log, 0)
			if err != nil {
				t.Fatalf("NewRotatingLogger: %v", err)
			}
			defer func() { _ = logger.Close() }()

			d, err := New(Options{
				DataDir:        dataDir,
				HomeDir:        t.TempDir(),
				MachineID:      "mac-test-1",
				Cockpit:        cp,
				DisableWakeHub: true,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			d.logger = logger

			done := make(chan struct{})
			go func() {
				defer close(done)
				d.runStreamLoop(context.Background())
			}()

			select {
			case <-done:
			case <-time.After(hangGuard):
				t.Fatalf("runStreamLoop hung: it did not stop after HTTP %d", code)
			}
			if calls.Load() != 1 {
				t.Fatalf("expected exactly 1 SSE request before disabling, got %d", calls.Load())
			}
		})
	}
}

func TestStreamLoopSSETriggersWakeChAndLastEventID(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		mu           sync.Mutex
		connCount    int
		lastHeaderID string
	)

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		connCount++
		n := connCount
		if n == 2 {
			lastHeaderID = r.Header.Get("Last-Event-ID")
		}
		mu.Unlock()

		if r.URL.Path != "/v1/fleet-events/stream" {
			t.Fatalf("unexpected SSE path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer ingest-tok-test" {
			t.Fatalf("missing Authorization header")
		}

		pr, pw := io.Pipe()
		go func() {
			defer func() { _ = pw.Close() }()
			if n == 1 {
				_, _ = io.WriteString(pw, "id: evt-1\nevent: relay\ndata: {}\n\n")
				return
			}
			_, _ = io.WriteString(pw, "id: evt-2\nevent: ping\ndata: ok\n\n")
			<-ctx.Done()
		}()

		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       pr,
		}, nil
	})

	cp := newTestCockpitClient(t, rt, "http://127.0.0.1:18080/v1/fleet-events/stream", "admin-tok")
	d, err := New(Options{
		DataDir:        t.TempDir(),
		HomeDir:        t.TempDir(),
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		d.runStreamLoop(ctx)
	}()

	select {
	case <-d.wakeCh:
	case <-time.After(hangGuard):
		t.Fatalf("the stream loop hung: a relay event on the stream never woke the daemon")
	}

	// Wait briefly for reconnect to send Last-Event-ID.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		gotHeader := lastHeaderID
		count := connCount
		mu.Unlock()
		if count >= 2 {
			if gotHeader != "evt-1" {
				t.Fatalf("reconnect Last-Event-ID = %q, want evt-1", gotHeader)
			}
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Ping event must NOT trigger wakeCh.
	select {
	case <-d.wakeCh:
		t.Fatalf("unexpected wake signal from ping SSE event")
	default:
	}

	cancel()
	select {
	case <-loopDone:
	case <-time.After(hangGuard):
		t.Fatalf("runStreamLoop hung: it did not return after its context was canceled")
	}
}

func TestDaemonContinuousLoopStreamWakeAndGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dataDir := t.TempDir()
	homeDir := t.TempDir()

	var claimCount atomic.Int32
	var doneCount atomic.Int32
	secondClaimSeen := make(chan struct{})
	var closeSecondOnce sync.Once

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/fleet-events/stream":
			pr, pw := io.Pipe()
			go func() {
				defer func() { _ = pw.Close() }()
				// Wait briefly so initial tick finishes, then emit an SSE wake event.
				time.Sleep(40 * time.Millisecond)
				_, _ = io.WriteString(pw, "id: s-1\nevent: relay\ndata: {}\n\n")
				<-ctx.Done()
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       pr,
			}, nil

		case r.Method == http.MethodPost && r.URL.Path == "/v1/rooms/relay/claim":
			n := claimCount.Add(1)
			if n == 2 {
				closeSecondOnce.Do(func() { close(secondClaimSeen) })
				return jsonResponse(http.StatusOK, map[string]any{
					"turns": []cockpitapi.RelayTurn{
						{TurnID: 3001, Handle: "seat-1", Runtime: "t3", WakeAddress: "thr-1", Prompt: "run"},
					},
				}), nil
			}
			return jsonResponse(http.StatusOK, map[string]any{"turns": []cockpitapi.RelayTurn{}}), nil

		case r.Method == http.MethodPost && r.URL.Path == "/v1/rooms/relay/done":
			doneCount.Add(1)
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil

		default:
			return jsonResponse(http.StatusOK, map[string]any{}), nil
		}
	})

	cp := newTestCockpitClient(t, rt, "http://127.0.0.1:18080", "admin-tok")
	adapter := &fakeRichAdapter{
		kind:      "t3",
		available: true,
		wakeRich: func(_ context.Context, _ harness.WakePayload) (harness.WakeResult, error) {
			time.Sleep(40 * time.Millisecond)
			return harness.WakeResult{OK: true, Status: "completed"}, nil
		},
	}

	// The poll interval is five times the hang guard (the longest New allows), so
	// inside the guard only the SSE wake can cause the second claim.
	d, err := New(Options{
		DataDir:        dataDir,
		HomeDir:        homeDir,
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		PollSeconds:    int(5 * hangGuard / time.Second),
		Adapters:       map[string]harness.WakeAdapter{"t3": adapter},
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- d.Run(ctx, false)
	}()

	select {
	case <-secondClaimSeen:
	case <-time.After(hangGuard):
		t.Fatalf("the stream wake hung: a relay event on the stream never led to a second relay/claim")
	}

	// Cancel right after second claim; graceful shutdown must drain turn + upload done + release lock.
	time.Sleep(15 * time.Millisecond)
	cancel()

	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("Run(once=false) returned err=%v, want nil on clean shutdown", err)
		}
	case <-time.After(hangGuard):
		t.Fatalf("Run(once=false) hung: it did not return after its context was canceled")
	}

	if doneCount.Load() < 1 {
		t.Fatalf("expected at least 1 relay/done upload on graceful drain, got %d", doneCount.Load())
	}
	if IsLockHeld(StatePaths(dataDir).Lock) {
		t.Fatalf("expected daemon.lock released after Run exit")
	}
}

func TestDaemonRuntimeAdvertisingAndUnregisteredAdapterFailure(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	homeDir := filepath.Join(tmp, "home")
	_ = os.MkdirAll(homeDir, 0o700)

	var claimRuntimes []string
	var donePayloads []map[string]any
	var mu sync.Mutex

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == http.MethodPost && req.URL.Path == "/v1/rooms/relay/claim":
			var body struct {
				Runtimes []string `json:"runtimes"`
			}
			_ = json.NewDecoder(req.Body).Decode(&body)
			mu.Lock()
			claimRuntimes = append([]string(nil), body.Runtimes...)
			mu.Unlock()
			return jsonResponse(http.StatusOK, map[string]any{
				"turns": []cockpitapi.RelayTurn{
					{TurnID: 4001, Room: "ops", Handle: "seat-x", Runtime: "grok", WakeKind: "direct", Prompt: "hello"},
				},
			}), nil
		case req.Method == http.MethodPost && req.URL.Path == "/v1/rooms/relay/done":
			var rec map[string]any
			_ = json.NewDecoder(req.Body).Decode(&rec)
			mu.Lock()
			donePayloads = append(donePayloads, rec)
			mu.Unlock()
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		default:
			return jsonResponse(http.StatusOK, map[string]any{}), nil
		}
	})

	cp := newTestCockpitClient(t, rt, "", "")
	d, err := New(Options{
		DataDir:   dataDir,
		HomeDir:   homeDir,
		MachineID: "mac-test-1",
		Cockpit:   cp,
		Adapters: map[string]harness.WakeAdapter{
			"t3":     &fakeRichAdapter{kind: "t3", available: true},
			"hermes": &fakeRichAdapter{kind: "hermes", available: false},
		},
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Run(ctx, true); err != nil {
		t.Fatalf("Run(once): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(claimRuntimes) != 1 || claimRuntimes[0] != "t3" {
		t.Fatalf("expected only available runtime ['t3'] advertised, got %v", claimRuntimes)
	}
	if len(donePayloads) != 1 {
		t.Fatalf("expected 1 done payload, got %d", len(donePayloads))
	}
	if okVal, _ := donePayloads[0]["ok"].(bool); okVal {
		t.Fatalf("expected unhandled runtime turn ok=false, got %+v", donePayloads[0])
	}
	reason, _ := donePayloads[0]["reason"].(string)
	if !strings.Contains(reason, "no wake adapter registered") {
		t.Fatalf("expected clear unregistered-adapter reason, got %q", reason)
	}
}

func TestDaemonMalformedProfileWarning(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	homeDir := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	for _, dir := range []string{homeDir, cfgDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, map[string]any{"turns": []any{}}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "")
	d, err := New(Options{
		DataDir:        dataDir,
		HomeDir:        homeDir,
		ConfigDir:      cfgDir,
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Run(ctx, true); err != nil {
		t.Fatalf("Run(once): %v", err)
	}

	logBytes, err := os.ReadFile(StatePaths(dataDir).Log)
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	logStr := string(logBytes)
	if !strings.Contains(logStr, "profile.yaml") || !strings.Contains(logStr, "parse") {
		t.Fatalf("expected malformed profile.yaml parse warning in daemon.log, got:\n%s", logStr)
	}
}

func TestDaemonJanitorThrottlingAndBackoff(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	mem, err := store.OpenMemoryStore(filepath.Join(tmp, "mem.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	bus, err := store.OpenMessageStore(filepath.Join(tmp, "msg.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()

	if _, err := mem.WriteEntry(ctx, store.Entry{Title: "Pending push", Body: "body"}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	memCalls := 0
	failPush := true
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost && req.URL.Path == "/v1/memory" {
			mu.Lock()
			memCalls++
			shouldFail := failPush
			mu.Unlock()
			if shouldFail {
				return jsonResponse(http.StatusServiceUnavailable, map[string]any{"error": "down"}), nil
			}
			return jsonResponse(http.StatusAccepted, map[string]any{"accepted": 1, "deduped": 0}), nil
		}
		return jsonResponse(http.StatusOK, map[string]any{}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "")

	cur := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	d, err := New(Options{
		DataDir:             dataDir,
		MachineID:           "mac-test-1",
		Cockpit:             cp,
		Memory:              mem,
		Messages:            bus,
		JanitorSyncInterval: 15 * time.Second,
		PurgeInterval:       15 * time.Minute,
		Now:                 func() time.Time { return cur },
	})
	if err != nil {
		t.Fatal(err)
	}

	// First tick runs immediately and backs off to +30s (2 * 15s) after 503.
	d.runJanitor(ctx)
	cur = cur.Add(15 * time.Second)
	d.runJanitor(ctx) // must be skipped due to 30s backoff!
	mu.Lock()
	callsAt15s := memCalls
	mu.Unlock()
	if callsAt15s != 1 {
		t.Fatalf("expected 1 push attempt while in 30s backoff at +15s, got %d", callsAt15s)
	}

	// Recover at +30s; backoff clears and resumes normal 15s interval.
	mu.Lock()
	failPush = false
	mu.Unlock()
	cur = cur.Add(15 * time.Second) // total +30s
	d.runJanitor(ctx)
	mu.Lock()
	callsAt30s := memCalls
	mu.Unlock()
	if callsAt30s != 2 {
		t.Fatalf("expected retry at +30s backoff expiry, got %d calls", callsAt30s)
	}

	// Throttled again at +35s (<15s after success).
	if _, err := mem.WriteEntry(ctx, store.Entry{Title: "Second pending push", Body: "body"}); err != nil {
		t.Fatal(err)
	}
	cur = cur.Add(5 * time.Second)
	d.runJanitor(ctx)
	mu.Lock()
	callsAt35s := memCalls
	mu.Unlock()
	if callsAt35s != 2 {
		t.Fatalf("expected normal 15s throttle after recovery, got %d calls at +35s", callsAt35s)
	}

	cur = cur.Add(10 * time.Second) // +15s since success
	d.runJanitor(ctx)
	mu.Lock()
	callsAt45s := memCalls
	mu.Unlock()
	if callsAt45s != 3 {
		t.Fatalf("expected push at +45s after 15s interval, got %d", callsAt45s)
	}
}

func TestDaemonJanitorRefreshesFleetIndexCache(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet && req.URL.Path == "/v1/fleet/index" {
			return jsonResponse(http.StatusOK, map[string]any{
				"version": 1,
				"machines": []map[string]any{
					{"name": "gpu-host", "status": "active", "last_telemetry": "just now"},
				},
			}), nil
		}
		return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "")

	d, err := New(Options{
		DataDir:               dataDir,
		MachineID:             "workstation-1",
		Cockpit:               cp,
		BriefingSweepInterval: 5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	d.runJanitor(ctx)

	cachePath := filepath.Join(dataDir, "fleet-index.json")
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("expected fleet-index.json written at %s: %v", cachePath, err)
	}
	if !strings.Contains(string(raw), "gpu-host") {
		t.Fatalf("unexpected fleet-index.json content: %s", string(raw))
	}
}

func TestDaemonJanitorOutboxPartialProgressLoggingAndBackoff(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	msgStore, err := store.OpenMessageStore(filepath.Join(tmp, "msg.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = msgStore.Close() }()

	_, _ = msgStore.Send(ctx, store.Message{ID: "out-ok-1", ToProject: "ops-kit", Subject: "ok", CreatedAt: "2026-01-01T00:00:00Z"})
	_, _ = msgStore.Send(ctx, store.Message{ID: "out-fail-2", ToProject: "ops-kit", Subject: "fail", CreatedAt: "2026-01-01T00:01:00Z"})

	var postCalls atomic.Int32
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost && req.URL.Path == "/v1/bus/messages" {
			postCalls.Add(1)
			var envs []cockpitapi.BusEnvelope
			_ = json.NewDecoder(req.Body).Decode(&envs)
			if len(envs) > 0 && envs[0].ID == "out-ok-1" {
				return jsonResponse(http.StatusAccepted, map[string]any{"accepted": 1}), nil
			}
			return jsonResponse(http.StatusServiceUnavailable, map[string]any{"error": "temporary outage"}), nil
		}
		return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
	})
	cp := newTestCockpitClient(t, rt, "", "")

	logger, err := NewRotatingLogger(StatePaths(dataDir).Log, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	cur := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	d, err := New(Options{
		DataDir:             dataDir,
		MachineID:           "mac-test-1",
		Cockpit:             cp,
		Messages:            msgStore,
		JanitorSyncInterval: 15 * time.Second,
		PurgeInterval:       15 * time.Minute,
		Now:                 func() time.Time { return cur },
	})
	if err != nil {
		t.Fatal(err)
	}
	d.logger = logger

	d.runJanitor(ctx)

	logBytes, err := os.ReadFile(StatePaths(dataDir).Log)
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	logStr := string(logBytes)
	if !strings.Contains(logStr, "redelivered 1 local bus outbox message(s)") {
		t.Fatalf("expected partial progress log even when err != nil, got:\n%s", logStr)
	}
	if !strings.Contains(logStr, "warn: bus outbox delivery stopped") {
		t.Fatalf("expected redeliver warning log on partial failure, got:\n%s", logStr)
	}

	// Backoff must skip retry at +15s (< 30s backoff).
	callsAfterFirst := postCalls.Load()
	cur = cur.Add(15 * time.Second)
	d.runJanitor(ctx)
	if postCalls.Load() != callsAfterFirst {
		t.Fatalf("expected backoff to suppress retry at +15s, calls before=%d after=%d", callsAfterFirst, postCalls.Load())
	}
}

func TestRelayDoneWireTurnIDIntegerAndValidation(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	homeDir := filepath.Join(tmp, "home")
	_ = os.MkdirAll(homeDir, 0o700)

	sp, err := NewSpool(StatePaths(dataDir).SpoolDir)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}

	// Pre-seed a legacy string-encoded pending file (as written by v0.1.0-rc1) AND a pending file with an invalid turn_id.
	legacyPending := filepath.Join(StatePaths(dataDir).SpoolDir, "pending", "1021.json")
	if err := os.WriteFile(legacyPending, []byte("{\n  \"turn_id\": \"1021\",\n  \"machine_id\": \"mac-test-1\",\n  \"ok\": true\n}\n"), 0o600); err != nil {
		t.Fatalf("write legacy pending: %v", err)
	}
	invalidPending := filepath.Join(StatePaths(dataDir).SpoolDir, "pending", "0.json")
	if err := os.WriteFile(invalidPending, []byte("{\n  \"turn_id\": \"0\",\n  \"machine_id\": \"mac-test-1\",\n  \"ok\": true\n}\n"), 0o600); err != nil {
		t.Fatalf("write invalid pending: %v", err)
	}

	var (
		mu         sync.Mutex
		wireBodies []string
	)

	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == http.MethodPost && req.URL.Path == "/v1/rooms/relay/claim":
			return jsonResponse(http.StatusOK, map[string]any{
				"turns": []cockpitapi.RelayTurn{
					{TurnID: 1022, Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "hi"},
					{TurnID: 0, Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "skip zero"},
					{TurnID: -5, Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "skip negative"},
					{TurnID: "not-a-number", Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "skip non-numeric"},
					{TurnID: 1.5, Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "skip fractional"},
					{TurnID: 9007199254740992, Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "skip > MAX_SAFE_INTEGER"},
					{TurnID: 9007199254740991, Room: "ops", Handle: "seat-1", Runtime: "codex", WakeKind: "local", Prompt: "max safe int"},
				},
			}), nil
		case req.Method == http.MethodPost && req.URL.Path == "/v1/rooms/relay/done":
			raw, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatalf("read relay/done body: %v", err)
			}
			mu.Lock()
			wireBodies = append(wireBodies, string(raw))
			mu.Unlock()
			return jsonResponse(http.StatusOK, map[string]any{"ok": true}), nil
		default:
			return jsonResponse(http.StatusOK, map[string]any{}), nil
		}
	})

	cp := newTestCockpitClient(t, rt, "", "")
	d, err := New(Options{
		DataDir:        dataDir,
		HomeDir:        homeDir,
		MachineID:      "mac-test-1",
		Cockpit:        cp,
		DisableWakeHub: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := d.Run(ctx, true); err != nil {
		t.Fatalf("Run(once): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(wireBodies) != 3 {
		t.Fatalf("expected 3 relay/done calls (1021, 1022, 9007199254740991), got %d: %v", len(wireBodies), wireBodies)
	}
	joined := strings.Join(wireBodies, "\n")
	for _, want := range []string{`"turn_id":1021`, `"turn_id":1022`, `"turn_id":9007199254740991`} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected wire JSON body to contain %s, got:\n%s", want, joined)
		}
	}
	for _, forbidden := range []string{`"turn_id":"1021"`, `"turn_id":"1022"`, `"turn_id":0`, `"turn_id":-5`, `"turn_id":9007199254740992`} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("wire JSON body must NOT contain %s, got:\n%s", forbidden, joined)
		}
	}

	// Verify invalid pending turn "0" was moved to deadletter locally rather than posted.
	dead, err := sp.ListDeadLetters()
	if err != nil {
		t.Fatalf("ListDeadLetters: %v", err)
	}
	if len(dead) != 1 || dead[0].TurnID != "0" {
		t.Fatalf("expected invalid pending turn 0 moved to deadletter, got %+v", dead)
	}
}

func TestParseRelayTurnIDValidation(t *testing.T) {
	validCases := []struct {
		in   any
		want int64
	}{
		{1, 1},
		{int64(1022), 1022},
		{float64(1022), 1022},
		{json.Number("1022"), 1022},
		{"1022", 1022},
		{" 1022 ", 1022},
		{int64(cockpitapi.MaxRelayTurnID), cockpitapi.MaxRelayTurnID},
		{float64(cockpitapi.MaxRelayTurnID), cockpitapi.MaxRelayTurnID},
		{"9007199254740991", cockpitapi.MaxRelayTurnID},
	}
	for _, tc := range validCases {
		got, err := parseRelayTurnID(tc.in)
		if err != nil {
			t.Fatalf("parseRelayTurnID(%#v) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseRelayTurnID(%#v) = %d, want %d", tc.in, got, tc.want)
		}
	}

	invalidCases := []any{
		nil,
		"",
		"   ",
		"0",
		"-1",
		"+1022",
		"1022.0",
		"abc",
		"turn-1",
		"9007199254740992",
		0,
		-1,
		int64(0),
		int64(-42),
		cockpitapi.MaxRelayTurnID + 1,
		uint64(cockpitapi.MaxRelayTurnID + 1),
		float64(0),
		float64(-1),
		float64(1.5),
		float64(9007199254740992),
		json.Number("0"),
		json.Number("1.5"),
		json.Number("9007199254740992"),
		true,
	}
	for _, in := range invalidCases {
		if got, err := parseRelayTurnID(in); err == nil {
			t.Fatalf("parseRelayTurnID(%#v) = %d, want error", in, got)
		}
	}
}

// The daemon refuses a poll interval longer than its report may name (approvals.MaxReportPollSeconds): with one,
// a healthy daemon would read "has not reached the Cockpit" for part of every interval. The longest allowed one is
// accepted.
func TestNewRefusesAPollLongerThanTheReportAllows(t *testing.T) {
	bound := approvals.MaxReportPollSeconds
	if _, err := New(Options{DataDir: t.TempDir(), HomeDir: t.TempDir(), MachineID: "m-1", DisableWakeHub: true, UpdateCheckDisabled: true,
		PollSeconds: bound + 1}); err == nil || !strings.Contains(err.Error(), "300 seconds") {
		t.Fatalf("a poll of %d s: %v, want a refusal naming the bound", bound+1, err)
	}
	d, err := New(Options{DataDir: t.TempDir(), HomeDir: t.TempDir(), MachineID: "m-1", DisableWakeHub: true, UpdateCheckDisabled: true,
		PollSeconds: bound})
	if err != nil {
		t.Fatalf("a poll of %d s: %v", bound, err)
	}
	if d.pollSeconds != bound {
		t.Fatalf("the daemon polls every %d s, want %d", d.pollSeconds, bound)
	}
}
