package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDaemonLockExclusivityAndRelease(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "nested", "daemon.lock")

	if IsLockHeld(lockPath) {
		t.Fatalf("expected IsLockHeld=false before acquire")
	}

	lock1, err := AcquireDaemonLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireDaemonLock 1: %v", err)
	}
	t.Cleanup(func() { _ = lock1.Release() })

	if !IsLockHeld(lockPath) {
		t.Fatalf("expected IsLockHeld=true while lock1 held")
	}

	if _, err := AcquireDaemonLock(lockPath); !errors.Is(err, ErrDaemonAlreadyRunning) {
		t.Fatalf("second AcquireDaemonLock = %v, want ErrDaemonAlreadyRunning", err)
	}

	if err := lock1.Release(); err != nil {
		t.Fatalf("lock1.Release: %v", err)
	}
	// Idempotent release.
	if err := lock1.Release(); err != nil {
		t.Fatalf("lock1.Release second call: %v", err)
	}

	if IsLockHeld(lockPath) {
		t.Fatalf("expected IsLockHeld=false after release")
	}

	if runtime.GOOS != "windows" {
		if _, err := os.Stat(lockPath); err != nil {
			t.Fatalf("expected Unix lock file to remain on disk after Release: %v", err)
		}
	}

	lock2, err := AcquireDaemonLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireDaemonLock after Release: %v", err)
	}
	if err := lock2.Release(); err != nil {
		t.Fatalf("lock2.Release: %v", err)
	}
}

func TestDetectLegacyRelayLock(t *testing.T) {
	home := t.TempDir()
	active, pid, lockDir := DetectLegacyRelayLock(home)
	if active || pid != 0 {
		t.Fatalf("missing lock: got active=%v pid=%d, want false/0", active, pid)
	}

	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatalf("mkdir legacy lockDir: %v", err)
	}
	pidFile := filepath.Join(lockDir, "pid")

	// Live process (current test PID).
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write live pid: %v", err)
	}
	active, pid, _ = DetectLegacyRelayLock(home)
	if !active || pid != os.Getpid() {
		t.Fatalf("live legacy pid: got active=%v pid=%d, want true/%d", active, pid, os.Getpid())
	}

	// Dead/non-existent PID.
	if err := os.WriteFile(pidFile, []byte("99999999\n"), 0o600); err != nil {
		t.Fatalf("write dead pid: %v", err)
	}
	active, pid, _ = DetectLegacyRelayLock(home)
	if active || pid != 99999999 {
		t.Fatalf("dead legacy pid: got active=%v pid=%d, want false/99999999", active, pid)
	}
}

func TestSpoolLifecycleAndRecovery(t *testing.T) {
	spoolDir := filepath.Join(t.TempDir(), "daemon-spool")
	sp, err := NewSpool(spoolDir)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}

	// Path traversal / invalid IDs rejected.
	for _, badID := range []string{"", ".", "..", "../escape", "a/b", `a\b`, "bad:id"} {
		if err := sp.SaveRunning(badID, map[string]string{"turn_id": badID}); err == nil {
			t.Errorf("SaveRunning(%q) succeeded, want error", badID)
		}
	}

	// MachineID required for CommitPending.
	if err := sp.CommitPending(SpooledDone{TurnID: "turn-missing-machine"}); err == nil {
		t.Fatalf("CommitPending with empty MachineID succeeded, want error")
	}

	// Normal SaveRunning -> CommitPending -> ListPending -> MarkUploaded.
	if err := sp.SaveRunning("turn-1", map[string]any{
		"turn_id":    "turn-1",
		"machine_id": "m-test-1",
		"room":       "ops-room",
		"handle":     "mac-codex",
	}); err != nil {
		t.Fatalf("SaveRunning turn-1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "running", "turn-1.json")); err != nil {
		t.Fatalf("expected running/turn-1.json: %v", err)
	}

	done1 := SpooledDone{
		TurnID:    "turn-1",
		MachineID: "m-test-1",
		Room:      "ops-room",
		Handle:    "mac-codex",
		OK:        true,
		Said:      "completed",
	}
	if err := sp.CommitPending(done1); err != nil {
		t.Fatalf("CommitPending turn-1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "running", "turn-1.json")); !os.IsNotExist(err) {
		t.Fatalf("expected running/turn-1.json removed after CommitPending, err=%v", err)
	}

	// Orphaned running turn -> RecoverInterrupted.
	if err := sp.SaveRunning("turn-orphan", map[string]any{
		"turn_id":   "turn-orphan",
		"room":      "ops-room",
		"handle":    "mac-codex",
		"thread_id": "thr-42",
	}); err != nil {
		t.Fatalf("SaveRunning turn-orphan: %v", err)
	}

	recovered, err := sp.RecoverInterrupted("m-default")
	if err != nil {
		t.Fatalf("RecoverInterrupted: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("RecoverInterrupted count = %d, want 1", recovered)
	}

	pending, err := sp.ListPending()
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	if len(pending) != 2 {
		t.Fatalf("ListPending len = %d, want 2 (%+v)", len(pending), pending)
	}

	var foundOrphan bool
	for _, p := range pending {
		if p.TurnID == "turn-orphan" {
			foundOrphan = true
			if p.OK || p.Reason != "relay restarted during turn" || p.MachineID != "m-default" || p.ThreadID != "thr-42" {
				t.Fatalf("unexpected recovered record: %+v", p)
			}
		}
	}
	if !foundOrphan {
		t.Fatalf("recovered turn-orphan missing from ListPending")
	}

	// MarkUploaded removes turn-1.
	if err := sp.MarkUploaded("turn-1"); err != nil {
		t.Fatalf("MarkUploaded: %v", err)
	}

	// MoveDeadLetter moves turn-orphan out of pending and into deadletter.
	orphanRec := pending[0]
	if orphanRec.TurnID != "turn-orphan" {
		orphanRec = pending[1]
	}
	orphanRec.LastHTTP = 400
	orphanRec.LastError = "bad payload"
	if err := sp.MoveDeadLetter(orphanRec); err != nil {
		t.Fatalf("MoveDeadLetter: %v", err)
	}

	pendingAfter, err := sp.ListPending()
	if err != nil {
		t.Fatalf("ListPending after deadletter: %v", err)
	}
	if len(pendingAfter) != 0 {
		t.Fatalf("expected 0 pending after upload+deadletter, got %+v", pendingAfter)
	}

	dead, err := sp.ListDeadLetters()
	if err != nil {
		t.Fatalf("ListDeadLetters: %v", err)
	}
	if len(dead) != 1 || dead[0].TurnID != "turn-orphan" || dead[0].LastHTTP != 400 {
		t.Fatalf("unexpected deadletters: %+v", dead)
	}

	// Poison-pill defense: corrupt JSON in pending/ is quarantined to deadletter/*.corrupt without blocking healthy turns.
	if err := sp.CommitPending(SpooledDone{TurnID: "turn-healthy", MachineID: "mac-1", OK: true}); err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(spoolDir, "pending", "bad-poison.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	healthy, err := sp.ListPending()
	if err != nil {
		t.Fatalf("ListPending with poison pill returned error: %v", err)
	}
	if len(healthy) != 1 || healthy[0].TurnID != "turn-healthy" {
		t.Fatalf("expected turn-healthy returned alongside quarantined poison file, got %+v", healthy)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "deadletter", "bad-poison.json.corrupt")); err != nil {
		t.Fatalf("expected quarantined file in deadletter/bad-poison.json.corrupt: %v", err)
	}
}

func TestSpoolTurnIDBackwardCompatDecoding(t *testing.T) {
	spoolDir := filepath.Join(t.TempDir(), "daemon-spool")
	sp, err := NewSpool(spoolDir)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}

	// Numeric turn_id in running/ recovers cleanly.
	if err := sp.SaveRunning("1022", map[string]any{
		"turn_id":    1022,
		"machine_id": "m-1",
		"room":       "ops",
		"created_at": "2026-12-09T00:00:01Z",
	}); err != nil {
		t.Fatalf("SaveRunning numeric: %v", err)
	}
	// Legacy string turn_id in running/ recovers cleanly.
	if err := sp.SaveRunning("1023", map[string]any{
		"turn_id":    "1023",
		"machine_id": "m-1",
		"room":       "ops",
		"created_at": "2026-12-09T00:00:02Z",
	}); err != nil {
		t.Fatalf("SaveRunning string: %v", err)
	}
	recovered, err := sp.RecoverInterrupted("m-1")
	if err != nil {
		t.Fatalf("RecoverInterrupted: %v", err)
	}
	if recovered != 2 {
		t.Fatalf("RecoverInterrupted = %d, want 2", recovered)
	}

	// Write numeric pending JSON and legacy string deadletter JSON directly to verify UnmarshalJSON.
	if err := os.WriteFile(filepath.Join(spoolDir, "pending", "1024.json"), []byte(`{"turn_id":1024,"machine_id":"m-1","ok":true,"created_at":"2026-12-09T00:00:03Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "pending", "bad-type.json"), []byte(`{"turn_id":{"bad":1},"machine_id":"m-1","ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "deadletter", "1025.json"), []byte(`{"turn_id":"1025","machine_id":"m-1","ok":false,"last_http":400}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "deadletter", "1026.json"), []byte(`{"turn_id":1026,"machine_id":"m-1","ok":false,"last_http":400}`), 0o600); err != nil {
		t.Fatal(err)
	}

	pending, err := sp.ListPending()
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	if len(pending) != 3 || pending[0].TurnID != "1022" || pending[1].TurnID != "1023" || pending[2].TurnID != "1024" {
		t.Fatalf("unexpected pending records: %+v", pending)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "deadletter", "bad-type.json.corrupt")); err != nil {
		t.Fatalf("expected bad-type.json quarantined as corrupt: %v", err)
	}

	dead, err := sp.ListDeadLetters()
	if err != nil {
		t.Fatalf("ListDeadLetters: %v", err)
	}
	if len(dead) != 2 || dead[0].TurnID != "1025" || dead[1].TurnID != "1026" {
		t.Fatalf("unexpected deadletter records: %+v", dead)
	}
}

func TestRotatingLoggerDLPAndRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "daemon.log")

	logger, err := NewRotatingLogger(logPath, 120)
	if err != nil {
		t.Fatalf("NewRotatingLogger: %v", err)
	}
	defer func() { _ = logger.Close() }()

	fakeToken := "ghp_" + "ExampleToken1234567890"
	fakeURL := "https://user:supersecret@example.invalid/api"

	if err := logger.Printf("auth failed token=%s url=%s", fakeToken, fakeURL); err != nil {
		t.Fatalf("logger.Printf: %v", err)
	}

	firstRead, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read initial log: %v", err)
	}
	if strings.Contains(string(firstRead), fakeToken) || strings.Contains(string(firstRead), "supersecret") {
		t.Fatalf("logger leaked unredacted credential: %q", string(firstRead))
	}
	if !strings.Contains(string(firstRead), "[REDACTED_TOKEN]") || !strings.Contains(string(firstRead), "[REDACTED]@") {
		t.Fatalf("expected DLP markers in initial log output, got: %q", string(firstRead))
	}

	// Write more lines concurrently to trigger rotation beyond 120 bytes into .1.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := logger.Printf("line-%d: padding-payload-to-trigger-rotation-cleanly", idx); err != nil {
				t.Errorf("concurrent Printf %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close: %v", err)
	}

	cur, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read active log: %v", err)
	}
	bak, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("read rotated .1 log: %v", err)
	}
	if len(cur) == 0 || len(bak) == 0 {
		t.Fatalf("expected non-empty active (%d) and .1 (%d) log files", len(cur), len(bak))
	}
}

func TestStateWriteReadRemoveNoBackups(t *testing.T) {
	dataDir := t.TempDir()
	paths := StatePaths(dataDir)
	if filepath.Base(paths.Lock) != "daemon.lock" ||
		filepath.Base(paths.Token) != "daemon.token" ||
		filepath.Base(paths.State) != "daemon.json" ||
		filepath.Base(paths.Log) != "daemon.log" ||
		filepath.Base(paths.SpoolDir) != "daemon-spool" ||
		filepath.Base(paths.BriefingsLedger) != "briefings-ledger.json" {
		t.Fatalf("unexpected StatePaths: %+v", paths)
	}

	want := DaemonState{
		PID:       os.Getpid(),
		Port:      43123,
		StartedAt: "2026-12-02T00:00:00Z",
		MachineID: "mac-unit-test",
		BaseURL:   "http://127.0.0.1:43123",
	}
	tok, err := WriteTokenAndState(dataDir, want)
	if err != nil {
		t.Fatalf("WriteTokenAndState: %v", err)
	}
	if len(tok) < 40 {
		t.Fatalf("expected 32-byte base64url token, got len=%d", len(tok))
	}
	// Overwrite once to ensure no .bak-* files are created.
	if _, err := WriteTokenAndState(dataDir, want); err != nil {
		t.Fatalf("WriteTokenAndState overwrite: %v", err)
	}

	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak-") {
			t.Fatalf("unexpected backup file created: %s", e.Name())
		}
	}

	if runtime.GOOS != "windows" {
		for _, p := range []string{paths.Token, paths.State} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s perm = %o, want 0600", p, info.Mode().Perm())
			}
		}
	}

	gotState, err := ReadDaemonState(dataDir)
	if err != nil {
		t.Fatalf("ReadDaemonState: %v", err)
	}
	if gotState != want {
		t.Fatalf("ReadDaemonState = %+v, want %+v", gotState, want)
	}

	if err := RemoveDaemonState(dataDir); err != nil {
		t.Fatalf("RemoveDaemonState: %v", err)
	}
	if _, err := ReadDaemonState(dataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist after RemoveDaemonState, got %v", err)
	}
}

func TestWakeHubSecurityMiddleware(t *testing.T) {
	const token = "test-bearer-token-value"
	hub := NewWakeHub(token, "machine-1")
	h := hub.Handler("")

	cases := []struct {
		name    string
		host    string
		headers map[string]string
		want    int
	}{
		{
			name:    "dns rebinding evil.localhost",
			host:    "evil.localhost:8080",
			headers: map[string]string{"Authorization": "Bearer " + token},
			want:    http.StatusForbidden,
		},
		{
			name:    "dns rebinding example.com",
			host:    "example.com",
			headers: map[string]string{"Authorization": "Bearer " + token},
			want:    http.StatusForbidden,
		},
		{
			name:    "browser Origin header rejected",
			host:    "127.0.0.1:8080",
			headers: map[string]string{"Authorization": "Bearer " + token, "Origin": "https://evil.example"},
			want:    http.StatusForbidden,
		},
		{
			name:    "browser Referer header rejected",
			host:    "127.0.0.1:8080",
			headers: map[string]string{"Authorization": "Bearer " + token, "Referer": "https://evil.example/page"},
			want:    http.StatusForbidden,
		},
		{
			name:    "browser Sec-Fetch-Site header rejected",
			host:    "[::1]:8080",
			headers: map[string]string{"Authorization": "Bearer " + token, "Sec-Fetch-Site": "cross-site"},
			want:    http.StatusForbidden,
		},
		{
			name: "missing bearer rejected",
			host: "127.0.0.1:8080",
			want: http.StatusUnauthorized,
		},
		{
			name:    "invalid bearer rejected",
			host:    "127.0.0.1:8080",
			headers: map[string]string{"Authorization": "Bearer wrong-token"},
			want:    http.StatusUnauthorized,
		},
		{
			name:    "valid loopback and bearer allowed",
			host:    "127.0.0.1:8080",
			headers: map[string]string{"Authorization": "Bearer " + token},
			want:    http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/health", nil)
			req.Host = tc.host
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.want, rec.Body.String())
			}
			if acao := rec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
				t.Fatalf("unexpected CORS header Access-Control-Allow-Origin=%q", acao)
			}
		})
	}

	// Strict boundHostPort check.
	strictHandler := hub.Handler("127.0.0.1:54321")
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9999/v1/health", nil)
	req.Host = "127.0.0.1:9999"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	strictHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched port with boundHostPort: got %d, want 403", rec.Code)
	}
}

func TestWakeHubWaitJSONSSEAndWaitForLocalSeat(t *testing.T) {
	dataDir := t.TempDir()
	token, err := WriteTokenAndState(dataDir, DaemonState{
		PID:       os.Getpid(),
		Port:      8080,
		StartedAt: "2026-12-02T00:00:00Z",
		MachineID: "mac-node-1",
		BaseURL:   "http://127.0.0.1:8080",
	})
	if err != nil {
		t.Fatalf("WriteTokenAndState: %v", err)
	}

	hub := NewWakeHub(token, "mac-node-1")
	handler := hub.Handler("127.0.0.1:8080")

	// 1. Timeout when no wakeup occurs.
	reqTimeout := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/wait?seat=mac-codex&since=0&timeout=0.01", nil)
	reqTimeout.Header.Set("Authorization", "Bearer "+token)
	recTimeout := httptest.NewRecorder()
	handler.ServeHTTP(recTimeout, reqTimeout)
	if recTimeout.Code != http.StatusOK {
		t.Fatalf("timeout wait status = %d, want 200", recTimeout.Code)
	}
	var resTimeout WaitResult
	if err := json.Unmarshal(recTimeout.Body.Bytes(), &resTimeout); err != nil {
		t.Fatalf("decode timeout wait: %v", err)
	}
	if resTimeout.Woken || !resTimeout.TimedOut || resTimeout.Seat != "mac-codex" {
		t.Fatalf("unexpected timeout wait result: %+v", resTimeout)
	}

	// 2. NotifySeat triggers immediate JSON wait response.
	seq := hub.NotifySeat("mac-codex", "ops-room", "mention")
	if seq != 1 {
		t.Fatalf("NotifySeat seq = %d, want 1", seq)
	}
	reqWait := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/wait?seat=mac-codex&since=0&timeout=1", nil)
	reqWait.Header.Set("Authorization", "Bearer "+token)
	recWait := httptest.NewRecorder()
	handler.ServeHTTP(recWait, reqWait)
	if recWait.Code != http.StatusOK {
		t.Fatalf("wait status = %d, want 200", recWait.Code)
	}
	var resWait WaitResult
	if err := json.Unmarshal(recWait.Body.Bytes(), &resWait); err != nil {
		t.Fatalf("decode wait: %v", err)
	}
	if !resWait.Woken || resWait.TimedOut || resWait.Seq != 1 || resWait.Room != "ops-room" || resWait.Reason != "mention" {
		t.Fatalf("unexpected wait result: %+v", resWait)
	}

	// 3. SSE stream delivers id/event/data frame.
	reqSSE := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/wait?seat=mac-codex&since=1&timeout=1", nil)
	reqSSE.Header.Set("Authorization", "Bearer "+token)
	reqSSE.Header.Set("Accept", "text/event-stream")
	recSSE := httptest.NewRecorder()

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		handler.ServeHTTP(recSSE, reqSSE)
	}()
	time.Sleep(15 * time.Millisecond)
	hub.NotifySeat("mac-codex", "ops-room", "turn-complete")
	<-doneCh

	if recSSE.Code != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", recSSE.Code)
	}
	if ct := recSSE.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", ct)
	}
	var sseID, sseEvent, sseData string
	scanner := bufio.NewScanner(strings.NewReader(recSSE.Body.String()))
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "id: "):
			sseID = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			sseEvent = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			sseData = strings.TrimPrefix(line, "data: ")
		}
	}
	if sseID != "2" || sseEvent != "wake" || sseData == "" {
		t.Fatalf("unexpected SSE frame: body=%q", recSSE.Body.String())
	}
	var sseRes WaitResult
	if err := json.Unmarshal([]byte(sseData), &sseRes); err != nil {
		t.Fatalf("decode SSE data: %v", err)
	}
	if !sseRes.Woken || sseRes.Seq != 2 || sseRes.Reason != "turn-complete" {
		t.Fatalf("unexpected SSE payload: %+v", sseRes)
	}

	// 4. WaitForLocalSeat via custom RoundTripper (no TCP sockets).
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Result(), nil
	})

	go func() {
		time.Sleep(15 * time.Millisecond)
		hub.NotifySeat("mac-codex", "ops-room", "client-wake")
	}()
	localRes, err := WaitForLocalSeat(context.Background(), dataDir, "mac-codex", 2, time.Second, rt)
	if err != nil {
		t.Fatalf("WaitForLocalSeat: %v", err)
	}
	if !localRes.Woken || localRes.Seq != 3 || localRes.Reason != "client-wake" {
		t.Fatalf("unexpected WaitForLocalSeat result: %+v", localRes)
	}

	// 5. WaitForLocalSeat returns ErrDaemonNotRunning when daemon.json is missing.
	if _, err := WaitForLocalSeat(context.Background(), t.TempDir(), "mac-codex", 0, time.Second, rt); !errors.Is(err, ErrDaemonNotRunning) {
		t.Fatalf("missing daemon state: got %v, want ErrDaemonNotRunning", err)
	}
}
