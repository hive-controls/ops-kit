package cockpit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

func TestPushStateRoundTripAndCorruption(t *testing.T) {
	dir := t.TempDir()
	const url = "http://127.0.0.1:18080"
	if _, ok := cockpit.ReadPushState(dir, url); ok {
		t.Fatal("missing file reported present")
	}
	at := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	if err := cockpit.WritePushState(dir, cockpit.PushState{ServerURL: url, Digest: "abc123", AcknowledgedAt: at}); err != nil {
		t.Fatal(err)
	}
	st, ok := cockpit.ReadPushState(dir, url)
	if !ok || st.Digest != "abc123" || !st.AcknowledgedAt.Equal(at) {
		t.Fatalf("round trip = %+v ok=%v", st, ok)
	}
	if _, ok := cockpit.ReadPushState(dir, "http://127.0.0.1:19999"); ok {
		t.Fatal("an acknowledgement from another server counted")
	}
	for _, junk := range []string{"{", "", `{"version":1,"server_url":"` + url + `","digest":"","acknowledged_at":"2026-12-14T09:30:00Z"}`} {
		if err := os.WriteFile(filepath.Join(dir, cockpit.PushStateFilename), []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := cockpit.ReadPushState(dir, url); ok {
			t.Fatalf("corrupt push state %q treated as present", junk)
		}
	}
}

func TestStateFilesAreAtomic0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	meta := cockpitapi.Meta{ContractVersion: "1.1", Mode: "fleet"}
	for i := 0; i < 3; i++ {
		if err := cockpit.WriteMetaCache(dir, "http://127.0.0.1:1", &meta, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := cockpit.WritePushState(dir, cockpit.PushState{ServerURL: "http://127.0.0.1:1", Digest: "d", AcknowledgedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	if len(names) != 2 || !names[cockpit.MetaCacheFilename] || !names[cockpit.PushStateFilename] {
		t.Fatalf("data dir holds %v, want exactly the two state files (no temp or backup leftovers)", names)
	}
	if runtime.GOOS != "windows" {
		for name := range names {
			info, _ := os.Stat(filepath.Join(dir, name))
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %v, want 0600", name, info.Mode().Perm())
			}
		}
	}
}

func TestStateFilesRejectSymlinkedTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on Windows")
	}
	dir := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(elsewhere, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, cockpit.PushStateFilename)); err != nil {
		t.Fatal(err)
	}
	if err := cockpit.WritePushState(dir, cockpit.PushState{ServerURL: "http://127.0.0.1:1", Digest: "d", AcknowledgedAt: time.Now()}); err == nil {
		t.Fatal("write through a symlink accepted")
	}
}

func TestPushNodeSendsMachineCredentialBodyAndHonoursDeadline(t *testing.T) {
	var gotAuth string
	var got cockpitapi.NodePushRequest
	hang := false
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang {
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		gotAuth = r.Header.Get("Authorization")
		if r.Method != http.MethodPost || r.URL.Path != cockpitapi.RouteFleetNodes {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	defer close(release)

	env := map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1", "OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}
	const pushTimeout = 150 * time.Millisecond
	rec := &deadlineTransport{base: http.DefaultTransport}
	c := metaClient(t, srv.URL, env, func(cfg *cockpit.Config) {
		cfg.NodePushTimeout = pushTimeout
		cfg.HTTPClient = &http.Client{Transport: rec}
	})
	req := cockpitapi.NodePushRequest{Label: "studio", Inventory: cockpitapi.NodeInventory{Version: 1, OS: "linux", Arch: "amd64", CollectedAt: "2026-12-14T09:00:00Z"}}
	if err := c.PushNode(context.Background(), req); err != nil {
		t.Fatalf("PushNode: %v", err)
	}
	if gotAuth != "Bearer machine-tok-1" || got.Label != "studio" || got.Inventory.OS != "linux" {
		t.Fatalf("auth=%q body=%+v", gotAuth, got)
	}

	// A hanging server: the push's own deadline ends the call. The test reads the
	// deadline the call carried and what ended it, not how long the machine took.
	hang = true
	before := time.Now()
	err := c.PushNode(context.Background(), req)
	sent := rec.sentCalls()
	if err == nil || len(sent) != 2 || !errors.Is(sent[1].ended, context.DeadlineExceeded) {
		t.Fatalf("hanging server: err=%v, calls %+v; want a second call ended by its deadline", err, sent)
	}
	wantDeadline(t, "PushNode", sent[1], before, pushTimeout)
	var apiErr *cockpit.APIError
	if errors.As(err, &apiErr) {
		t.Fatalf("a timeout must be a transport error, got %v", err)
	}
}

func TestMachineCredentialAvailable(t *testing.T) {
	c := metaClient(t, "http://127.0.0.1:1", map[string]string{"OPSKIT_COCKPIT_READ_TOKEN": "read-tok-1"}, nil)
	if c.MachineCredentialAvailable(context.Background()) {
		t.Fatal("a read credential must not count as a machine credential")
	}
	c = metaClient(t, "http://127.0.0.1:1", map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}, nil)
	if !c.MachineCredentialAvailable(context.Background()) {
		t.Fatal("machine credential not detected")
	}
}

func TestPushAttemptKeepsAcknowledgementAndUsesClosedOutcomes(t *testing.T) {
	dir := t.TempDir()
	const url = "http://127.0.0.1:18080"
	acked := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	attempt := acked.Add(time.Hour)

	// An attempt with nothing acknowledged yet is a valid file without an ack.
	if err := cockpit.WritePushAttempt(dir, url, cockpit.PushNotServed, attempt, cockpit.CredentialRefusal{}); err != nil {
		t.Fatal(err)
	}
	st, ok := cockpit.ReadPushState(dir, url)
	if !ok || st.Outcome != cockpit.PushNotServed || !st.LastAttemptAt.Equal(attempt) {
		t.Fatalf("attempt-only state = %+v ok=%v", st, ok)
	}
	if _, has := st.AckAge(attempt); has {
		t.Fatal("attempt-only state claims an acknowledgement")
	}

	if err := cockpit.WritePushState(dir, cockpit.PushState{ServerURL: url, Digest: "abc", AcknowledgedAt: acked}); err != nil {
		t.Fatal(err)
	}
	if err := cockpit.WritePushAttempt(dir, url, cockpit.PushRefusedAuth, attempt, cockpit.CredentialRefusal{}); err != nil {
		t.Fatal(err)
	}
	st, _ = cockpit.ReadPushState(dir, url)
	age, has := st.AckAge(attempt)
	if !has || st.Digest != "abc" || age != time.Hour || st.Outcome != cockpit.PushRefusedAuth || !st.LastAttemptAt.Equal(attempt) {
		t.Fatalf("attempt disturbed the acknowledgement: %+v age=%v has=%v", st, age, has)
	}

	// An attempt against another server does not inherit this server's acknowledgement.
	if err := cockpit.WritePushAttempt(dir, "http://127.0.0.1:19999", cockpit.PushUnreachable, attempt, cockpit.CredentialRefusal{}); err != nil {
		t.Fatal(err)
	}
	if other, _ := cockpit.ReadPushState(dir, "http://127.0.0.1:19999"); other.Digest != "" {
		t.Fatalf("acknowledgement leaked across servers: %+v", other)
	}

	// The outcome set is closed on write and on read.
	for _, bad := range []string{"", "acknowledged", "HTTP 500: secret body", "refused "} {
		if err := cockpit.WritePushAttempt(dir, url, bad, attempt, cockpit.CredentialRefusal{}); err == nil {
			t.Errorf("WritePushAttempt accepted outcome %q", bad)
		}
	}
	raw := `{"version":1,"server_url":"` + url + `","last_attempt_at":"2026-12-14T10:00:00Z","outcome":"HTTP 500 free text"}`
	if err := os.WriteFile(filepath.Join(dir, cockpit.PushStateFilename), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, ok := cockpit.ReadPushState(dir, url); !ok || st.Outcome != "" {
		t.Fatalf("unknown outcome not dropped: %+v ok=%v", st, ok)
	}
}

func TestAckAgeTreatsFutureAcknowledgementAsAbsent(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mk := func(at time.Time) cockpit.PushState { return cockpit.PushState{Digest: "d", AcknowledgedAt: at} }

	if age, ok := mk(now.Add(-10 * time.Minute)).AckAge(now); !ok || age != 10*time.Minute {
		t.Fatalf("past ack = %v %v", age, ok)
	}
	if age, ok := mk(now.Add(2 * time.Minute)).AckAge(now); !ok || age != 0 {
		t.Fatalf("a small forward skew must clamp to 0, got %v %v", age, ok)
	}
	if _, ok := mk(now.Add(cockpit.MaxAckFutureSkew + time.Minute)).AckAge(now); ok {
		t.Fatal("an acknowledgement far in the future must be absent")
	}
	if _, ok := (cockpit.PushState{}).AckAge(now); ok {
		t.Fatal("empty state has no acknowledgement")
	}
}

func TestStateFileReadIsCapped(t *testing.T) {
	dir := t.TempDir()
	const url = "http://127.0.0.1:18080"
	pad := strings.Repeat("x", 70<<10)
	big := `{"version":1,"server_url":"` + url + `","digest":"d","acknowledged_at":"2026-12-14T09:00:00Z","pad":"` + pad + `"}`
	if err := os.WriteFile(filepath.Join(dir, cockpit.PushStateFilename), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := cockpit.ReadPushState(dir, url); ok {
		t.Fatal("an oversized state file was read")
	}
	small := `{"version":1,"server_url":"` + url + `","digest":"d","acknowledged_at":"2026-12-14T09:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, cockpit.PushStateFilename), []byte(small), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := cockpit.ReadPushState(dir, url); !ok {
		t.Fatal("a normal state file was rejected")
	}
	if err := os.WriteFile(filepath.Join(dir, cockpit.MetaCacheFilename), []byte(strings.Repeat(" ", 70<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if hs := cockpit.ReadMetaCache(dir, url); hs.Status != cockpit.HandshakeUnknown {
		t.Fatalf("oversized meta cache = %s", hs.Status)
	}
}

func TestPushNodeAPIErrorCarriesRetryAfter(t *testing.T) {
	var header string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if header != "" {
			w.Header().Set("Retry-After", header)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := metaClient(t, srv.URL, map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}, nil)
	req := cockpitapi.NodePushRequest{Inventory: cockpitapi.NodeInventory{Version: 1, OS: "linux", Arch: "amd64"}}

	retryAfter := func() time.Duration {
		var apiErr *cockpit.APIError
		if err := c.PushNode(context.Background(), req); !errors.As(err, &apiErr) || apiErr.StatusCode != 503 {
			t.Fatalf("err = %v", err)
		} else {
			return apiErr.RetryAfter
		}
		return -1
	}
	header = "120"
	if got := retryAfter(); got != 120*time.Second {
		t.Fatalf("Retry-After seconds = %v", got)
	}
	header = time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	if got := retryAfter(); got < 60*time.Second || got > 91*time.Second {
		t.Fatalf("Retry-After date = %v", got)
	}
	for _, bad := range []string{"", "soon", "-5"} {
		header = bad
		if got := retryAfter(); got != 0 {
			t.Fatalf("Retry-After %q = %v, want 0", bad, got)
		}
	}
}
