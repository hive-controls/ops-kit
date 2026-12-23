package daemon

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// fakeReleasesAPI answers every request with status and counts them. Nothing
// leaves the process: it is the transport of the daemon's built-in checker.
func fakeReleasesAPI(status int, body string, calls *atomic.Int32) roundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	}
}

type quietFixture struct {
	t       *testing.T
	d       *Daemon
	data    string
	calls   atomic.Int32
	now     time.Time
	logPath string
}

// newQuietFixture builds a daemon on the built-in release checker with a fake
// releases API. profile is the body of profile.yaml ("" writes none).
func newQuietFixture(t *testing.T, version, profile string, status int, body string) *quietFixture {
	t.Helper()
	return newQuietFixtureAt(t, t.TempDir(), version, profile, status, body)
}

// newQuietFixtureAt is newQuietFixture on an existing root, so a second daemon
// (another build) can run against the first one's data directory.
func newQuietFixtureAt(t *testing.T, root, version, profile string, status int, body string) *quietFixture {
	t.Helper()
	f := &quietFixture{t: t, data: filepath.Join(root, "data"), now: time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)}
	cfg := filepath.Join(root, "cfg")
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if profile != "" {
		if err := os.WriteFile(filepath.Join(cfg, "profile.yaml"), []byte("version: 1\n"+profile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := New(Options{
		DataDir: f.data, ConfigDir: cfg, HomeDir: root, BuildVersion: version,
		DisableWakeHub: true, SkipWakeHTTPListen: true,
		UpdateCheckTransport: fakeReleasesAPI(status, body, &f.calls),
		Now:                  func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.d = d
	f.logPath = filepath.Join(root, "daemon.log")
	return f
}

// useLogger routes the daemon's log to a file the test can read back.
func (f *quietFixture) useLogger() {
	f.t.Helper()
	lg, err := NewRotatingLogger(f.logPath, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = lg.Close() })
	f.d.logger = lg
}

func (f *quietFixture) log() string {
	b, _ := os.ReadFile(f.logPath)
	return string(b)
}

// runOnce drives the real Run(once) path, which is where the daemon decides
// whether to start the update check at all.
func (f *quietFixture) runOnce() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), hangGuard)
	defer cancel()
	err := f.d.Run(ctx, true)
	if ctx.Err() != nil {
		f.t.Fatalf("Run(once) hung: it had not finished its pass when its %v context ended (%v)", hangGuard, err)
	}
	if err != nil {
		f.t.Fatalf("Run(once): %v", err)
	}
}

func TestUpdateCheckReleaseSourceRefusalIsQuietAndRecorded(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		f := newQuietFixture(t, "v0.1.0", "", status, `{"message":"Not Found"}`)
		f.useLogger()
		ctx := context.Background()

		f.d.performUpdateCheck(ctx)
		first, ok, err := LoadUpdateCheck(f.data)
		if err != nil || !ok {
			t.Fatalf("status %d: state not recorded: ok=%t err=%v", status, ok, err)
		}
		if first.SourceStatus != status || first.Error != "" || first.UpdateAvailable || first.LatestVersion != "" {
			t.Fatalf("status %d: refusal must read as 'ran, source refused', not a fault or up to date: %+v", status, first)
		}
		if first.CheckedAt != "2026-12-01T15:00:00Z" {
			t.Fatalf("status %d: checked_at = %q", status, first.CheckedAt)
		}

		// Next tick, six hours later: the check runs again, the state moves, no new log line.
		f.now = f.now.Add(6 * time.Hour)
		f.d.performUpdateCheck(ctx)
		second, _, _ := LoadUpdateCheck(f.data)
		if second.CheckedAt != "2026-12-01T21:00:00Z" || second.SourceStatus != status {
			t.Fatalf("status %d: later tick not recorded: %+v", status, second)
		}
		if got := f.calls.Load(); got != 2 {
			t.Fatalf("status %d: requests = %d, want 2", status, got)
		}
		logStr := f.log()
		if strings.Contains(logStr, "warn:") {
			t.Fatalf("status %d: refusal must not warn:\n%s", status, logStr)
		}
		if n := strings.Count(logStr, "release update check"); n != 1 {
			t.Fatalf("status %d: refusal logged %d times, want once per process:\n%s", status, n, logStr)
		}
		if !strings.Contains(logStr, "info: release update check") {
			t.Fatalf("status %d: refusal not logged at info level:\n%s", status, logStr)
		}
	}
}

func TestUpdateCheckOtherFailuresStillWarnEveryTick(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway} {
		f := newQuietFixture(t, "v0.1.0", "", status, `{}`)
		f.useLogger()
		f.d.performUpdateCheck(context.Background())
		f.now = f.now.Add(6 * time.Hour)
		f.d.performUpdateCheck(context.Background())
		if n := strings.Count(f.log(), "warn: release update check"); n != 2 {
			t.Fatalf("status %d: warned %d times, want every tick:\n%s", status, n, f.log())
		}
		st, _, _ := LoadUpdateCheck(f.data)
		if st.Error == "" || st.SourceStatus != 0 || st.UpdateAvailable {
			t.Fatalf("status %d: failure must stay an error state: %+v", status, st)
		}
	}
}

func TestUpdateCheckDevelopmentBuildsMakeNoRequestUnlessExplicit(t *testing.T) {
	const ok = `{"tag_name":"v0.2.0","html_url":"https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0"}`
	for _, version := range []string{"dev", "v0.1.0-rc1-4-g283bfbd", "v0.1.0-dirty", "283bfbd"} {
		f := newQuietFixture(t, version, "", http.StatusOK, ok)
		f.runOnce()
		if got := f.calls.Load(); got != 0 {
			t.Fatalf("development build %q made %d release request(s) by default", version, got)
		}
		if _, found, _ := LoadUpdateCheck(f.data); found {
			t.Fatalf("development build %q recorded an update check it never made", version)
		}

		f = newQuietFixture(t, version, "daemon:\n  update_check: true\n", http.StatusOK, ok)
		f.runOnce()
		if got := f.calls.Load(); got != 1 {
			t.Fatalf("development build %q with update_check: true made %d request(s), want 1", version, got)
		}

		f = newQuietFixture(t, version, "daemon:\n  update_check: false\n", http.StatusOK, ok)
		f.runOnce()
		if got := f.calls.Load(); got != 0 {
			t.Fatalf("development build %q with update_check: false made %d request(s)", version, got)
		}
	}
}

func TestUpdateCheckReleaseBuildsCheckByDefaultAndHonourExplicitFalse(t *testing.T) {
	const ok = `{"tag_name":"v0.2.0","html_url":"https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0"}`
	for _, version := range []string{"v0.1.0", "v0.1.0-rc1"} {
		f := newQuietFixture(t, version, "", http.StatusOK, ok)
		f.runOnce()
		if got := f.calls.Load(); got != 1 {
			t.Fatalf("release build %q made %d request(s) by default, want 1", version, got)
		}
		st, found, _ := LoadUpdateCheck(f.data)
		if !found || !st.UpdateAvailable || st.LatestVersion != "v0.2.0" {
			t.Fatalf("release build %q: state %+v", version, st)
		}

		f = newQuietFixture(t, version, "daemon:\n  update_check: false\n", http.StatusOK, ok)
		f.runOnce()
		if got := f.calls.Load(); got != 0 {
			t.Fatalf("release build %q with update_check: false made %d request(s)", version, got)
		}
	}
}

// The pushed update_check is the result of a check that succeeded, and nothing
// else: a refused or failed attempt stays in update-check.json, the log and doctor.
func TestPushedUpdateCheckIsOnlyASuccessfulResult(t *testing.T) {
	const ok = `{"tag_name":"v0.2.0","html_url":"https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0"}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		pushed bool
	}{
		{"success", http.StatusOK, ok, true},
		{"refused 404", http.StatusNotFound, `{}`, false},
		{"refused 403", http.StatusForbidden, `{}`, false},
		{"server error 500", http.StatusInternalServerError, `{}`, false},
		{"rate limited 429", http.StatusTooManyRequests, `{}`, false},
	} {
		f := newQuietFixture(t, "v0.1.0", "", tc.status, tc.body)
		f.useLogger()
		f.d.performUpdateCheck(context.Background())
		st, found, err := LoadUpdateCheck(f.data)
		if err != nil || !found {
			t.Fatalf("%s: state not recorded: %v", tc.name, err)
		}
		inv := NodeInventory{Version: 1, OS: "linux", Arch: "amd64", CollectedAt: "2026-12-01T15:00:00Z", UpdateCheck: &st}
		pushed, _ := inv.PushedInventory()
		if tc.pushed != (pushed.UpdateCheck != nil) {
			t.Fatalf("%s: pushed update_check = %+v, want present=%t (state %+v)", tc.name, pushed.UpdateCheck, tc.pushed, st)
		}
		if tc.pushed && (pushed.UpdateCheck.LatestVersion != "v0.2.0" || !pushed.UpdateCheck.UpdateAvailable) {
			t.Fatalf("%s: successful result mangled: %+v", tc.name, pushed.UpdateCheck)
		}
	}
}

// pushedUpdateCheck is what a daemon of the given running version would push for
// the data directory: the inventory the node push is built from, then its pushed form.
func pushedUpdateCheck(f *quietFixture, running string) *cockpitapi.InventoryUpdateCheck {
	inv := CollectNodeInventory(context.Background(), InventoryOptions{DataDir: f.data, OpskitVersion: running})
	pushed, _ := inv.PushedInventory()
	return pushed.UpdateCheck
}

// A stored result describes the build that made it (LoadUpdateCheckFor): after a
// release build's successful check, a development build, an upgrade or a
// downgrade must not show or push it as its own.
func TestStoredUpdateCheckIsUsedOnlyByTheBuildThatMadeIt(t *testing.T) {
	const ok = `{"tag_name":"v0.2.0","html_url":"https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0"}`
	root := t.TempDir()
	rel := newQuietFixtureAt(t, root, "v0.1.0", "", http.StatusOK, ok)
	rel.runOnce()
	if rel.calls.Load() != 1 {
		t.Fatalf("release build made %d request(s), want 1", rel.calls.Load())
	}
	if pc := pushedUpdateCheck(rel, "v0.1.0"); pc == nil || !pc.UpdateAvailable || pc.LatestVersion != "v0.2.0" {
		t.Fatalf("the same version must push its own result, got %+v", pc)
	}
	if pc := pushedUpdateCheck(rel, "0.1.0"); pc == nil {
		t.Fatal("0.1.0 and v0.1.0 are the same version")
	}

	// The reviewer's sequence: a development build then runs once in the same data directory.
	dev := newQuietFixtureAt(t, root, "v0.1.0-rc1-4-g283bfbd", "", http.StatusOK, ok)
	dev.runOnce()
	if dev.calls.Load() != 0 {
		t.Fatalf("development build made %d request(s)", dev.calls.Load())
	}
	if pc := pushedUpdateCheck(dev, "v0.1.0-rc1-4-g283bfbd"); pc != nil {
		t.Fatalf("a release build's result was pushed for a development build: %+v", pc)
	}
	if st, found, err := LoadUpdateCheckFor(rel.data, "dev"); err != nil || found {
		t.Fatalf("a development build must see no stored result, got %+v found=%t err=%v", st, found, err)
	}
	if _, found, _ := LoadUpdateCheck(rel.data); !found {
		t.Fatal("a reader must not delete the file")
	}

	// An upgraded release build, before its first check, pushes nothing; so does a downgrade.
	for _, running := range []string{"v0.2.0", "v0.1.0-rc1", "v0.0.9"} {
		if pc := pushedUpdateCheck(rel, running); pc != nil {
			t.Fatalf("running %s pushed the result of v0.1.0: %+v", running, pc)
		}
	}
}
