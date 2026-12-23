package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWriteAndLoadUpdateCheckCacheAndPermissions(t *testing.T) {
	dataDir := t.TempDir()

	// Absent file returns false, nil.
	if _, ok, err := LoadUpdateCheck(dataDir); err != nil || ok {
		t.Fatalf("expected absent cache (false, nil), got ok=%t err=%v", ok, err)
	}

	want := UpdateCheckState{
		Version:         1,
		CheckedAt:       "2026-12-05T00:00:00Z",
		CurrentVersion:  "0.1.0",
		LatestVersion:   "v0.2.0",
		ReleaseURL:      "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
		UpdateAvailable: true,
	}
	if err := WriteUpdateCheck(dataDir, want); err != nil {
		t.Fatalf("WriteUpdateCheck: %v", err)
	}

	target := UpdateCheckPath(dataDir)
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat %s: %v", target, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on %s, got %04o", target, info.Mode().Perm())
	}

	got, ok, err := LoadUpdateCheck(dataDir)
	if err != nil || !ok {
		t.Fatalf("LoadUpdateCheck failed: ok=%t err=%v", ok, err)
	}
	if got != want {
		t.Fatalf("LoadUpdateCheck mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestUpdateCheckSymlinkRejection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on some Windows runners")
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	outside := filepath.Join(root, "outside.json")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte(`{"version":1,"update_available":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := UpdateCheckPath(dataDir)
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	if _, _, err := LoadUpdateCheck(dataDir); err == nil {
		t.Fatal("expected LoadUpdateCheck to reject symlink target")
	}
	if err := WriteUpdateCheck(dataDir, UpdateCheckState{Version: 1, CheckedAt: "2026-12-05T00:00:00Z"}); err == nil {
		t.Fatal("expected WriteUpdateCheck to reject symlink target")
	}

	// Also reject symlinked dataDir root.
	realDir := filepath.Join(root, "real-data")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(root, "sym-data")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadUpdateCheck(symDir); err == nil {
		t.Fatal("expected LoadUpdateCheck to reject symlink dataDir")
	}
	if err := WriteUpdateCheck(symDir, UpdateCheckState{Version: 1, CheckedAt: "2026-12-05T00:00:00Z"}); err == nil {
		t.Fatal("expected WriteUpdateCheck to reject symlink dataDir")
	}
}

func TestCheckLatestReleaseHostPinningAndRedirects(t *testing.T) {
	ctx := context.Background()

	// Unpinned host / scheme / userinfo / port must be rejected before network I/O.
	for _, badURL := range []string{
		"http://api.github.com/repos/hive-controls/ops-kit/releases/latest",
		"https://evil.example.com/repos/hive-controls/ops-kit/releases/latest",
		"https://api.github.com.evil.example.com/repos/hive-controls/ops-kit/releases/latest",
		"https://api.github.com:8443/repos/hive-controls/ops-kit/releases/latest",
		"https://noreply@api.github.com/repos/hive-controls/ops-kit/releases/latest",
	} {
		called := false
		st, err := CheckLatestRelease(ctx, UpdateCheckOptions{
			CurrentVersion: "0.1.0",
			EndpointURL:    badURL,
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, errors.New("should not be called")
			}),
		})
		if err == nil || st.UpdateAvailable || st.Error == "" {
			t.Fatalf("expected unpinned URL %q rejected, got st=%+v err=%v", badURL, st, err)
		}
		if called {
			t.Fatalf("transport was invoked for unpinned URL %q", badURL)
		}
	}

	// Reject invalid repository slug.
	if _, err := CheckLatestRelease(ctx, UpdateCheckOptions{
		CurrentVersion: "0.1.0",
		Repo:           "../evil/repo",
	}); err == nil {
		t.Fatal("expected invalid repo slug to fail")
	}

	// Unpinned redirect target must be rejected by CheckRedirect.
	for _, badRedirect := range []string{
		"https://evil.example.com/release",
		"https://objects.githubusercontent.com/release",
		"https://api.github.com:8443/repos/hive-controls/ops-kit/releases/1",
		"http://api.github.com/repos/hive-controls/ops-kit/releases/1",
	} {
		st, err := CheckLatestRelease(ctx, UpdateCheckOptions{
			CurrentVersion: "0.1.0",
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{badRedirect}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			}),
		})
		if err == nil || !strings.Contains(err.Error(), "redirect rejected") || st.UpdateAvailable {
			t.Fatalf("expected CheckRedirect rejection for %q, got st=%+v err=%v", badRedirect, st, err)
		}
	}

	// Pinned redirect within https://api.github.com succeeds.
	var hops atomic.Int32
	st, err := CheckLatestRelease(ctx, UpdateCheckOptions{
		CurrentVersion: "0.1.0",
		Now:            func() time.Time { return time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC) },
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if hops.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusMovedPermanently,
					Header:     http.Header{"Location": []string{"https://api.github.com/repos/hive-controls/ops-kit/releases/999"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			}
			return jsonResponse(http.StatusOK, map[string]any{
				"tag_name":   "v0.2.0",
				"html_url":   "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
				"prerelease": false,
			}), nil
		}),
	})
	if err != nil {
		t.Fatalf("expected pinned redirect to succeed, got err=%v", err)
	}
	if !st.UpdateAvailable || st.LatestVersion != "v0.2.0" || st.CheckedAt != "2026-12-05T01:02:03Z" {
		t.Fatalf("unexpected UpdateCheckState after pinned redirect: %+v", st)
	}
}

func TestCheckLatestReleaseAuthTimeoutAndErrors(t *testing.T) {
	ctx := context.Background()

	// Optional GITHUB_TOKEN sends Bearer header; absent token omits Authorization.
	var gotAuth string
	st, err := CheckLatestRelease(ctx, UpdateCheckOptions{
		CurrentVersion: "v0.1.0",
		LookupEnv: func(k string) (string, bool) {
			if k == "GITHUB_TOKEN" {
				return "example-bearer-token-value", true
			}
			return "", false
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotAuth = r.Header.Get("Authorization")
			return jsonResponse(http.StatusOK, map[string]any{
				"tag_name": "v0.2.0",
				"html_url": "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
			}), nil
		}),
	})
	if err != nil {
		t.Fatalf("CheckLatestRelease with token: %v", err)
	}
	if gotAuth != "Bearer example-bearer-token-value" {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}
	if !st.UpdateAvailable || st.LatestVersion != "v0.2.0" {
		t.Fatalf("unexpected state: %+v", st)
	}

	// Without token -> no Authorization header.
	var hasAuth bool
	_, err = CheckLatestRelease(ctx, UpdateCheckOptions{
		CurrentVersion: "v0.2.0",
		LookupEnv:      func(string) (string, bool) { return "", false },
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			_, hasAuth = r.Header["Authorization"]
			return jsonResponse(http.StatusOK, map[string]any{"tag_name": "v0.2.0"}), nil
		}),
	})
	if err != nil || hasAuth {
		t.Fatalf("expected no Authorization header without token, err=%v hasAuth=%t", err, hasAuth)
	}

	// A release source that never answers: the check runs under its own deadline,
	// Timeout from the moment the check began, which ends it. The test reads the
	// deadline the code set, not how long the machine took.
	const checkTimeout = 40 * time.Millisecond
	var hung deadlineLog
	before := time.Now()
	_, err = CheckLatestRelease(ctx, UpdateCheckOptions{
		CurrentVersion: "0.1.0",
		Timeout:        checkTimeout,
		Transport:      roundTripFunc(hung.hang),
	})
	if err == nil {
		t.Fatal("expected timeout error from slow transport")
	}
	hung.wantDeadline(t, "the release check", before, checkTimeout)

	// Non-200 status (other than a 401/403/404 refusal) returns error and UpdateAvailable=false.
	stErr, err := CheckLatestRelease(ctx, UpdateCheckOptions{
		CurrentVersion: "0.1.0",
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(bytes.NewBufferString(`{"message":"server error"}`)),
			}, nil
		}),
	})
	if err == nil || stErr.UpdateAvailable || !strings.Contains(stErr.Error, "500") {
		t.Fatalf("expected 500 error state, got st=%+v err=%v", stErr, err)
	}
}

func TestIsNewerSemverAndCheckLatestReleaseVersions(t *testing.T) {
	cases := []struct {
		current string
		latest  string
		want    bool
	}{
		{"0.1.0", "v0.2.0", true},
		{"v0.1.0", "v0.2.0", true},
		{"v0.2.0", "v0.10.0", true},
		{"v0.1.0-rc.1", "v0.1.0", true},
		{"v0.1.0-rc.1", "v0.1.0-rc.2", true},
		{"v0.1.0-alpha.1", "v0.1.0-alpha.beta", true},
		{"v0.1.0", "v0.1.0", false},
		{"0.2.0", "v0.2.0", false},
		{"v0.3.0", "v0.2.0", false},
		{"v0.1.0+build1", "v0.1.0+build2", false},
		{"dev", "v0.2.0", false},
		{"", "v0.2.0", false},
		{"952dee7", "v0.2.0", false},
		{"1234567", "v0.2.0", false},
		{"v0.1.0-dirty", "v0.2.0", false},
		{"v0.1.0-3-g952dee7", "v0.1.0", false},
		{"v0.1.0-3-g952dee7", "v0.2.0", false},
		{"v0.1.0-rc1-3-g952dee7", "v0.2.0", false},
		{"v01.0.0", "v0.2.0", false},
		{"v0.1.0-01", "v0.2.0", false},
		{"v0.1.0-rc.01", "v0.2.0", false},
		{"v0.1.0", "", false},
		{"v0.1.0", "not-semver", false},
	}
	for _, tc := range cases {
		if got := IsNewerSemver(tc.current, tc.latest); got != tc.want {
			t.Errorf("IsNewerSemver(%q, %q) = %t, want %t", tc.current, tc.latest, got, tc.want)
		}
	}

	// Verify CheckLatestRelease reports UpdateAvailable=false for "dev", SHA, -dirty, and git-describe builds.
	for _, cur := range []string{"dev", "952dee7", "v0.1.0-dirty", "v0.1.0-3-g952dee7"} {
		st, err := CheckLatestRelease(context.Background(), UpdateCheckOptions{
			CurrentVersion: cur,
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return jsonResponse(http.StatusOK, map[string]any{"tag_name": "v0.2.0"}), nil
			}),
		})
		if err != nil {
			t.Fatalf("CheckLatestRelease(%q): %v", cur, err)
		}
		if st.UpdateAvailable {
			t.Fatalf("expected UpdateAvailable=false for non-semver %q, got %+v", cur, st)
		}
		if st.LatestVersion != "v0.2.0" {
			t.Fatalf("expected LatestVersion preserved for %q, got %+v", cur, st)
		}
	}
}

func TestDaemonLoopPeriodicUpdatePollingAndOptOut(t *testing.T) {
	t.Run("periodic non-blocking polling writes cache and handles errors gracefully", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		dataDir := t.TempDir()
		homeDir := t.TempDir()

		var calls atomic.Int32
		secondCallSeen := make(chan struct{})
		d, err := New(Options{
			DataDir:             dataDir,
			HomeDir:             homeDir,
			BuildVersion:        "0.1.0",
			PollSeconds:         60,
			UpdateCheckInterval: 20 * time.Millisecond,
			DisableWakeHub:      true,
			UpdateChecker: func(context.Context) (UpdateCheckState, error) {
				n := calls.Add(1)
				if n == 1 {
					// First call fails (offline) -> must not crash or fail daemon startup.
					return UpdateCheckState{}, errors.New("offline dns error")
				}
				if n == 2 {
					close(secondCallSeen)
				}
				return UpdateCheckState{
					Version:         1,
					CheckedAt:       "2026-12-05T00:00:00Z",
					CurrentVersion:  "0.1.0",
					LatestVersion:   "v0.2.0",
					ReleaseURL:      "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
					UpdateAvailable: true,
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- d.Run(ctx, false)
		}()

		select {
		case <-secondCallSeen:
		case <-time.After(hangGuard):
			t.Fatal("the update check loop hung: the periodic second check never ran")
		}

		// Allow WriteUpdateCheck from call 2 to complete before cancelling.
		deadline := time.Now().Add(hangGuard)
		for {
			st, ok, lerr := LoadUpdateCheck(dataDir)
			if lerr == nil && ok && st.UpdateAvailable && st.LatestVersion == "v0.2.0" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the update check write hung: update-check.json never held the second check's v0.2.0 (last read st=%+v ok=%t err=%v)", st, ok, lerr)
			}
			time.Sleep(10 * time.Millisecond)
		}

		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("daemon Run returned unexpected error: %v", err)
			}
		case <-time.After(hangGuard):
			t.Fatal("daemon Run hung: it did not return after its context was canceled")
		}
	})

	t.Run("daemon.update_check false in profile.yaml disables polling and cache writes", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		dataDir := filepath.Join(root, "data")
		homeDir := filepath.Join(root, "home")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\ndaemon:\n  update_check: false\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var calls atomic.Int32
		d, err := New(Options{
			DataDir:        dataDir,
			HomeDir:        homeDir,
			ConfigDir:      cfgDir,
			BuildVersion:   "0.1.0",
			DisableWakeHub: true,
			UpdateChecker: func(context.Context) (UpdateCheckState, error) {
				calls.Add(1)
				return UpdateCheckState{UpdateAvailable: true, LatestVersion: "v0.2.0"}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := d.Run(context.Background(), true); err != nil {
			t.Fatalf("Run(once=true): %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 update checks when daemon.update_check=false, got %d", calls.Load())
		}
		if _, ok, err := LoadUpdateCheck(dataDir); err != nil || ok {
			t.Fatalf("expected no update-check.json written when disabled, got ok=%t err=%v", ok, err)
		}
	})
}
