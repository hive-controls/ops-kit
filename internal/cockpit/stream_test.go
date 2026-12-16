package cockpit_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
)

func TestBuildStreamURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://127.0.0.1:18080", "http://127.0.0.1:18080/v1/fleet-events/stream"},
		{" http://127.0.0.1:18080/ ", "http://127.0.0.1:18080/v1/fleet-events/stream"},
		{"https://cockpit.example.com/base", "https://cockpit.example.com/base/v1/fleet-events/stream"},
		{"https://cockpit.example.com/v1/fleet-events/stream", "https://cockpit.example.com/v1/fleet-events/stream"},
		{"https://cockpit.example.com/custom/stream/", "https://cockpit.example.com/custom/stream"},
	} {
		got, err := cockpit.BuildStreamURL(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("BuildStreamURL(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	if _, err := cockpit.BuildStreamURL("  /  "); err == nil {
		t.Error("an empty stream url was accepted")
	}
}

func TestStreamURLDerivationAndOverride(t *testing.T) {
	const want = "/v1/fleet-events/stream"
	for _, tc := range []struct {
		name string
		cfg  cockpit.Config
		want string
	}{
		{"nothing", cockpit.Config{}, ""},
		{"api url derives", cockpit.Config{APIURL: "http://a.example.com"}, "http://a.example.com" + want},
		{"a hand-built config with only an ingest url has no stream (ResolveConfig fills the api url)", cockpit.Config{IngestURL: "http://i.example.com"}, ""},
		{"explicit stream url wins", cockpit.Config{APIURL: "http://a.example.com", StreamURL: "http://s.example.com"}, "http://s.example.com" + want},
	} {
		got, err := cockpit.StreamURL(tc.cfg)
		if err != nil || got != tc.want {
			t.Errorf("%s: StreamURL = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
}

func TestStreamURLFromAProfileThatSetsOnlyIngestURL(t *testing.T) {
	cfg := cockpit.ResolveConfig(formats.ProfileConfig{Cockpit: &formats.CockpitConfig{IngestURL: "https://i.example.com"}}, func(string) (string, bool) { return "", false })
	if got, _ := cockpit.StreamURL(cfg); got != "https://i.example.com/v1/fleet-events/stream" {
		t.Fatalf("StreamURL = %q; ResolveConfig must make an ingest-only profile reach the stream", got)
	}
}

func TestStreamURLFromResolvedProfileCockpitURL(t *testing.T) {
	// A profile with only cockpit_url resolves to an API URL, which the stream derives from.
	cfg := cockpit.NewClient(cockpit.Config{APIURL: "https://cockpit.example.com/"}).Config()
	if got, _ := cockpit.StreamURL(cfg); got != "https://cockpit.example.com/v1/fleet-events/stream" {
		t.Fatalf("StreamURL = %q", got)
	}
}

func TestMachineTokenAndRefresh(t *testing.T) {
	env := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "tok-1", "OPSKIT_COCKPIT_ADMIN_TOKEN": "admin-1"}
	c := cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1", EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
	ctx := context.Background()
	if tok, err := c.MachineToken(ctx); err != nil || tok != "tok-1" {
		t.Fatalf("MachineToken = %q, %v; want the ingest-tier token, not the admin one", tok, err)
	}
	env["OPSKIT_COCKPIT_INGEST_TOKEN"] = "tok-2"
	if tok, _ := c.MachineToken(ctx); tok != "tok-1" {
		t.Fatalf("MachineToken = %q, want the cached token", tok)
	}
	if tok, err := c.RefreshMachineToken(ctx); err != nil || tok != "tok-2" {
		t.Fatalf("RefreshMachineToken = %q, %v; want tok-2", tok, err)
	}
	var nilClient *cockpit.Client
	if _, err := nilClient.MachineToken(ctx); err == nil {
		t.Fatal("a nil client resolved a token")
	}
}

func TestStreamStateRoundTripAndKeying(t *testing.T) {
	dir := t.TempDir()
	const url = "http://127.0.0.1:18080/v1/fleet-events/stream"
	if _, err := cockpit.ReadStreamState(dir, url); !errors.Is(err, cockpit.ErrStreamStateMissing) {
		t.Fatalf("a missing file read as %v, want ErrStreamStateMissing", err)
	}
	at := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	want := cockpit.StreamState{ServerURL: url, Outcome: cockpit.StreamConnected, Credential: cockpit.StreamCredentialMachine,
		ConnectedAt: at, LastSeenAt: at.Add(20 * time.Second), UpdatedAt: at.Add(20 * time.Second)}
	if err := cockpit.WriteStreamState(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := cockpit.ReadStreamState(dir, url)
	if err != nil || got != want {
		t.Fatalf("round trip = %+v, %v; want %+v", got, err, want)
	}
	if _, err := cockpit.ReadStreamState(dir, "http://127.0.0.1:19999/v1/fleet-events/stream"); !errors.Is(err, cockpit.ErrStreamStateMissing) {
		t.Fatalf("state recorded for one stream URL read for another as %v, want ErrStreamStateMissing", err)
	}
	info, err := os.Stat(filepath.Join(dir, cockpit.StreamStateFilename))
	if err != nil {
		t.Fatal(err)
	}
	if os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestStreamStateNeverRecordsUserinfoOrQuery(t *testing.T) {
	dir := t.TempDir()
	const raw = "https://user:PASSWORD-1@cockpit.example.com/v1/fleet-events/stream?token=QUERYSECRET-2#frag"
	if err := cockpit.WriteStreamState(dir, cockpit.StreamState{ServerURL: raw, Outcome: cockpit.StreamUnreachable}); err != nil {
		t.Fatal(err)
	}
	body, _ := os.ReadFile(filepath.Join(dir, cockpit.StreamStateFilename))
	for _, leak := range []string{"PASSWORD-1", "QUERYSECRET-2", "user:", "frag", "?"} {
		if strings.Contains(string(body), leak) {
			t.Fatalf("state file carries %q:\n%s", leak, body)
		}
	}
	if _, err := cockpit.ReadStreamState(dir, raw); err != nil {
		t.Fatalf("the state is not readable by the URL it was written for: %v", err)
	}
	if got := cockpit.SanitizeStreamURL(raw); got != "https://cockpit.example.com/v1/fleet-events/stream" {
		t.Fatalf("SanitizeStreamURL = %q", got)
	}
	if got := cockpit.SanitizeStreamURL("http://[::1"); got != "" {
		t.Fatalf("SanitizeStreamURL of garbage = %q, want empty", got)
	}
}

func TestStreamStateRejectsUnknownClassesAndUntrustworthyFiles(t *testing.T) {
	dir := t.TempDir()
	const url = "http://127.0.0.1:18080/v1/fleet-events/stream"
	if err := cockpit.WriteStreamState(dir, cockpit.StreamState{ServerURL: url, Outcome: "weird"}); err == nil {
		t.Error("an unknown outcome was written")
	}
	if err := cockpit.WriteStreamState(dir, cockpit.StreamState{ServerURL: url, Outcome: cockpit.StreamConnected, Credential: "root"}); err == nil {
		t.Error("an unknown credential was written")
	}
	path := filepath.Join(dir, cockpit.StreamStateFilename)
	for name, body := range map[string]string{
		"corrupt":         "{not json",
		"unknown outcome": `{"version":1,"server_url":"` + url + `","outcome":"hacked"}`,
		"unknown version": `{"version":2,"server_url":"` + url + `","outcome":"connected","connected_at":"2026-12-14T09:00:00Z"}`,
		"no version":      `{"server_url":"` + url + `","outcome":"connected","connected_at":"2026-12-14T09:00:00Z"}`,
		"no server":       `{"version":1,"outcome":"connected"}`,
		"oversized":       `{"version":1,"pad":"` + strings.Repeat("x", 70<<10) + `"}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if st, err := cockpit.ReadStreamState(dir, url); !errors.Is(err, cockpit.ErrStreamStateUnreadable) {
			t.Errorf("%s: read as %+v, %v; want ErrStreamStateUnreadable", name, st, err)
		}
	}
	// An unknown credential name is dropped, not trusted.
	body := `{"version":1,"server_url":"` + url + `","outcome":"connected","credential":"root","connected_at":"2026-12-14T09:00:00Z"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := cockpit.ReadStreamState(dir, url); err != nil || st.Credential != "" {
		t.Fatalf("state = %+v, %v; want the credential dropped", st, err)
	}
}

func TestStreamStateLiveWindowAndClock(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	const window = 50 * time.Second
	st := func(o string, connected, seen time.Duration) cockpit.StreamState {
		s := cockpit.StreamState{Outcome: o, ConnectedAt: now.Add(-connected)}
		if seen != 0 {
			s.LastSeenAt = now.Add(-seen)
		}
		return s
	}
	for _, tc := range []struct {
		name   string
		st     cockpit.StreamState
		live   bool
		differ bool
	}{
		{"heard from recently", st(cockpit.StreamConnected, time.Hour, 10*time.Second), true, false},
		{"heard from at the edge", st(cockpit.StreamConnected, time.Hour, window), true, false},
		{"heard from just past the window", st(cockpit.StreamConnected, time.Hour, window+time.Second), false, false},
		{"connected but silent, inside the window", st(cockpit.StreamConnected, 30*time.Second, 0), true, false},
		{"connected but silent, past the window", st(cockpit.StreamConnected, 2*window, 0), false, false},
		{"a line from before this connection does not count", st(cockpit.StreamConnected, 10*time.Second, time.Hour), true, false},
		{"disconnected despite a fresh line", st(cockpit.StreamUnreachable, time.Minute, 5*time.Second), false, false},
		{"connecting", st(cockpit.StreamConnecting, time.Minute, 5*time.Second), false, false},
		{"refused", st(cockpit.StreamRefusedAuth, time.Minute, 5*time.Second), false, false},
		{"nothing recorded", cockpit.StreamState{Outcome: cockpit.StreamConnected}, false, false},
		{"a little ahead is the same clock", cockpit.StreamState{Outcome: cockpit.StreamConnected, ConnectedAt: now.Add(cockpit.StreamFutureSkew)}, true, false},
		{"dated in the future", cockpit.StreamState{Outcome: cockpit.StreamConnected, ConnectedAt: now.Add(cockpit.StreamFutureSkew + time.Second)}, false, true},
		{"last line dated in the future", cockpit.StreamState{Outcome: cockpit.StreamConnected, ConnectedAt: now.Add(-time.Minute), LastSeenAt: now.Add(time.Hour)}, false, true},
	} {
		if got := tc.st.Live(now, window); got != tc.live {
			t.Errorf("%s: Live = %v, want %v", tc.name, got, tc.live)
		}
		if got := tc.st.ClockDiffers(now); got != tc.differ {
			t.Errorf("%s: ClockDiffers = %v, want %v", tc.name, got, tc.differ)
		}
	}
}

func TestEndsStreamingOutcomes(t *testing.T) {
	for o, want := range map[string]bool{
		cockpit.StreamRefusedAuth: true, cockpit.StreamNotServed: true,
		cockpit.StreamConnecting: false, cockpit.StreamConnected: false, cockpit.StreamUnreachable: false,
	} {
		if got := cockpit.EndsStreaming(o); got != want {
			t.Errorf("EndsStreaming(%q) = %v, want %v", o, got, want)
		}
	}
}
