package contextbundle_test

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/contextbundle"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/store"
)

type cbRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cbRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestContextBundleInGitRepoAndOutsideRepo(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "demo-app")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runGitCmd(t, repoDir, "init")
	runGitCmd(t, repoDir, "config", "user.name", "Test User")
	runGitCmd(t, repoDir, "config", "user.email", "user@example.com")
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npublic_repo: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "add", ".opskit.yaml")
	runGitCmd(t, repoDir, "commit", "-m", "init opskit")

	mem, err := store.OpenMemoryStore(filepath.Join(tmp, "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()

	bus, err := store.OpenMessageStore(filepath.Join(tmp, "messages.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()

	th, err := mem.StartThread(ctx, store.Thread{Name: "API refactor", Project: "demo-app", Scope: "colony"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mem.WriteEntry(ctx, store.Entry{
		Project: "demo-app", Kind: "decision", Title: "Use pure Go SQLite", Body: "No CGO", ThreadID: th.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.SaveCheckpoint(ctx, store.Checkpoint{
		Project: "demo-app", Summary: "Ready for MCP wiring", NextActions: []string{"run tests"}, ThreadID: th.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bus.Send(ctx, store.Message{
		FromProject: "hub", ToProject: "demo-app", Kind: "brief", Subject: "Check PR #42",
	}); err != nil {
		t.Fatal(err)
	}

	b, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.1.0-test",
		RepoRoot: repoDir,
		Mode:     "full",
		Memory:   mem,
		Messages: bus,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if b.ProjectSlug != "demo-app" || b.Profile != "standard" || !b.PublicRepo {
		t.Fatalf("unexpected metadata: %+v", b)
	}
	if b.LatestCheckpoint == nil || b.LatestCheckpoint.Summary != "Ready for MCP wiring" {
		t.Fatalf("missing checkpoint: %+v", b.LatestCheckpoint)
	}
	if len(b.ActiveThreads) != 1 || len(b.UnreadMessages) != 1 || len(b.TopMemories) != 1 || len(b.RecentCommits) != 1 {
		t.Fatalf("expected 1 thread/message/memory/commit, got threads=%d msgs=%d mems=%d commits=%d",
			len(b.ActiveThreads), len(b.UnreadMessages), len(b.TopMemories), len(b.RecentCommits))
	}

	text := b.FormatText()
	for _, want := range []string{"project=demo-app", "Ready for MCP wiring", "API refactor", "Check PR #42", "Use pure Go SQLite", "init opskit"} {
		if !strings.Contains(text, want) {
			t.Errorf("FormatText missing %q:\n%s", want, text)
		}
	}

	// Non-git empty directory degrades cleanly without failing.
	outside, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.1.0-test",
		RepoRoot: filepath.Join(tmp, "plain-dir"),
		Mode:     "delta",
		Memory:   mem,
		Messages: bus,
	})
	if err != nil {
		t.Fatalf("Build outside git repo failed: %v", err)
	}
	if outside.ProjectSlug != "plain-dir" {
		t.Fatalf("expected plain-dir slug, got %q", outside.ProjectSlug)
	}

	// Dirty tree detection via git status --porcelain=v2 --branch + bounded fleet timeout fallback.
	if err := os.WriteFile(filepath.Join(repoDir, "dirty.txt"), []byte("uncommitted\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The fleet read must carry FleetTimeout as its deadline. Checking the deadline, not how long Build
	// took, keeps the git subprocesses Build also runs out of the measurement.
	const fleetTimeout = 50 * time.Millisecond
	hangingCP := cockpit.NewClient(cockpit.Config{
		APIURL:    "http://127.0.0.1:8090",
		IngestURL: "http://127.0.0.1:8091",
		TestMode:  true,
		EnvLookup: func(k string) (string, bool) {
			if k == "OPSKIT_COCKPIT_READ_TOKEN" {
				return "tok", true
			}
			return "", false
		},
		HTTPClient: &http.Client{Transport: cbRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			deadline, ok := req.Context().Deadline()
			if !ok || time.Until(deadline) > fleetTimeout {
				t.Errorf("fleet read must be bounded by FleetTimeout %v, got deadline set=%t in %v", fleetTimeout, ok, time.Until(deadline))
				return nil, context.DeadlineExceeded
			}
			<-req.Context().Done()
			return nil, req.Context().Err()
		})},
	})
	bounded, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:      "0.1.0-test",
		RepoRoot:     repoDir,
		FleetTimeout: fleetTimeout,
		Memory:       mem,
		Messages:     bus,
		Cockpit:      hangingCP,
	})
	if err != nil {
		t.Fatalf("Build with hanging cockpit failed: %v", err)
	}
	if !bounded.GitDirty || bounded.GitBranch == "" {
		t.Fatalf("expected GitDirty=true and non-empty GitBranch, got dirty=%t branch=%q", bounded.GitDirty, bounded.GitBranch)
	}
	if len(bounded.UnreadMessages) != 1 || len(bounded.Warnings) == 0 {
		t.Fatalf("expected local inbox fallback + warning, got msgs=%d warnings=%v", len(bounded.UnreadMessages), bounded.Warnings)
	}
}

func TestContextBundleFleetIndexCompactAndFull(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(dataDir, 0o755)

	res := paths.Resolver{
		GOOS:    "darwin",
		HomeDir: func() (string, error) { return tmp, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}

	fleetYAML := `version: 1
machines:
  - name: prod-node
    role: cockpit server
    status: active
    guard: Never deploy manually outside runbook
local_models:
  - host: gpu-host
    loaded: 1
    total: 1
    models:
      - lane: chat
        name: TestModel-7B
        loaded: true
`
	if err := os.WriteFile(filepath.Join(cfgDir, "fleet-index.yaml"), []byte(fleetYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	deltaBundle, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "test",
		Mode:     "delta",
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build delta: %v", err)
	}
	deltaText := deltaBundle.FormatText()
	if !strings.Contains(deltaText, "GUARD: Never deploy manually outside runbook") || !strings.Contains(deltaText, "ops_fleet(detail=true)") {
		t.Fatalf("delta text missing compact fleet index:\n%s", deltaText)
	}
	if strings.Contains(deltaText, "TestModel-7B") {
		t.Fatalf("delta mode should keep model roster compact until hydrated:\n%s", deltaText)
	}

	fullBundle, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "test",
		Mode:     "full",
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build full: %v", err)
	}
	fullText := fullBundle.FormatText()
	if !strings.Contains(fullText, "TestModel-7B") || !strings.Contains(fullText, "GUARD: Never deploy manually outside runbook") {
		t.Fatalf("full text missing detailed fleet index:\n%s", fullText)
	}
}

func TestContextBundleStalenessWarnings(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	repoDir := filepath.Join(tmp, "ops-kit")
	for _, d := range []string{cfgDir, dataDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module github.com/hive-controls/ops-kit\n\ngo 1.26.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "init")
	runGitCmd(t, repoDir, "config", "user.name", "Test User")
	runGitCmd(t, repoDir, "config", "user.email", "user@example.com")
	runGitCmd(t, repoDir, "add", "go.mod")
	runGitCmd(t, repoDir, "commit", "-m", "init opskit")

	res := paths.Resolver{
		GOOS:    "linux",
		HomeDir: func() (string, error) { return tmp, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}

	// Build with mismatched CLI commit inside ops-kit repo -> staleness warning emitted cleanly.
	b, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.1.0-4-g0000000",
		Commit:   "0000000",
		RepoRoot: repoDir,
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	text := b.FormatText()
	if !strings.Contains(text, "lags ops-kit HEAD") || !strings.Contains(text, "make install") {
		t.Fatalf("expected staleness warning in contextbundle output:\n%s", text)
	}

	// A release build in the same clone, with the same mismatched commit, says nothing about HEAD.
	bRelease, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.1.0",
		Commit:   "0000000",
		RepoRoot: repoDir,
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build release failed: %v", err)
	}
	if strings.Contains(bRelease.FormatText(), "lags ops-kit HEAD") || strings.Contains(bRelease.FormatText(), "make install") {
		t.Fatalf("a release build must not report the clone's HEAD:\n%s", bRelease.FormatText())
	}

	// Non-ops-kit repo with same mismatched commit -> zero staleness warning.
	otherRepo := filepath.Join(tmp, "other-app")
	if err := os.MkdirAll(otherRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherRepo, "go.mod"), []byte("module github.com/example/other\n\ngo 1.26.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, otherRepo, "init")
	runGitCmd(t, otherRepo, "config", "user.name", "Test User")
	runGitCmd(t, otherRepo, "config", "user.email", "user@example.com")
	runGitCmd(t, otherRepo, "add", "go.mod")
	runGitCmd(t, otherRepo, "commit", "-m", "init other")

	bOther, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.1.0",
		Commit:   "0000000",
		RepoRoot: otherRepo,
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build other failed: %v", err)
	}
	if strings.Contains(bOther.FormatText(), "lags ops-kit HEAD") {
		t.Fatalf("unexpected ops-kit staleness warning in non-ops-kit repo:\n%s", bOther.FormatText())
	}
}

func TestContextBundleUpdateCheckSurfacingAndStaleSuppression(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	res := paths.Resolver{
		GOOS:    "linux",
		HomeDir: func() (string, error) { return tmp, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}

	if err := daemon.WriteUpdateCheck(dataDir, daemon.UpdateCheckState{
		Version:         1,
		CheckedAt:       "2026-12-05T00:00:00Z",
		CurrentVersion:  "0.1.0",
		LatestVersion:   "v0.2.0",
		ReleaseURL:      "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
		UpdateAvailable: true,
	}); err != nil {
		t.Fatalf("WriteUpdateCheck: %v", err)
	}

	// Older live CLI version emits read-only update warning.
	bOld, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.1.0",
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build old: %v", err)
	}
	wantWarn := "opskit update available: 0.1.0 -> v0.2.0 (run 'opskit upgrade --dry-run')"
	if !strings.Contains(bOld.FormatText(), wantWarn) {
		t.Fatalf("expected update warning %q in:\n%s", wantWarn, bOld.FormatText())
	}

	// Upgraded live CLI version suppresses stale cached UpdateAvailable=true notice immediately.
	bUpgraded, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "v0.2.0",
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build upgraded: %v", err)
	}
	// A stored result describes the build that made it: an older build (a
	// downgrade) is not shown the notice another build's check produced.
	bOlder, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "0.0.5",
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build older: %v", err)
	}
	if strings.Contains(bOlder.FormatText(), "opskit update available") {
		t.Fatalf("a build that did not make the stored result shows its notice:\n%s", bOlder.FormatText())
	}
	if strings.Contains(bUpgraded.FormatText(), "opskit update available") {
		t.Fatalf("expected stale update notice suppressed after upgrade, got:\n%s", bUpgraded.FormatText())
	}

	// Non-semver dev build also suppresses update warning.
	bDev, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:  "dev",
		Resolver: res,
	})
	if err != nil {
		t.Fatalf("Build dev: %v", err)
	}
	if strings.Contains(bDev.FormatText(), "opskit update available") {
		t.Fatalf("expected update notice suppressed for dev version, got:\n%s", bDev.FormatText())
	}
}

// The bundle is read-only: when git does not answer it reports that plainly and leaves the project
// slug empty instead of presenting the folder name as the project.
func TestContextBundleReportsUnknownProjectWhenGitDoesNotAnswer(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "folder-name")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir()) // git cannot start

	b, err := contextbundle.Build(context.Background(), contextbundle.Options{Version: "0.1.0-test", RepoRoot: repoDir})
	if err != nil {
		t.Fatalf("Build must still succeed: %v", err)
	}
	if b.ProjectSlug != "" {
		t.Fatalf("ProjectSlug = %q; a git that did not answer must not become the folder name", b.ProjectSlug)
	}
	warnings := strings.Join(b.Warnings, "\n")
	if !strings.Contains(warnings, "git did not answer") || !strings.Contains(warnings, "ALL projects") {
		t.Fatalf("expected a warning naming the unanswered git and that shown items span all projects, got %v", b.Warnings)
	}
}
