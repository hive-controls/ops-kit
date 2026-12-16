package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

func runInventoryTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestCollectNodeInventoryReadOnlyAndZeroSecrets(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	overlayDir := filepath.Join(tmp, "my-fleet")
	missingOverlayDir := filepath.Join(tmp, "missing-fleet")
	repoAlpha := filepath.Join(tmp, "repo-alpha")
	repoGone := filepath.Join(tmp, "repo-gone")

	for _, d := range []string{homeDir, cfgDir, dataDir, overlayDir, repoAlpha, repoGone} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Initialize git repo for overlayDir so HeadCommit is populated.
	runInventoryTestGit(t, overlayDir, "init")
	runInventoryTestGit(t, overlayDir, "config", "user.email", "example@example.invalid")
	runInventoryTestGit(t, overlayDir, "config", "user.name", "Example User")
	if err := os.WriteFile(filepath.Join(overlayDir, "README.md"), []byte("# Overlay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runInventoryTestGit(t, overlayDir, "add", "README.md")
	runInventoryTestGit(t, overlayDir, "commit", "-m", "initial overlay commit")
	wantHead := runInventoryTestGit(t, overlayDir, "rev-parse", "--short", "HEAD")

	// Write profile.yaml with one active trusted git overlay and one disabled missing overlay.
	profileYAML := `version: 1
cockpit:
  machine_id: ws-example-01
overlays:
  - name: my-fleet
    path: ` + overlayDir + `
    enabled: true
    trusted_adopt_rules: true
  - name: missing-fleet
    path: ` + missingOverlayDir + `
    enabled: false
`
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write sensitive files that CollectNodeInventory must never surface.
	const sentinelSecretRef = "SENTINEL_NEVER_INVENTORIED_SECRET"
	const sentinelToken = "sentinel-daemon-token-value"
	if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte("version: 1\nsecrets:\n  "+sentinelSecretRef+": env."+sentinelSecretRef+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "daemon.token"), []byte(sentinelToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write update-check.json.
	if err := WriteUpdateCheck(dataDir, UpdateCheckState{
		Version:         1,
		CheckedAt:       "2026-12-04T10:00:00Z",
		CurrentVersion:  "v0.1.0",
		LatestVersion:   "v0.2.0",
		ReleaseURL:      "https://github.com/hive-controls/ops-kit/releases/tag/v0.2.0",
		UpdateAvailable: true,
	}); err != nil {
		t.Fatalf("WriteUpdateCheck: %v", err)
	}

	// Register repos in repos.json, then remove repoGone.
	ctx := context.Background()
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{
		Root:       repoAlpha,
		Slug:       "repo-alpha",
		Projection: "local",
		PublicRepo: true,
		UpdatedAt:  "2026-12-04T09:00:00Z",
	}); err != nil {
		t.Fatalf("repos.Upsert repoAlpha: %v", err)
	}
	if _, err := repos.Upsert(ctx, dataDir, repos.Entry{
		Root:       repoGone,
		Slug:       "repo-gone",
		Projection: "committed",
		UpdatedAt:  "2026-12-04T09:05:00Z",
	}); err != nil {
		t.Fatalf("repos.Upsert repoGone: %v", err)
	}
	if err := os.RemoveAll(repoGone); err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC)
	res := paths.Resolver{
		GOOS:      runtime.GOOS,
		HomeDir:   func() (string, error) { return homeDir, nil },
		LookupEnv: func(string) (string, bool) { return "", false },
	}

	inv := CollectNodeInventory(ctx, InventoryOptions{
		DataDir:       dataDir,
		ConfigDir:     cfgDir,
		OpskitVersion: "v0.1.0",
		Commit:        "abc1234",
		Resolver:      res,
		Now:           func() time.Time { return fixedNow },
	})

	if inv.Version != 1 {
		t.Fatalf("Version = %d, want 1", inv.Version)
	}
	if inv.MachineID != "ws-example-01" {
		t.Fatalf("MachineID = %q, want ws-example-01", inv.MachineID)
	}
	if inv.OpskitVersion != "v0.1.0" || inv.Commit != "abc1234" {
		t.Fatalf("unexpected build metadata: version=%q commit=%q", inv.OpskitVersion, inv.Commit)
	}
	if inv.OS != runtime.GOOS || inv.Arch != runtime.GOARCH {
		t.Fatalf("unexpected platform: os=%q arch=%q", inv.OS, inv.Arch)
	}
	if inv.CollectedAt != "2026-12-04T12:30:00Z" {
		t.Fatalf("CollectedAt = %q, want 2026-12-04T12:30:00Z", inv.CollectedAt)
	}
	if inv.UpdateCheck == nil || !inv.UpdateCheck.UpdateAvailable || inv.UpdateCheck.LatestVersion != "v0.2.0" {
		t.Fatalf("unexpected UpdateCheck: %+v", inv.UpdateCheck)
	}
	if len(inv.Overlays) != 2 {
		t.Fatalf("Overlays len = %d, want 2: %+v", len(inv.Overlays), inv.Overlays)
	}
	if inv.Overlays[0].Name != "my-fleet" || !inv.Overlays[0].Enabled || !inv.Overlays[0].TrustedAdoptRules || !inv.Overlays[0].Exists || inv.Overlays[0].HeadCommit != wantHead {
		t.Fatalf("unexpected Overlays[0]: %+v (wantHead=%q)", inv.Overlays[0], wantHead)
	}
	if inv.Overlays[1].Name != "missing-fleet" || inv.Overlays[1].Enabled || inv.Overlays[1].Exists || inv.Overlays[1].HeadCommit != "" {
		t.Fatalf("unexpected Overlays[1]: %+v", inv.Overlays[1])
	}
	if len(inv.Repos) != 2 {
		t.Fatalf("Repos len = %d, want 2: %+v", len(inv.Repos), inv.Repos)
	}

	bySlug := make(map[string]RepoInventory, len(inv.Repos))
	for _, r := range inv.Repos {
		bySlug[r.Slug] = r
	}
	if !bySlug["repo-alpha"].Exists || bySlug["repo-alpha"].Projection != "local" || !bySlug["repo-alpha"].PublicRepo {
		t.Fatalf("unexpected repo-alpha inventory: %+v", bySlug["repo-alpha"])
	}
	if bySlug["repo-gone"].Exists || bySlug["repo-gone"].Projection != "committed" {
		t.Fatalf("unexpected repo-gone inventory: %+v", bySlug["repo-gone"])
	}

	encoded, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("json.Marshal(inv): %v", err)
	}
	if strings.Contains(string(encoded), sentinelSecretRef) || strings.Contains(string(encoded), sentinelToken) {
		t.Fatalf("inventory JSON leaked secret material: %s", string(encoded))
	}
}

func TestCollectNodeInventoryRejectsSymlinks(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	outsideDir := filepath.Join(tmp, "outside")
	for _, d := range []string{cfgDir, dataDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Symlinked update-check.json must be ignored.
	outsideUpdate := filepath.Join(outsideDir, "update-check.json")
	if err := os.WriteFile(outsideUpdate, []byte(`{"version":1,"checked_at":"2026-12-04T00:00:00Z","latest_version":"v9.9.9","update_available":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideUpdate, filepath.Join(dataDir, UpdateCheckFilename)); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	// Symlinked overlay and repo roots must report Exists=false.
	realOverlay := filepath.Join(outsideDir, "real-overlay")
	if err := os.MkdirAll(realOverlay, 0o755); err != nil {
		t.Fatal(err)
	}
	symOverlay := filepath.Join(tmp, "sym-overlay")
	if err := os.Symlink(realOverlay, symOverlay); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: sym\n    path: "+symOverlay+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	realRepo := filepath.Join(outsideDir, "real-repo")
	if err := os.MkdirAll(realRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	symRepo := filepath.Join(tmp, "sym-repo")
	if err := os.Symlink(realRepo, symRepo); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, repos.RegistryFilename), []byte(`{"version":1,"repos":[{"root":"`+filepath.ToSlash(symRepo)+`","slug":"sym-repo","updated_at":"2026-12-04T00:00:00Z"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	inv := CollectNodeInventory(context.Background(), InventoryOptions{
		DataDir:   dataDir,
		ConfigDir: cfgDir,
		MachineID: "ws-symlink-test",
	})
	if inv.UpdateCheck != nil {
		t.Fatalf("expected symlinked update-check.json to be ignored, got %+v", inv.UpdateCheck)
	}
	if len(inv.Overlays) != 1 || inv.Overlays[0].Exists || inv.Overlays[0].HeadCommit != "" {
		t.Fatalf("expected symlinked overlay to report Exists=false, got %+v", inv.Overlays)
	}
	if len(inv.Repos) != 1 || inv.Repos[0].Exists {
		t.Fatalf("expected symlinked repo to report Exists=false, got %+v", inv.Repos)
	}
}

func TestWakeHubInventoryEndpointAuthMethodsAndProvider(t *testing.T) {
	const token = "inv-bearer-token"
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteUpdateCheck(dataDir, UpdateCheckState{
		Version:         1,
		CheckedAt:       "2026-12-04T11:00:00Z",
		CurrentVersion:  "v0.1.0",
		LatestVersion:   "v0.1.5",
		UpdateAvailable: true,
	}); err != nil {
		t.Fatal(err)
	}

	hub := NewWakeHub(token, "node-example-1")
	hub.SetBuildInfo("v0.1.0", "deadbeef", "/usr/local/bin/opskit", "sha256-test")
	hub.SetInventoryConfig(dataDir, cfgDir)
	handler := hub.Handler("127.0.0.1:8080")

	// 1. Missing and invalid bearer tokens rejected with 401.
	for _, hdr := range []string{"", "Bearer wrong-token"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/inventory", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q status = %d, want 401", hdr, rec.Code)
		}
	}

	// 2. DNS rebinding / browser Origin rejected with 403.
	reqBadOrigin := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/inventory", nil)
	reqBadOrigin.Header.Set("Authorization", "Bearer "+token)
	reqBadOrigin.Header.Set("Origin", "https://evil.example")
	recBadOrigin := httptest.NewRecorder()
	handler.ServeHTTP(recBadOrigin, reqBadOrigin)
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("Origin status = %d, want 403", recBadOrigin.Code)
	}

	// 3. Non-GET rejected with 405.
	reqPost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/v1/inventory", nil)
	reqPost.Header.Set("Authorization", "Bearer "+token)
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", recPost.Code)
	}

	// 4. Valid GET returns 200 application/json with collected inventory.
	reqOK := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/inventory", nil)
	reqOK.Header.Set("Authorization", "Bearer "+token)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("GET /v1/inventory status = %d, want 200 (body=%q)", recOK.Code, recOK.Body.String())
	}
	if ct := recOK.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var got NodeInventory
	if err := json.Unmarshal(recOK.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode NodeInventory: %v", err)
	}
	if got.Version != 1 || got.MachineID != "node-example-1" || got.OpskitVersion != "v0.1.0" || got.Commit != "deadbeef" {
		t.Fatalf("unexpected NodeInventory payload: %+v", got)
	}
	if got.UpdateCheck == nil || got.UpdateCheck.LatestVersion != "v0.1.5" {
		t.Fatalf("expected UpdateCheck in /v1/inventory response, got %+v", got.UpdateCheck)
	}

	// 5. Custom InventoryProvider overrides default collector cleanly.
	hub.SetInventoryProvider(func(context.Context) NodeInventory {
		return NodeInventory{
			Version:     1,
			MachineID:   "custom-provider-node",
			OS:          "linux",
			Arch:        "amd64",
			CollectedAt: "2026-12-04T13:00:00Z",
		}
	})
	recCustom := httptest.NewRecorder()
	handler.ServeHTTP(recCustom, reqOK)
	if recCustom.Code != http.StatusOK {
		t.Fatalf("custom GET /v1/inventory status = %d, want 200", recCustom.Code)
	}
	var gotCustom NodeInventory
	if err := json.Unmarshal(recCustom.Body.Bytes(), &gotCustom); err != nil {
		t.Fatalf("decode custom NodeInventory: %v", err)
	}
	if gotCustom.MachineID != "custom-provider-node" {
		t.Fatalf("expected custom provider MachineID, got %+v", gotCustom)
	}
}

func TestDaemonNewWiresInventoryConfigAndRelativeOverlays(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	otherCfgDir := filepath.Join(tmp, "other-cfg")
	otherDataDir := filepath.Join(tmp, "other-data")
	relOverlayDir := filepath.Join(cfgDir, "overlays", "team-fleet")
	repoDir := filepath.Join(tmp, "enrolled-repo")

	for _, d := range []string{homeDir, cfgDir, dataDir, otherCfgDir, otherDataDir, relOverlayDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Point process env elsewhere to prove daemon.New uses opts.ConfigDir and opts.DataDir.
	t.Setenv("OPSKIT_CONFIG_DIR", otherCfgDir)
	t.Setenv("OPSKIT_DATA_DIR", otherDataDir)

	profileYAML := `version: 1
cockpit:
  machine_id: ws-daemon-inv-01
overlays:
  - name: team-fleet
    path: overlays/team-fleet
    enabled: true
`
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := repos.Upsert(context.Background(), dataDir, repos.Entry{
		Root:       repoDir,
		Slug:       "enrolled-repo",
		Projection: "local",
		UpdatedAt:  "2026-12-04T12:00:00Z",
	}); err != nil {
		t.Fatalf("repos.Upsert: %v", err)
	}

	d, err := New(Options{
		DataDir:            dataDir,
		ConfigDir:          cfgDir,
		HomeDir:            homeDir,
		BuildVersion:       "v0.2.0",
		BuildCommit:        "cafebabe",
		SkipWakeHTTPListen: true,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if d.wakeHub == nil {
		t.Fatal("expected daemon.New to initialize wakeHub")
	}
	const tok = "daemon-new-inv-token"
	d.wakeHub.setToken(tok)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/inventory", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	d.wakeHub.Handler("127.0.0.1:8080").ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/inventory status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}

	var inv NodeInventory
	if err := json.Unmarshal(rec.Body.Bytes(), &inv); err != nil {
		t.Fatalf("decode NodeInventory: %v", err)
	}
	if inv.MachineID != "ws-daemon-inv-01" || inv.OpskitVersion != "v0.2.0" || inv.Commit != "cafebabe" {
		t.Fatalf("unexpected inventory header: %+v", inv)
	}
	if len(inv.Overlays) != 1 || inv.Overlays[0].Name != "team-fleet" || !inv.Overlays[0].Exists || inv.Overlays[0].Path != relOverlayDir {
		t.Fatalf("expected relative overlay resolved against opts.ConfigDir (%s), got %+v", relOverlayDir, inv.Overlays)
	}
	if len(inv.Repos) != 1 || inv.Repos[0].Slug != "enrolled-repo" || !inv.Repos[0].Exists {
		t.Fatalf("expected enrolled-repo from opts.DataDir, got %+v", inv.Repos)
	}
}
