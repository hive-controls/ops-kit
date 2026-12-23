package enroll

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func testResolver(t *testing.T) paths.Resolver {
	t.Helper()
	cfgDir := filepath.Join(t.TempDir(), "ops-kit-cfg")
	dataDir := filepath.Join(t.TempDir(), "ops-kit-data")
	return paths.Resolver{
		GOOS: "linux",
		HomeDir: func() (string, error) {
			return "/Users/example", nil
		},
		LookupEnv: func(key string) (string, bool) {
			switch key {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}
}

func TestEnrollRepoDefaultsAndPublicRepo(t *testing.T) {
	repo := t.TempDir()
	// Create .git/info directory to verify EnrollRepo never mutates .git/info/exclude.
	gitInfoDir := filepath.Join(repo, ".git", "info")
	if err := os.MkdirAll(gitInfoDir, 0o755); err != nil {
		t.Fatalf("mkdir .git/info: %v", err)
	}

	target, err := EnrollRepo(repo, EnrollOptions{})
	if err != nil {
		t.Fatalf("EnrollRepo default failed: %v", err)
	}
	wantPath := filepath.Join(repo, ".opskit.yaml")
	if target != wantPath {
		t.Fatalf("target path = %q, want %q", target, wantPath)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read .opskit.yaml: %v", err)
	}
	cfg, err := formats.LoadOpskitYAML(raw)
	if err != nil {
		t.Fatalf("LoadOpskitYAML: %v", err)
	}
	if cfg.Version != 1 || cfg.Profile != "standard" || cfg.PublicRepo || cfg.Projection != "" {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	// Refuses overwrite without Force.
	if _, err := EnrollRepo(repo, EnrollOptions{Profile: "team"}); err == nil {
		t.Fatal("expected EnrollRepo to refuse overwriting existing .opskit.yaml without Force")
	}
	afterRefusal, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if string(afterRefusal) != string(raw) {
		t.Fatalf("file mutated despite refusal:\ngot:\n%s\nwant:\n%s", afterRefusal, raw)
	}

	// Force overwrite with public_repo: true and packs.
	_, err = EnrollRepo(repo, EnrollOptions{
		Profile:    "team",
		PublicRepo: true,
		Packs:      []string{"sprints", "playbooks"},
		Force:      true,
	})
	if err != nil {
		t.Fatalf("EnrollRepo force failed: %v", err)
	}
	raw2, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read forced .opskit.yaml: %v", err)
	}
	cfg2, err := formats.LoadOpskitYAML(raw2)
	if err != nil {
		t.Fatalf("LoadOpskitYAML after force: %v", err)
	}
	// A public repository is enrolled with projection: local, so opskit's rules go to untracked
	// local files from the first sync.
	if cfg2.Profile != "team" || !cfg2.PublicRepo || cfg2.Projection != "local" || len(cfg2.Packs) != 2 {
		t.Fatalf("unexpected forced config: %+v", cfg2)
	}

	// Verify 0600 backup was written.
	backups, err := filepath.Glob(target + ".bak-*")
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected 1 backup file, got %v (err=%v)", backups, err)
	}
	info, err := os.Stat(backups[0])
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("backup perm = %o, want 0600", info.Mode().Perm())
	}

	// Force overwrite with BackupDir keeps repo clean of .bak-* files.
	backupDir := filepath.Join(t.TempDir(), "backups")
	_, err = EnrollRepo(repo, EnrollOptions{
		Profile:    "solo",
		PublicRepo: false,
		Force:      true,
		BackupDir:  backupDir,
	})
	if err != nil {
		t.Fatalf("EnrollRepo force with BackupDir failed: %v", err)
	}
	repoBackups, _ := filepath.Glob(target + ".bak-*")
	if len(repoBackups) != 1 {
		t.Fatalf("expected no additional repo-root backup when BackupDir is set, got %v", repoBackups)
	}
	centralBackups, err := filepath.Glob(filepath.Join(backupDir, "*-.opskit.yaml.bak-*"))
	if err != nil || len(centralBackups) != 1 {
		t.Fatalf("expected 1 centralized backup in %s, got %v (err=%v)", backupDir, centralBackups, err)
	}

	// Verify .git/info/exclude was NOT touched by internal/enroll.
	if _, err := os.Stat(filepath.Join(gitInfoDir, "exclude")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .git/info/exclude to remain untouched, stat err=%v", err)
	}
}

func TestEnrollRepoRejectsInvalidInputs(t *testing.T) {
	repo := t.TempDir()

	if _, err := EnrollRepo(repo, EnrollOptions{Profile: "enterprise"}); err == nil {
		t.Fatal("expected invalid profile to fail schema validation")
	}
	if _, err := os.Stat(filepath.Join(repo, ".opskit.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no .opskit.yaml on validation failure, stat err=%v", err)
	}

	if _, err := EnrollRepo(repo, EnrollOptions{Packs: []string{"INVALID_PACK"}}); err == nil {
		t.Fatal("expected invalid pack name to fail schema validation")
	}
	if _, err := EnrollRepo("", EnrollOptions{}); err == nil {
		t.Fatal("expected empty repoRoot to fail")
	}
	if _, err := EnrollRepo(filepath.Join(repo, "missing"), EnrollOptions{}); err == nil {
		t.Fatal("expected missing repoRoot to fail")
	}
	filePath := filepath.Join(repo, "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if _, err := EnrollRepo(filePath, EnrollOptions{}); err == nil {
		t.Fatal("expected non-directory repoRoot to fail")
	}
}

func TestProfileServiceInitLoadAndForce(t *testing.T) {
	res := testResolver(t)
	svc := NewProfileService(res)

	if _, _, err := svc.LoadProfile(); err == nil {
		t.Fatal("expected LoadProfile to fail when profile.yaml is missing")
	}

	if _, err := svc.InitProfile("unknown", false); err == nil {
		t.Fatal("expected invalid default profile to fail schema validation")
	}

	profilePath, err := svc.InitProfile("", false)
	if err != nil {
		t.Fatalf("InitProfile default failed: %v", err)
	}

	cfg, loadedPath, err := svc.LoadProfile()
	if err != nil {
		t.Fatalf("LoadProfile failed: %v", err)
	}
	if loadedPath != profilePath {
		t.Fatalf("loadedPath = %q, want %q", loadedPath, profilePath)
	}
	if cfg.Version != 1 || cfg.DefaultProfile != "standard" {
		t.Fatalf("unexpected profile config: %+v", cfg)
	}
	opskitMCP, ok := cfg.MCPs["opskit"]
	if !ok || opskitMCP.Command != "opskit" || len(opskitMCP.Args) != 1 || opskitMCP.Args[0] != "mcp" {
		t.Fatalf("unexpected default opskit MCP entry: %+v", cfg.MCPs)
	}

	if _, err := svc.InitProfile("team", false); err == nil {
		t.Fatal("expected InitProfile to refuse overwrite without force")
	}
	if _, err := svc.InitProfile("team", true); err != nil {
		t.Fatalf("InitProfile force failed: %v", err)
	}
	cfg2, _, err := svc.LoadProfile()
	if err != nil {
		t.Fatalf("LoadProfile after force failed: %v", err)
	}
	if cfg2.DefaultProfile != "team" {
		t.Fatalf("DefaultProfile = %q, want team", cfg2.DefaultProfile)
	}
}

func TestProfileServiceSetHarnessAndSetMCPPreservesCommentsAndValidates(t *testing.T) {
	res := testResolver(t)
	svc := NewProfileService(res)

	profilePath, err := res.ProfilePath()
	if err != nil {
		t.Fatalf("ProfilePath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}

	seed := `# Machine-global ops-kit profile
version: 1
default_profile: standard # keep inline comment
cockpit_url: https://cockpit.example.com
harnesses:
  # existing user harness comment
  codex:
    enabled: true
mcps:
  # keep existing mcp comment
  opskit:
    command: opskit
    args:
      - mcp
`
	if err := os.WriteFile(profilePath, []byte(seed), 0o600); err != nil {
		t.Fatalf("write seed profile.yaml: %v", err)
	}

	if err := svc.SetHarness("claude", true, "/Users/example/.claude.json"); err != nil {
		t.Fatalf("SetHarness claude failed: %v", err)
	}
	if err := svc.SetHarness("codex", false, ""); err != nil {
		t.Fatalf("SetHarness codex failed: %v", err)
	}

	enabled := true
	if err := svc.SetMCP("github", formats.MCPServerSpec{
		Command: "npx",
		Args:    []string{"-y", "@modelcontextprotocol/server-github"},
		EnvRefs: map[string]string{
			"GITHUB_PERSONAL_ACCESS_TOKEN": "env.GITHUB_TOKEN",
		},
		Enabled: &enabled,
	}); err != nil {
		t.Fatalf("SetMCP github failed: %v", err)
	}

	// Verify schema validation rejects invalid MCP name and plaintext secret.
	if err := svc.SetMCP("bad/name", formats.MCPServerSpec{Command: "echo"}); err == nil {
		t.Fatal("expected invalid MCP name to fail schema validation")
	}
	fakeSecret := "ghp_" + "plaintextsecretvalue123456"
	if err := svc.SetMCP("leaky", formats.MCPServerSpec{
		Command: "echo",
		EnvRefs: map[string]string{"TOKEN": fakeSecret},
	}); err == nil {
		t.Fatal("expected plaintext secret in env_refs to fail schema validation")
	}
	if err := svc.SetHarness("", true, ""); err == nil {
		t.Fatal("expected empty harness name to fail")
	}
	if err := svc.SetMCP("", formats.MCPServerSpec{Command: "echo"}); err == nil {
		t.Fatal("expected empty mcp name to fail")
	}

	raw, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatalf("read patched profile.yaml: %v", err)
	}
	text := string(raw)
	for _, comment := range []string{
		"# Machine-global ops-kit profile",
		"# keep inline comment",
		"# existing user harness comment",
		"# keep existing mcp comment",
	} {
		if !strings.Contains(text, comment) {
			t.Fatalf("lost comment %q in patched profile.yaml:\n%s", comment, text)
		}
	}

	cfg, _, err := svc.LoadProfile()
	if err != nil {
		t.Fatalf("LoadProfile after patches failed: %v", err)
	}
	if cfg.CockpitURL != "https://cockpit.example.com" {
		t.Fatalf("CockpitURL = %q, want preserved", cfg.CockpitURL)
	}
	if !cfg.Harnesses["claude"].Enabled || cfg.Harnesses["claude"].ConfigPath != "/Users/example/.claude.json" {
		t.Fatalf("unexpected claude harness: %+v", cfg.Harnesses["claude"])
	}
	if cfg.Harnesses["codex"].Enabled || cfg.Harnesses["codex"].ConfigPath != "" {
		t.Fatalf("unexpected codex harness: %+v", cfg.Harnesses["codex"])
	}
	if cfg.MCPs["opskit"].Command != "opskit" {
		t.Fatalf("opskit MCP lost: %+v", cfg.MCPs)
	}
	if cfg.MCPs["github"].EnvRefs["GITHUB_PERSONAL_ACCESS_TOKEN"] != "env.GITHUB_TOKEN" {
		t.Fatalf("unexpected github MCP: %+v", cfg.MCPs["github"])
	}
}

func TestProfileServiceSetMissingProfileErrors(t *testing.T) {
	svc := NewProfileService(testResolver(t))
	if err := svc.SetHarness("claude", true, ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for SetHarness on missing profile, got %v", err)
	}
	if err := svc.SetMCP("demo", formats.MCPServerSpec{Command: "echo"}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for SetMCP on missing profile, got %v", err)
	}
}

func TestContentAndEnrollDenylistClean(t *testing.T) {
	for _, rel := range []string{".", filepath.Join("..", "..", "content")} {
		findings, err := denylist.ScanDir(rel, denylist.Options{StrictCredentials: true})
		if err != nil {
			t.Fatalf("ScanDir(%q): %v", rel, err)
		}
		if len(findings) != 0 {
			t.Fatalf("unexpected denylist findings in %q: %+v", rel, findings)
		}
	}
}

func TestProfileServiceRegisterOverlayPreservesComments(t *testing.T) {
	t.Parallel()

	res := testResolver(t)
	profPath, err := res.ProfilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(profPath), 0o755); err != nil {
		t.Fatal(err)
	}

	initial := `# operator profile
version: 1
# overlays header
overlays:
  # existing item head
  - name: primary-fleet # inline name comment
    path: /tmp/old-primary # inline path comment
    enabled: true
    # existing item foot
`
	if err := os.WriteFile(profPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := NewProfileService(res)
	en := true
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name:    "team-fleet",
		Path:    "overlays/team-fleet",
		Enabled: &en,
	}); err != nil {
		t.Fatalf("RegisterOverlay append: %v", err)
	}

	afterAppend, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# operator profile",
		"# overlays header",
		"# existing item head",
		"# inline name comment",
		"# inline path comment",
		"# existing item foot",
	} {
		if !strings.Contains(string(afterAppend), want) {
			t.Fatalf("expected comment %q preserved after appending second overlay, got:\n%s", want, string(afterAppend))
		}
	}

	// Now update primary-fleet in place without enabled (managed key removal + inline comment retention).
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name: "primary-fleet",
		Path: "/tmp/new-primary",
	}); err != nil {
		t.Fatalf("RegisterOverlay in-place update: %v", err)
	}

	afterUpdate, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# operator profile",
		"# overlays header",
		"# existing item head",
		"# inline name comment",
		"# inline path comment",
		"# existing item foot",
		"/tmp/new-primary",
		"team-fleet",
	} {
		if !strings.Contains(string(afterUpdate), want) {
			t.Fatalf("expected %q preserved/updated after in-place RegisterOverlay, got:\n%s", want, string(afterUpdate))
		}
	}

	prof, err := formats.LoadProfileYAML(afterUpdate)
	if err != nil {
		t.Fatalf("LoadProfileYAML after update: %v", err)
	}
	if len(prof.Overlays) != 2 || prof.Overlays[0].Path != "/tmp/new-primary" || prof.Overlays[0].Enabled != nil {
		t.Fatalf("unexpected overlays after in-place update: %+v", prof.Overlays)
	}
}

func TestProfileServiceRegisterOverlayTrustPreservationAndGuard(t *testing.T) {
	t.Parallel()

	res := testResolver(t)
	profPath, err := res.ProfilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(profPath), 0o755); err != nil {
		t.Fatal(err)
	}

	initial := `# operator profile
version: 1
overlays:
  # trusted overlay comment
  - name: trusted-fleet # inline name
    path: /tmp/trusted-old # inline path
    enabled: true
    trusted_adopt_rules: true # keep trust comment
  - name: untrusted-fleet
    path: /tmp/untrusted
`
	if err := os.WriteFile(profPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := NewProfileService(res)

	// 1. Unguarded attempt to grant TrustedAdoptRules on new overlay must fail.
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name:              "new-fleet",
		Path:              "/tmp/new",
		TrustedAdoptRules: true,
	}); err == nil || !strings.Contains(err.Error(), "SetOverlayTrust") {
		t.Fatalf("expected unguarded new overlay trust grant to fail directing to SetOverlayTrust, got %v", err)
	}

	// 2. Unguarded attempt to grant TrustedAdoptRules on existing untrusted overlay must fail.
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name:              "untrusted-fleet",
		Path:              "/tmp/untrusted",
		TrustedAdoptRules: true,
	}); err == nil || !strings.Contains(err.Error(), "SetOverlayTrust") {
		t.Fatalf("expected unguarded existing overlay trust grant to fail directing to SetOverlayTrust, got %v", err)
	}

	// 3. Routine re-registration (TrustedAdoptRules == false) MUST preserve trusted_adopt_rules: true and comments.
	en := true
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name:    "trusted-fleet",
		Path:    "/tmp/trusted-new",
		Enabled: &en,
	}); err != nil {
		t.Fatalf("routine re-registration failed: %v", err)
	}

	raw, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# trusted overlay comment",
		"# inline name",
		"# inline path",
		"# keep trust comment",
		"/tmp/trusted-new",
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("lost %q after routine re-registration:\n%s", want, string(raw))
		}
	}
	cfg, _, err := svc.LoadProfile()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Overlays[0].TrustedAdoptRules || cfg.Overlays[0].Path != "/tmp/trusted-new" {
		t.Fatalf("expected trusted_adopt_rules preserved on trusted-fleet, got %+v", cfg.Overlays[0])
	}
	if cfg.Overlays[1].TrustedAdoptRules {
		t.Fatalf("untrusted-fleet must remain untrusted, got %+v", cfg.Overlays[1])
	}

	// 4. Re-registering an already-trusted overlay with TrustedAdoptRules: true succeeds without error.
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{
		Name:              "trusted-fleet",
		Path:              "/tmp/trusted-newer",
		Enabled:           &en,
		TrustedAdoptRules: true,
	}); err != nil {
		t.Fatalf("re-registering already trusted overlay failed: %v", err)
	}
	cfg, _, err = svc.LoadProfile()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Overlays[0].TrustedAdoptRules || cfg.Overlays[0].Path != "/tmp/trusted-newer" {
		t.Fatalf("expected trusted-fleet updated and still trusted, got %+v", cfg.Overlays[0])
	}
}

func TestProfileServiceSetOverlayTrustFailClosedAndRevoke(t *testing.T) {
	t.Parallel()

	res := testResolver(t)
	profPath, err := res.ProfilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(profPath), 0o755); err != nil {
		t.Fatal(err)
	}

	initial := `# operator profile
version: 1
overlays:
  # my fleet comment
  - name: my-fleet # keep inline
    path: /tmp/my-fleet # keep path comment
    enabled: true
  - name: sibling-fleet
    path: /tmp/sibling
`
	if err := os.WriteFile(profPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := NewProfileService(res)
	svc.isAgentAncestor = func() (bool, string) { return false, "" }

	// Fail closed when !interactiveTTY.
	if _, err := svc.SetOverlayTrust("my-fleet", true, false); err == nil || !strings.Contains(err.Error(), "not a terminal") {
		t.Fatalf("expected non-TTY SetOverlayTrust(true) to fail closed, got %v", err)
	}

	// Fail closed when agent ancestor is detected (even with interactiveTTY=true).
	svc.isAgentAncestor = func() (bool, string) { return true, "claude" }
	if _, err := svc.SetOverlayTrust("my-fleet", true, true); err == nil || !strings.Contains(err.Error(), "claude") {
		t.Fatalf("expected agent-ancestor SetOverlayTrust(true) to fail closed, got %v", err)
	}

	// Verify profile.yaml was not modified on refusals.
	afterRefusal, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRefusal) != initial {
		t.Fatalf("profile.yaml mutated despite refusal:\n%s", string(afterRefusal))
	}

	// Grant trust when interactiveTTY=true and no agent ancestor.
	svc.isAgentAncestor = func() (bool, string) { return false, "" }
	if _, err := svc.SetOverlayTrust("my-fleet", true, true); err != nil {
		t.Fatalf("SetOverlayTrust(true) failed: %v", err)
	}

	cfg, _, err := svc.LoadProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Overlays) != 2 || !cfg.Overlays[0].TrustedAdoptRules || cfg.Overlays[0].Path != "/tmp/my-fleet" || cfg.Overlays[0].Enabled == nil || !*cfg.Overlays[0].Enabled {
		t.Fatalf("unexpected overlays after trust grant: %+v", cfg.Overlays)
	}
	if cfg.Overlays[1].TrustedAdoptRules {
		t.Fatalf("sibling overlay should remain untrusted: %+v", cfg.Overlays[1])
	}

	// Verify 0600 backup created in <data-dir>/backups.
	dataDir, err := res.DataDir()
	if err != nil {
		t.Fatal(err)
	}
	backups, err := filepath.Glob(filepath.Join(dataDir, "backups", "*-profile.yaml.bak-*"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected 1 backup in %s, got %v (err=%v)", filepath.Join(dataDir, "backups"), backups, err)
	}
	if info, err := os.Stat(backups[0]); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("backup perm = %o, want 0600", info.Mode().Perm())
	}

	// Revoke trust (succeeds cleanly, removes trusted_adopt_rules key, preserves path/enabled/comments).
	svc.isAgentAncestor = func() (bool, string) { return true, "claude" }
	if _, err := svc.SetOverlayTrust("my-fleet", false, false); err != nil {
		t.Fatalf("SetOverlayTrust(false) revoke failed: %v", err)
	}
	rawRevoked, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawRevoked), "trusted_adopt_rules") {
		t.Fatalf("expected trusted_adopt_rules key removed on revocation:\n%s", string(rawRevoked))
	}
	for _, want := range []string{"# operator profile", "# my fleet comment", "# keep inline", "# keep path comment", "/tmp/my-fleet"} {
		if !strings.Contains(string(rawRevoked), want) {
			t.Fatalf("lost %q on SetOverlayTrust(false):\n%s", want, string(rawRevoked))
		}
	}
	cfgRevoked, _, err := svc.LoadProfile()
	if err != nil {
		t.Fatal(err)
	}
	if cfgRevoked.Overlays[0].TrustedAdoptRules || cfgRevoked.Overlays[0].Enabled == nil || !*cfgRevoked.Overlays[0].Enabled {
		t.Fatalf("unexpected overlay state after revoke: %+v", cfgRevoked.Overlays[0])
	}

	// Error paths: empty name, unknown overlay, missing profile.
	if _, err := svc.SetOverlayTrust(" ", false, false); err == nil {
		t.Fatal("expected empty overlay name to fail")
	}
	if _, err := svc.SetOverlayTrust("missing-fleet", true, true); err == nil {
		t.Fatal("expected unknown overlay name to fail")
	}
	missingSvc := NewProfileService(testResolver(t))
	missingSvc.isAgentAncestor = func() (bool, string) { return false, "" }
	if _, err := missingSvc.SetOverlayTrust("my-fleet", true, true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist on missing profile, got %v", err)
	}
}
