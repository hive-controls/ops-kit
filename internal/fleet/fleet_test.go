package fleet

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/enroll"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type testEnv struct {
	root    string
	home    string
	cfgDir  string
	dataDir string
	res     paths.Resolver
}

func newTestEnv(t *testing.T) testEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	for _, d := range []string{home, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := paths.Resolver{
		GOOS: "linux",
		HomeDir: func() (string, error) {
			return home, nil
		},
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "HOME", "USERPROFILE":
				return home, true
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}
	return testEnv{root: root, home: home, cfgDir: cfgDir, dataDir: dataDir, res: res}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Example User",
		"GIT_AUTHOR_EMAIL=example@example.com",
		"GIT_COMMITTER_NAME=Example User",
		"GIT_COMMITTER_EMAIL=example@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

// initBareOverlayRepo creates a bare repo with an initial commit populated from files
// and returns (bareDir, workDir) so tests can push subsequent commits from workDir.
func initBareOverlayRepo(t *testing.T, name string, files map[string]string) (string, string) {
	t.Helper()
	base := t.TempDir()
	bareDir := filepath.Join(base, name+".git")
	workDir := filepath.Join(base, name+"-work")

	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, bareDir, "init", "--bare", "--initial-branch=main")

	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "init", "--initial-branch=main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)

	commitOverlayFiles(t, workDir, "initial overlay commit", files)
	runTestGit(t, workDir, "push", "-u", "origin", "main")
	return bareDir, workDir
}

func commitOverlayFiles(t *testing.T, workDir, msg string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		dst := filepath.Join(workDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, workDir, "add", "--", rel)
	}
	runTestGit(t, workDir, "commit", "-m", msg)
}

func TestJoinDefaultAndCustomDirAndDryRun(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	bareDir, _ := initBareOverlayRepo(t, "team-fleet", map[string]string{
		"README.md": "# Team Fleet\n",
		"fleet.yaml": `version: 1
name: team-fleet
seed:
  profile: team
  cockpit:
    api_url: https://cockpit.example.invalid
    read_token_ref: env.OPSKIT_COCKPIT_READ
  daemon:
    enabled: true
    update_check: false
  required_secrets:
    - key: OPSKIT_COCKPIT_READ
      hint: Read token for Cockpit
      ref_example: env.OPSKIT_COCKPIT_READ
live:
  packs:
    - go-dev
`,
	})

	// DryRun must not clone or create profile.yaml.
	dryRep, err := Join(ctx, JoinOptions{
		RepoURL:  bareDir,
		DryRun:   true,
		Resolver: env.res,
	})
	if err != nil {
		t.Fatalf("DryRun Join failed: %v", err)
	}
	wantDefaultDir := filepath.Join(env.dataDir, "overlays", "team-fleet")
	if !dryRep.DryRun || dryRep.Cloned || dryRep.Registered || dryRep.Dir != wantDefaultDir || dryRep.Name != "team-fleet" {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if _, err := os.Stat(wantDefaultDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create clone dir %s", wantDefaultDir)
	}
	if _, err := os.Stat(filepath.Join(env.cfgDir, "profile.yaml")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create profile.yaml")
	}

	// Real Join to default <data-dir>/overlays/<name>.
	rep, err := Join(ctx, JoinOptions{
		RepoURL:        bareDir,
		CurrentVersion: "v0.2.0",
		Resolver:       env.res,
	})
	if err != nil {
		t.Fatalf("Join default dir failed: %v", err)
	}
	if !rep.Cloned || !rep.Registered || !rep.HasFleetManifest || rep.Dir != wantDefaultDir {
		t.Fatalf("unexpected join report: %+v", rep)
	}
	if rep.DaemonEnabledHint == nil || !*rep.DaemonEnabledHint {
		t.Fatalf("expected daemon_enabled_hint=true, got %+v", rep.DaemonEnabledHint)
	}
	if len(rep.RequiredSecrets) != 1 || rep.RequiredSecrets[0].Key != "OPSKIT_COCKPIT_READ" {
		t.Fatalf("expected required_secrets surfaced, got %+v", rep.RequiredSecrets)
	}

	profBytes, err := os.ReadFile(filepath.Join(env.cfgDir, "profile.yaml"))
	if err != nil {
		t.Fatalf("read profile.yaml: %v", err)
	}
	prof, err := formats.LoadProfileYAML(profBytes)
	if err != nil {
		t.Fatalf("LoadProfileYAML: %v", err)
	}
	if prof.DefaultProfile != "team" {
		t.Fatalf("expected default_profile=team from seed, got %q", prof.DefaultProfile)
	}
	if prof.Cockpit == nil || prof.Cockpit.APIURL != "https://cockpit.example.invalid" || prof.Cockpit.ReadTokenRef != "env.OPSKIT_COCKPIT_READ" {
		t.Fatalf("expected cockpit seed applied, got %+v", prof.Cockpit)
	}
	if prof.Daemon == nil || prof.Daemon.UpdateCheck == nil || *prof.Daemon.UpdateCheck {
		t.Fatalf("expected daemon.update_check=false from seed, got %+v", prof.Daemon)
	}
	if !slices.Equal(prof.Packs, []string{"go-dev"}) {
		t.Fatalf("expected live pack go-dev applied, got %v", prof.Packs)
	}
	if len(prof.Overlays) != 1 || prof.Overlays[0].Name != "team-fleet" || prof.Overlays[0].Path != wantDefaultDir {
		t.Fatalf("unexpected overlays: %+v", prof.Overlays)
	}

	// Custom --dir and --name on a second overlay.
	bare2, _ := initBareOverlayRepo(t, "Second_Repo", map[string]string{
		"README.md": "# Second\n",
	})
	customDir := filepath.Join(env.root, "custom-workspace", "second")
	rep2, err := Join(ctx, JoinOptions{
		RepoURL:  bare2,
		Dir:      customDir,
		Name:     "custom-two",
		Resolver: env.res,
	})
	if err != nil {
		t.Fatalf("Join custom --dir failed: %v", err)
	}
	if rep2.Dir != customDir || rep2.Name != "custom-two" || rep2.HasFleetManifest {
		t.Fatalf("unexpected custom join report: %+v", rep2)
	}
	if _, err := os.Stat(filepath.Join(customDir, "README.md")); err != nil {
		t.Fatalf("expected cloned README in custom dir: %v", err)
	}
}

func TestJoinRejectsOptionInjectionAndConflicts(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	badURLs := []string{
		"",
		"   ",
		"-oProxyCommand=evil",
		"  --upload-pack=evil",
		"https://example.com/repo.git\x00evil",
		"https://example.com/repo.git\nevil",
		"ext::sh -c echo",
	}
	for _, u := range badURLs {
		if _, err := Join(ctx, JoinOptions{RepoURL: u, Resolver: env.res}); err == nil {
			t.Errorf("expected option-injection / invalid URL %q to be rejected", u)
		}
	}

	bareDir, _ := initBareOverlayRepo(t, "safe-fleet", map[string]string{"README.md": "ok\n"})
	if _, err := Join(ctx, JoinOptions{RepoURL: bareDir, Name: "../bad", Resolver: env.res}); err == nil {
		t.Fatal("expected invalid --name to be rejected")
	}

	nonEmptyDir := filepath.Join(env.root, "occupied")
	if err := os.MkdirAll(nonEmptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDir, "existing.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Join(ctx, JoinOptions{RepoURL: bareDir, Dir: nonEmptyDir, Resolver: env.res}); err == nil {
		t.Fatal("expected Join to refuse cloning over non-empty existing directory")
	}
}

func TestJoinMinVersionAndSeedPreservesUserOverrides(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	bareDir, _ := initBareOverlayRepo(t, "seed-fleet", map[string]string{
		"fleet.yaml": `version: 1
seed:
  min_opskit_version: v0.5.0
  profile: team
  cockpit:
    api_url: https://seed.example.invalid
    ingest_url: https://ingest.example.invalid
    fleet_search_default: true
  daemon:
    update_check: true
`,
	})

	// Older semver rejected.
	if _, err := Join(ctx, JoinOptions{
		RepoURL:        bareDir,
		CurrentVersion: "v0.4.9",
		Resolver:       env.res,
	}); err == nil || !strings.Contains(err.Error(), "min_opskit_version") {
		t.Fatalf("expected min_opskit_version error for v0.4.9, got %v", err)
	}

	// Pre-existing profile.yaml with user overrides and comments + trusted_adopt_rules.
	profPath := filepath.Join(env.cfgDir, "profile.yaml")
	initialYAML := `# User header comment
version: 1
default_profile: solo
cockpit:
  api_url: https://user-override.example.invalid
  fleet_search_default: false
daemon:
  update_check: false
overlays:
  - name: seed-fleet
    path: /tmp/old-path
    trusted_adopt_rules: true
`
	if err := os.WriteFile(profPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Join(ctx, JoinOptions{
		RepoURL:        bareDir,
		CurrentVersion: "v0.5.0",
		Resolver:       env.res,
	})
	if err != nil {
		t.Fatalf("Join with matching min version failed: %v", err)
	}
	if !slices.Contains(rep.SeedSkipped, "default_profile") ||
		!slices.Contains(rep.SeedSkipped, "cockpit.api_url") ||
		!slices.Contains(rep.SeedSkipped, "cockpit.fleet_search_default") ||
		!slices.Contains(rep.SeedSkipped, "daemon.update_check") {
		t.Fatalf("expected existing overrides in SeedSkipped, got %+v", rep.SeedSkipped)
	}
	if !slices.Contains(rep.SeedApplied, "cockpit.ingest_url") {
		t.Fatalf("expected unset cockpit.ingest_url applied, got %+v", rep.SeedApplied)
	}

	rawAfter, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAfter), "# User header comment") {
		t.Fatalf("expected YAML comment preserved, got:\n%s", string(rawAfter))
	}
	profAfter, err := formats.LoadProfileYAML(rawAfter)
	if err != nil {
		t.Fatal(err)
	}
	if profAfter.DefaultProfile != "solo" {
		t.Fatalf("user default_profile overwritten: %q", profAfter.DefaultProfile)
	}
	if profAfter.Cockpit.APIURL != "https://user-override.example.invalid" || profAfter.Cockpit.FleetSearchDefault {
		t.Fatalf("user cockpit overrides overwritten: %+v", profAfter.Cockpit)
	}
	if profAfter.Cockpit.IngestURL != "https://ingest.example.invalid" {
		t.Fatalf("unset cockpit.ingest_url not applied: %+v", profAfter.Cockpit)
	}
	if profAfter.Daemon == nil || profAfter.Daemon.UpdateCheck == nil || *profAfter.Daemon.UpdateCheck {
		t.Fatalf("user daemon.update_check=false overwritten: %+v", profAfter.Daemon)
	}
	if len(profAfter.Overlays) != 1 || !profAfter.Overlays[0].TrustedAdoptRules {
		t.Fatalf("expected trusted_adopt_rules preserved on re-register, got %+v", profAfter.Overlays)
	}
}

func TestJoinMCPApprovalGateAndSymlinkRejection(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	bareDir, _ := initBareOverlayRepo(t, "mcp-fleet", map[string]string{
		"fleet.yaml": `version: 1
live:
  mcps:
    local-runner:
      command: npx
      args: ["-y", "@example/tool-mcp"]
      env_refs:
        TOOL_TOKEN: env.TOOL_TOKEN
    http-only:
      url: https://mcp.example.invalid/mcp
`,
	})

	// Refused without ApproveLiveMCPs, returning PendingMCPApprovals and leaving disk clean.
	rep, err := Join(ctx, JoinOptions{
		RepoURL:  bareDir,
		Resolver: env.res,
	})
	if !errors.Is(err, ErrMCPApprovalRequired) {
		t.Fatalf("expected ErrMCPApprovalRequired, got err=%v rep=%+v", err, rep)
	}
	if !rep.ApprovalRequired || len(rep.PendingMCPApprovals) != 1 || rep.PendingMCPApprovals[0].Name != "local-runner" {
		t.Fatalf("expected pending approval for local-runner only, got %+v", rep)
	}
	if _, statErr := os.Stat(filepath.Join(env.dataDir, "overlays", "mcp-fleet")); !os.IsNotExist(statErr) {
		t.Fatalf("refused join must not leave cloned overlay on disk")
	}

	// Retry with ApproveLiveMCPs=true succeeds.
	rep2, err := Join(ctx, JoinOptions{
		RepoURL:         bareDir,
		ApproveLiveMCPs: true,
		Resolver:        env.res,
	})
	if err != nil {
		t.Fatalf("Join with ApproveLiveMCPs=true failed: %v", err)
	}
	if !rep2.Cloned || !rep2.Registered || len(rep2.LiveMCPDiff) != 2 {
		t.Fatalf("unexpected approved join report: %+v", rep2)
	}
	profBytes, err := os.ReadFile(filepath.Join(env.cfgDir, "profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := formats.LoadProfileYAML(profBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := prof.MCPs["local-runner"]; got.Command != "npx" || got.EnvRefs["TOOL_TOKEN"] != "env.TOOL_TOKEN" {
		t.Fatalf("expected local-runner MCP written with env_refs only, got %+v", got)
	}
	if got := prof.MCPs["http-only"]; got.URL != "https://mcp.example.invalid/mcp" {
		t.Fatalf("expected http-only MCP written, got %+v", got)
	}
}

func TestUpdateLifecycleDryRunDirtyDetachedPullAndLocalDir(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	bareDir, workDir := initBareOverlayRepo(t, "live-fleet", map[string]string{
		"README.md": "# v1\n",
		"fleet.yaml": `version: 1
seed:
  profile: team
  cockpit:
    api_url: https://seed.example.invalid
live:
  packs:
    - go-dev
  mcps:
    helper:
      command: node
      args: ["helper.js"]
`,
	})

	if _, err := Join(ctx, JoinOptions{
		RepoURL:         bareDir,
		ApproveLiveMCPs: true,
		Resolver:        env.res,
	}); err != nil {
		t.Fatalf("initial Join failed: %v", err)
	}

	// Customize user override in profile.yaml (must NEVER be overwritten by Update).
	svc := enroll.NewProfileService(env.res)
	profPath := filepath.Join(env.cfgDir, "profile.yaml")
	rawProf, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	patchedUser, err := formats.PatchYAML(rawProf, nil, map[string]any{"default_profile": "solo"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profPath, patchedUser, 0o600); err != nil {
		t.Fatal(err)
	}

	// Also register a plain non-git local overlay directory.
	localDir := filepath.Join(env.root, "plain-local")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}
	en := true
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{Name: "plain-local", Path: localDir, Enabled: &en}); err != nil {
		t.Fatal(err)
	}

	// Push upstream commit updating rules + live.packs + adding a new executable MCP.
	commitOverlayFiles(t, workDir, "feat: add docs-pack and exec-tool MCP", map[string]string{
		"rules/team-rule.md": "# Team rule\n",
		"fleet.yaml": `version: 1
seed:
  profile: team
  cockpit:
    api_url: https://changed-seed-ignored.example.invalid
live:
  packs:
    - go-dev
    - docs-pack
  mcps:
    helper:
      command: node
      args: ["helper.js"]
    exec-tool:
      command: python3
      args: ["tool.py"]
      env_refs:
        API_KEY: env.API_KEY
`,
	})
	runTestGit(t, workDir, "push", "origin", "main")

	clonedDir := filepath.Join(env.dataDir, "overlays", "live-fleet")

	// 1. Dry-run preview returns incoming commits, changed files, live diff, and does NOT pull or mutate profile.yaml.
	dryRep, err := Update(ctx, UpdateOptions{DryRun: true, Resolver: env.res})
	if err != nil {
		t.Fatalf("Update --dry-run failed: %v", err)
	}
	if dryRep.Updated || !dryRep.ApprovalRequired || len(dryRep.PendingMCPApprovals) != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if len(dryRep.Overlays) != 2 {
		t.Fatalf("expected 2 overlay statuses, got %+v", dryRep.Overlays)
	}
	if dryRep.Overlays[0].Status != "pending_update" || len(dryRep.Overlays[0].IncomingCommits) != 1 || !slices.Contains(dryRep.Overlays[0].ChangedFiles, "rules/team-rule.md") {
		t.Fatalf("unexpected git overlay dry-run status: %+v", dryRep.Overlays[0])
	}
	if dryRep.Overlays[1].Status != "local_dir" {
		t.Fatalf("expected plain-local status=local_dir, got %+v", dryRep.Overlays[1])
	}
	if _, statErr := os.Stat(filepath.Join(clonedDir, "rules", "team-rule.md")); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run must not pull incoming files into %s", clonedDir)
	}

	// 2. Dirty working tree refusal.
	dirtyFile := filepath.Join(clonedDir, "untracked.txt")
	if err := os.WriteFile(dirtyFile, []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirtyRep, err := Update(ctx, UpdateOptions{ApproveLiveMCPs: true, Resolver: env.res})
	if err == nil || dirtyRep.Overlays[0].Status != "dirty" {
		t.Fatalf("expected dirty refusal, got err=%v rep=%+v", err, dirtyRep)
	}
	_ = os.Remove(dirtyFile)

	// 3. Detached HEAD refusal.
	headSHA := strings.TrimSpace(runTestGit(t, clonedDir, "rev-parse", "HEAD"))
	runTestGit(t, clonedDir, "checkout", "--detach", headSHA)
	detachedRep, err := Update(ctx, UpdateOptions{ApproveLiveMCPs: true, Resolver: env.res})
	if err == nil || detachedRep.Overlays[0].Status != "detached" {
		t.Fatalf("expected detached HEAD refusal, got err=%v rep=%+v", err, detachedRep)
	}
	runTestGit(t, clonedDir, "checkout", "main")

	// 4. Non-dry-run Update without ApproveLiveMCPs refuses pull and returns PendingMCPApprovals.
	gateRep, err := Update(ctx, UpdateOptions{ApproveLiveMCPs: false, Resolver: env.res})
	if !errors.Is(err, ErrMCPApprovalRequired) || gateRep.Overlays[0].Status != "approval_required" {
		t.Fatalf("expected ErrMCPApprovalRequired without approval, got err=%v rep=%+v", err, gateRep)
	}
	if _, statErr := os.Stat(filepath.Join(clonedDir, "rules", "team-rule.md")); !os.IsNotExist(statErr) {
		t.Fatalf("refused update must not pull incoming files")
	}

	// 5. Clean Update with ApproveLiveMCPs=true pulls --ff-only and reconciles live: without overwriting seed: overrides.
	applyRep, err := Update(ctx, UpdateOptions{ApproveLiveMCPs: true, Resolver: env.res})
	if err != nil {
		t.Fatalf("approved Update failed: %v", err)
	}
	if !applyRep.Updated || applyRep.Overlays[0].Status != "updated" || applyRep.Overlays[1].Status != "local_dir" {
		t.Fatalf("unexpected apply update report: %+v", applyRep)
	}
	if _, statErr := os.Stat(filepath.Join(clonedDir, "rules", "team-rule.md")); statErr != nil {
		t.Fatalf("expected pulled rule file on disk: %v", statErr)
	}

	profAfterBytes, err := os.ReadFile(profPath)
	if err != nil {
		t.Fatal(err)
	}
	profAfter, err := formats.LoadProfileYAML(profAfterBytes)
	if err != nil {
		t.Fatal(err)
	}
	if profAfter.DefaultProfile != "solo" || profAfter.Cockpit.APIURL != "https://seed.example.invalid" {
		t.Fatalf("update overwrote seed/user overrides: default_profile=%q cockpit=%+v", profAfter.DefaultProfile, profAfter.Cockpit)
	}
	if !slices.Equal(profAfter.Packs, []string{"go-dev", "docs-pack"}) {
		t.Fatalf("expected live packs reconciled, got %v", profAfter.Packs)
	}
	if got := profAfter.MCPs["exec-tool"]; got.Command != "python3" || got.EnvRefs["API_KEY"] != "env.API_KEY" {
		t.Fatalf("expected exec-tool MCP reconciled, got %+v", got)
	}

	// 6. Second Update when already up-to-date reports up_to_date cleanly.
	noopRep, err := Update(ctx, UpdateOptions{Resolver: env.res})
	if err != nil {
		t.Fatalf("second Update failed: %v", err)
	}
	if noopRep.Updated || noopRep.Overlays[0].Status != "up_to_date" {
		t.Fatalf("expected up_to_date on second Update, got %+v", noopRep)
	}
}

func TestUpdateHandlesAbsentUpstreamGracefully(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	localGitOverlay := filepath.Join(env.root, "no-upstream-overlay")
	if err := os.MkdirAll(localGitOverlay, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, localGitOverlay, "init", "--initial-branch=main")
	commitOverlayFiles(t, localGitOverlay, "local init", map[string]string{"README.md": "# Local\n"})

	svc := enroll.NewProfileService(env.res)
	if _, err := svc.InitProfile("standard", false); err != nil {
		t.Fatal(err)
	}
	en := true
	if _, err := svc.RegisterOverlay(formats.OverlaySpec{Name: "local-git", Path: localGitOverlay, Enabled: &en}); err != nil {
		t.Fatal(err)
	}

	rep, err := Update(ctx, UpdateOptions{Resolver: env.res})
	if err != nil {
		t.Fatalf("Update with no upstream failed: %v", err)
	}
	if len(rep.Overlays) != 1 || rep.Overlays[0].Status != "no_upstream" {
		t.Fatalf("expected status=no_upstream, got %+v", rep.Overlays)
	}
}

func TestRejectSymlinkedFleetYAML(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// 1. Join must reject git mode 120000 symlinked fleet.yaml even when target contains valid YAML.
	base := t.TempDir()
	bareDir := filepath.Join(base, "sym.git")
	workDir := filepath.Join(base, "sym-work")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, bareDir, "init", "--bare", "--initial-branch=main")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, workDir, "init", "--initial-branch=main")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)
	if err := os.WriteFile(filepath.Join(workDir, "target.yaml"), []byte("version: 1\nname: sym-fleet\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.yaml", filepath.Join(workDir, "fleet.yaml")); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	runTestGit(t, workDir, "add", "target.yaml", "fleet.yaml")
	runTestGit(t, workDir, "commit", "-m", "symlinked fleet.yaml")
	runTestGit(t, workDir, "push", "-u", "origin", "main")

	if _, err := Join(ctx, JoinOptions{RepoURL: bareDir, Resolver: env.res}); err == nil || !strings.Contains(err.Error(), "refusing symlinked fleet.yaml") {
		t.Fatalf("expected 'refusing symlinked fleet.yaml' error on Join, got %v", err)
	}

	// 2. Update must also reject upstream commits introducing a git mode 120000 symlinked fleet.yaml.
	bareUpd, workUpd := initBareOverlayRepo(t, "sym-upd", map[string]string{
		"fleet.yaml": "version: 1\nname: sym-upd\n",
	})
	if _, err := Join(ctx, JoinOptions{RepoURL: bareUpd, Resolver: env.res}); err != nil {
		t.Fatalf("initial Join failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workUpd, "target.yaml"), []byte("version: 1\nname: sym-upd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(workUpd, "fleet.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.yaml", filepath.Join(workUpd, "fleet.yaml")); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	runTestGit(t, workUpd, "add", "target.yaml", "fleet.yaml")
	runTestGit(t, workUpd, "commit", "-m", "replace fleet.yaml with symlink")
	runTestGit(t, workUpd, "push", "origin", "main")

	updRep, err := Update(ctx, UpdateOptions{Resolver: env.res})
	if err == nil || !strings.Contains(err.Error(), "refusing symlinked fleet.yaml") {
		t.Fatalf("expected 'refusing symlinked fleet.yaml' error on Update, got err=%v rep=%+v", err, updRep)
	}
	if len(updRep.Overlays) != 1 || updRep.Overlays[0].Status != "error" || !strings.Contains(updRep.Overlays[0].Error, "refusing symlinked fleet.yaml") {
		t.Fatalf("expected overlay status error with 'refusing symlinked fleet.yaml', got %+v", updRep.Overlays)
	}
}

func TestJoinSemverDirtyAndPrereleaseHandling(t *testing.T) {
	ctx := context.Background()

	bareDir, _ := initBareOverlayRepo(t, "ver-fleet", map[string]string{
		"fleet.yaml": "version: 1\nseed:\n  min_opskit_version: v0.5.0\n",
	})

	// Prerelease < release must be rejected.
	envPre := newTestEnv(t)
	if _, err := Join(ctx, JoinOptions{
		RepoURL:        bareDir,
		CurrentVersion: "v0.5.0-rc.1",
		Resolver:       envPre.res,
	}); err == nil || !strings.Contains(err.Error(), "min_opskit_version") {
		t.Fatalf("expected v0.5.0-rc.1 to be rejected against v0.5.0, got %v", err)
	}

	// Non-semver dev / -dirty / git-describe builds skip strict version gating identically to upgrade.ParseSemver.
	for _, ver := range []string{"dev", "v0.1.0-dirty", "v0.4.0-2-g1234abcd"} {
		env := newTestEnv(t)
		rep, err := Join(ctx, JoinOptions{
			RepoURL:        bareDir,
			CurrentVersion: ver,
			Resolver:       env.res,
		})
		if err != nil {
			t.Fatalf("expected non-semver build %q to skip version gate, got %v", ver, err)
		}
		if !rep.Cloned || !rep.Registered {
			t.Fatalf("expected cloned and registered for %q, got %+v", ver, rep)
		}
	}
}

func TestJoinSecretReadinessChecks(t *testing.T) {
	ctx := context.Background()

	bareDir, _ := initBareOverlayRepo(t, "sec-fleet", map[string]string{
		"fleet.yaml": `version: 1
name: sec-fleet
seed:
  cockpit:
    api_url: https://cockpit.example.invalid
    read_token_ref: env.TEST_FLEET_COCKPIT_READ
  required_secrets:
    - key: TEST_FLEET_REQ_SET
      hint: Required secret present in env
      ref_example: env.TEST_FLEET_REQ_SET
    - key: TEST_FLEET_REQ_MISSING
      hint: Missing from equip.yaml
      ref_example: env.TEST_FLEET_REQ_MISSING
live:
  mcps:
    runner:
      command: node
      args: ["runner.js"]
      env_refs:
        MCP_KEY: env.TEST_FLEET_MCP_KEY
`,
	})

	// 1. Offline join without equip.yaml succeeds non-fatally and reports remediation hints.
	envOffline := newTestEnv(t)
	t.Setenv("TEST_FLEET_COCKPIT_READ", "")
	t.Setenv("TEST_FLEET_REQ_SET", "")
	t.Setenv("TEST_FLEET_REQ_MISSING", "")
	t.Setenv("TEST_FLEET_MCP_KEY", "")

	repOffline, err := Join(ctx, JoinOptions{
		RepoURL:         bareDir,
		ApproveLiveMCPs: true,
		Resolver:        envOffline.res,
	})
	if err != nil {
		t.Fatalf("expected offline Join without equip.yaml to succeed non-fatally, got %v", err)
	}
	if len(repOffline.SecretChecks) != 4 {
		t.Fatalf("expected 4 SecretChecks (2 required_secrets + 1 cockpit + 1 mcp), got %+v", repOffline.SecretChecks)
	}
	byKey := make(map[string]SecretCheckStatus, len(repOffline.SecretChecks))
	for _, sc := range repOffline.SecretChecks {
		byKey[sc.Key] = sc
	}
	if sc := byKey["TEST_FLEET_REQ_MISSING"]; sc.Configured || sc.OK || !strings.Contains(sc.Hint, "opskit equip secret TEST_FLEET_REQ_MISSING env.TEST_FLEET_REQ_MISSING") {
		t.Fatalf("unexpected missing secret check: %+v", sc)
	}
	if sc := byKey["cockpit.read_token_ref"]; !sc.Configured || sc.OK || sc.Ref != "env.TEST_FLEET_COCKPIT_READ" {
		t.Fatalf("unexpected cockpit secret check: %+v", sc)
	}
	if sc := byKey["mcps.runner.env_refs.MCP_KEY"]; !sc.Configured || sc.OK || sc.Ref != "env.TEST_FLEET_MCP_KEY" {
		t.Fatalf("unexpected mcp secret check: %+v", sc)
	}

	// 2. Join with equip.yaml + set env vars verifies readiness without leaking secret values.
	envReady := newTestEnv(t)
	const dummyReqVal = "dummy-fleet-req-val-111"
	const dummyCockpitVal = "dummy-fleet-cockpit-val-222"
	const dummyMCPVal = "dummy-fleet-mcp-val-333"
	t.Setenv("TEST_FLEET_REQ_SET", dummyReqVal)
	t.Setenv("TEST_FLEET_COCKPIT_READ", dummyCockpitVal)
	t.Setenv("TEST_FLEET_MCP_KEY", dummyMCPVal)

	equipYAML := "version: 1\nsecrets:\n  TEST_FLEET_REQ_SET: env.TEST_FLEET_REQ_SET\n  EXTRA_EQUIP_KEY: env.TEST_FLEET_EXTRA_MISSING\n"
	if err := os.WriteFile(filepath.Join(envReady.cfgDir, "equip.yaml"), []byte(equipYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repReady, err := Join(ctx, JoinOptions{
		RepoURL:         bareDir,
		ApproveLiveMCPs: true,
		Resolver:        envReady.res,
	})
	if err != nil {
		t.Fatalf("Join with equip.yaml failed: %v", err)
	}
	byKeyReady := make(map[string]SecretCheckStatus, len(repReady.SecretChecks))
	for _, sc := range repReady.SecretChecks {
		byKeyReady[sc.Key] = sc
		for _, secretVal := range []string{dummyReqVal, dummyCockpitVal, dummyMCPVal} {
			if strings.Contains(sc.Error, secretVal) || strings.Contains(sc.Hint, secretVal) || strings.Contains(sc.Ref, secretVal) {
				t.Fatalf("SecretCheckStatus leaked secret value %q: %+v", secretVal, sc)
			}
		}
	}
	if !byKeyReady["TEST_FLEET_REQ_SET"].Configured || !byKeyReady["TEST_FLEET_REQ_SET"].OK {
		t.Fatalf("expected TEST_FLEET_REQ_SET OK, got %+v", byKeyReady["TEST_FLEET_REQ_SET"])
	}
	if byKeyReady["TEST_FLEET_REQ_MISSING"].Configured || byKeyReady["TEST_FLEET_REQ_MISSING"].OK {
		t.Fatalf("expected TEST_FLEET_REQ_MISSING unconfigured, got %+v", byKeyReady["TEST_FLEET_REQ_MISSING"])
	}
	if !byKeyReady["EXTRA_EQUIP_KEY"].Configured || byKeyReady["EXTRA_EQUIP_KEY"].OK || byKeyReady["EXTRA_EQUIP_KEY"].Source != "equip" {
		t.Fatalf("expected EXTRA_EQUIP_KEY from equip check to report unmet, got %+v", byKeyReady["EXTRA_EQUIP_KEY"])
	}
	if !byKeyReady["cockpit.read_token_ref"].OK || !byKeyReady["mcps.runner.env_refs.MCP_KEY"].OK {
		t.Fatalf("expected cockpit and mcp refs OK, got cockpit=%+v mcp=%+v", byKeyReady["cockpit.read_token_ref"], byKeyReady["mcps.runner.env_refs.MCP_KEY"])
	}
}

func TestUpdateMultiOverlayPartialPullReconcilesAndEnvRefsApproval(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	bare1, work1 := initBareOverlayRepo(t, "ov-one", map[string]string{
		"fleet.yaml": `version: 1
name: ov-one
live:
  mcps:
    tool1:
      command: node
      args: ["tool.js"]
      env_refs:
        API_TOKEN: env.TOK_V1
`,
	})
	bare2, work2 := initBareOverlayRepo(t, "ov-two", map[string]string{
		"README.md": "# v1\n",
	})

	if _, err := Join(ctx, JoinOptions{RepoURL: bare1, ApproveLiveMCPs: true, Resolver: env.res}); err != nil {
		t.Fatalf("Join ov-one failed: %v", err)
	}
	if _, err := Join(ctx, JoinOptions{RepoURL: bare2, Resolver: env.res}); err != nil {
		t.Fatalf("Join ov-two failed: %v", err)
	}

	// Modify ONLY env_refs on executable MCP in ov-one.
	commitOverlayFiles(t, work1, "chore: rotate env_ref on tool1", map[string]string{
		"fleet.yaml": `version: 1
name: ov-one
live:
  mcps:
    tool1:
      command: node
      args: ["tool.js"]
      env_refs:
        API_TOKEN: env.TOK_V2
`,
	})
	runTestGit(t, work1, "push", "origin", "main")

	// Diverge ov-two: push upstream commit AND create local unpushed commit in cloned ov-two
	// so working tree is clean and inspection succeeds, but `git pull --ff-only` fails.
	commitOverlayFiles(t, work2, "upstream change", map[string]string{
		"upstream.txt": "upstream\n",
	})
	runTestGit(t, work2, "push", "origin", "main")
	cloned2 := filepath.Join(env.dataDir, "overlays", "ov-two")
	commitOverlayFiles(t, cloned2, "local diverged commit", map[string]string{
		"local.txt": "local\n",
	})

	// 1. Without ApproveLiveMCPs, env_refs-only modification on executable MCP must trigger approval gate.
	gateRep, err := Update(ctx, UpdateOptions{ApproveLiveMCPs: false, Resolver: env.res})
	if !errors.Is(err, ErrMCPApprovalRequired) {
		t.Fatalf("expected ErrMCPApprovalRequired for env_refs-only modification, got err=%v rep=%+v", err, gateRep)
	}
	if len(gateRep.PendingMCPApprovals) != 1 {
		t.Fatalf("expected 1 pending MCP approval, got %+v", gateRep.PendingMCPApprovals)
	}
	pending := gateRep.PendingMCPApprovals[0]
	if pending.Name != "tool1" || pending.Action != "modified" || !pending.RequiresApproval ||
		pending.Existing == nil || pending.Existing.EnvRefs["API_TOKEN"] != "env.TOK_V1" ||
		pending.Incoming.EnvRefs["API_TOKEN"] != "env.TOK_V2" {
		t.Fatalf("unexpected pending MCP diff for env_refs modification: %+v", pending)
	}

	// 2. With ApproveLiveMCPs=true, ov-one pulls and reconciles into profile.yaml BEFORE ov-two fails --ff-only.
	updRep, err := Update(ctx, UpdateOptions{ApproveLiveMCPs: true, Resolver: env.res})
	if err == nil {
		t.Fatalf("expected Update to return error from ov-two non-ff pull, got rep=%+v", updRep)
	}
	if !updRep.Updated || len(updRep.Overlays) != 2 {
		t.Fatalf("expected ov-one updated and 2 overlay statuses, got %+v", updRep)
	}
	if updRep.Overlays[0].Status != "updated" || updRep.Overlays[1].Status != "error" {
		t.Fatalf("expected [updated, error], got [%s, %s]", updRep.Overlays[0].Status, updRep.Overlays[1].Status)
	}

	profBytes, rerr := os.ReadFile(filepath.Join(env.cfgDir, "profile.yaml"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	prof, perr := formats.LoadProfileYAML(profBytes)
	if perr != nil {
		t.Fatal(perr)
	}
	if got := prof.MCPs["tool1"].EnvRefs["API_TOKEN"]; got != "env.TOK_V2" {
		t.Fatalf("expected ov-one modified MCP env_refs reconciled into profile.yaml despite ov-two pull error, got %q", got)
	}
}
