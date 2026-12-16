package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
)

func TestFleetInitAndStatusCLI(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	fleetDir := filepath.Join(tmp, "my-fleet")
	for _, d := range []string{home, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	var out, errBuf bytes.Buffer
	if code := run([]string{"fleet", "init", fleetDir, "--name", "my-fleet", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet init failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	var initRep fleetInitReport
	if err := unmarshalEnvelopeData(out.Bytes(), &initRep); err != nil {
		t.Fatalf("decode fleet init json: %v\n%s", err, out.String())
	}
	if !initRep.Registered || initRep.Name != "my-fleet" || len(initRep.Created) == 0 {
		t.Fatalf("unexpected fleet init report: %+v", initRep)
	}

	for _, rel := range []string{
		"README.md",
		".gitignore",
		"fleet-index.yaml",
		"providers.yaml",
		"dispatch-targets.yaml",
		filepath.Join("packs", ".gitkeep"),
		filepath.Join("rules", ".gitkeep"),
		filepath.Join("skills", ".gitkeep"),
	} {
		if _, err := os.Stat(filepath.Join(fleetDir, rel)); err != nil {
			t.Errorf("missing scaffolded file %s: %v", rel, err)
		}
	}

	profBytes, err := os.ReadFile(filepath.Join(cfgDir, "profile.yaml"))
	if err != nil {
		t.Fatalf("read profile.yaml: %v", err)
	}
	prof, err := formats.LoadProfileYAML(profBytes)
	if err != nil {
		t.Fatalf("LoadProfileYAML: %v", err)
	}
	if len(prof.Overlays) != 1 || prof.Overlays[0].Name != "my-fleet" || prof.Overlays[0].Path != fleetDir {
		t.Fatalf("unexpected overlays in profile.yaml: %+v", prof.Overlays)
	}

	// Idempotent re-init skips existing files unless --force is passed.
	customReadme := filepath.Join(fleetDir, "README.md")
	if err := os.WriteFile(customReadme, []byte("# Operator Customized\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "init", fleetDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet init re-run failed (%d): stderr=%s", code, errBuf.String())
	}
	var initRep2 fleetInitReport
	if err := unmarshalEnvelopeData(out.Bytes(), &initRep2); err != nil {
		t.Fatal(err)
	}
	if len(initRep2.Created) != 0 || len(initRep2.Skipped) != 8 {
		t.Fatalf("expected idempotent re-init to skip all 8 files, got %+v", initRep2)
	}
	rawReadme, _ := os.ReadFile(customReadme)
	if !strings.Contains(string(rawReadme), "Operator Customized") {
		t.Fatalf("custom README was overwritten without --force: %s", string(rawReadme))
	}

	// fleet status reports the active overlay and overlay fleet-index source.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "status", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet status failed (%d): stderr=%s", code, errBuf.String())
	}
	var statusRep fleetStatusReport
	if err := unmarshalEnvelopeData(out.Bytes(), &statusRep); err != nil {
		t.Fatalf("decode fleet status json: %v\n%s", err, out.String())
	}
	if statusRep.Version != 1 || !statusRep.ProfileExists || statusRep.FleetIndexSource != "overlay" || len(statusRep.Overlays) != 1 {
		t.Fatalf("unexpected fleet status: %+v", statusRep)
	}
	if !statusRep.Overlays[0].Exists || !statusRep.Overlays[0].HasFleetIndex || !statusRep.Overlays[0].HasProviders || !statusRep.Overlays[0].HasDispatch {
		t.Fatalf("expected all overlay components detected: %+v", statusRep.Overlays[0])
	}
	rawProv, err := os.ReadFile(filepath.Join(fleetDir, "providers.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := formats.LoadProvidersYAML(rawProv); err != nil {
		t.Fatalf("scaffolded providers.yaml failed schema validation: %v", err)
	}
}

func TestFleetInitHardeningAndFlags(t *testing.T) {
	setupEnv := func(t *testing.T) (tmp, home, cfgDir, dataDir string) {
		t.Helper()
		tmp = t.TempDir()
		home = filepath.Join(tmp, "home")
		cfgDir = filepath.Join(tmp, "cfg")
		dataDir = filepath.Join(tmp, "data")
		for _, d := range []string{home, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
		t.Setenv("OPSKIT_DATA_DIR", dataDir)
		return tmp, home, cfgDir, dataDir
	}

	t.Run("no-register skips profile creation", func(t *testing.T) {
		tmp, _, cfgDir, _ := setupEnv(t)
		fleetDir := filepath.Join(tmp, "noreg-fleet")
		var out, errBuf bytes.Buffer
		if code := run([]string{"fleet", "init", fleetDir, "--no-register", "--json"}, &out, &errBuf); code != 0 {
			t.Fatalf("fleet init --no-register failed (%d): stderr=%s", code, errBuf.String())
		}
		var rep fleetInitReport
		if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Registered || rep.ProfilePath != "" {
			t.Fatalf("expected Registered=false and empty ProfilePath, got %+v", rep)
		}
		if _, err := os.Stat(filepath.Join(cfgDir, "profile.yaml")); !os.IsNotExist(err) {
			t.Fatalf("expected no profile.yaml with --no-register, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(fleetDir, "README.md")); err != nil {
			t.Fatalf("expected scaffolded README.md: %v", err)
		}
	})

	t.Run("force overwrites existing file and creates backup", func(t *testing.T) {
		tmp, _, _, dataDir := setupEnv(t)
		fleetDir := filepath.Join(tmp, "force-fleet")
		var out, errBuf bytes.Buffer
		if code := run([]string{"fleet", "init", fleetDir, "--no-register"}, &out, &errBuf); code != 0 {
			t.Fatalf("initial fleet init failed (%d): %s", code, errBuf.String())
		}
		readme := filepath.Join(fleetDir, "README.md")
		if err := os.WriteFile(readme, []byte("# Operator Customized Backup Check\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"fleet", "init", fleetDir, "--no-register", "--force", "--json"}, &out, &errBuf); code != 0 {
			t.Fatalf("fleet init --force failed (%d): %s", code, errBuf.String())
		}
		raw, err := os.ReadFile(readme)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "Operator Customized Backup Check") {
			t.Fatalf("expected --force to overwrite README.md")
		}
		backupFiles := 0
		backupRoot := filepath.Join(dataDir, "backups")
		_ = filepath.WalkDir(backupRoot, func(p string, d os.DirEntry, werr error) error {
			if werr == nil && d != nil && !d.IsDir() {
				backupFiles++
			}
			return nil
		})
		if backupFiles == 0 {
			t.Fatalf("expected backup files created under %s when using --force", backupRoot)
		}
	})

	t.Run("invalid overlay names rejected", func(t *testing.T) {
		tmp, _, _, _ := setupEnv(t)
		for _, bad := range []string{"../bad", "bad name"} {
			var out, errBuf bytes.Buffer
			if code := run([]string{"fleet", "init", filepath.Join(tmp, "bad-fleet"), "--name", bad}, &out, &errBuf); code == 0 {
				t.Fatalf("expected non-zero exit for invalid --name %q", bad)
			}
		}
	})

	t.Run("symlinked subdir and symlinked target file rejected", func(t *testing.T) {
		tmp, _, _, _ := setupEnv(t)
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}

		subFleet := filepath.Join(tmp, "sym-sub-fleet")
		if err := os.MkdirAll(subFleet, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(subFleet, "packs")); err != nil {
			t.Skipf("symlink not supported: %v", err)
		}
		var out, errBuf bytes.Buffer
		if code := run([]string{"fleet", "init", subFleet, "--no-register"}, &out, &errBuf); code == 0 || !strings.Contains(strings.ToLower(errBuf.String()), "symlink") {
			t.Fatalf("expected symlink error for packs subdir (code=%d): %s", code, errBuf.String())
		}

		fileFleet := filepath.Join(tmp, "sym-file-fleet")
		if err := os.MkdirAll(fileFleet, 0o755); err != nil {
			t.Fatal(err)
		}
		outsideFile := filepath.Join(outside, "readme.txt")
		if err := os.WriteFile(outsideFile, []byte("outside\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(fileFleet, "README.md")); err != nil {
			t.Skipf("symlink not supported: %v", err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"fleet", "init", fileFleet, "--no-register", "--force"}, &out, &errBuf); code == 0 || !strings.Contains(strings.ToLower(errBuf.String()), "symlink") {
			t.Fatalf("expected symlink error for target README.md (code=%d): %s", code, errBuf.String())
		}
	})

	t.Run("existing profile comments preserved on registration", func(t *testing.T) {
		tmp, _, cfgDir, _ := setupEnv(t)
		profPath := filepath.Join(cfgDir, "profile.yaml")
		commentBody := "# Keep operator header comment\nversion: 1\n"
		if err := os.WriteFile(profPath, []byte(commentBody), 0o644); err != nil {
			t.Fatal(err)
		}
		fleetDir := filepath.Join(tmp, "comment-fleet")
		var out, errBuf bytes.Buffer
		if code := run([]string{"fleet", "init", fleetDir, "--name", "comment-fleet", "--json"}, &out, &errBuf); code != 0 {
			t.Fatalf("fleet init failed (%d): %s", code, errBuf.String())
		}
		raw, err := os.ReadFile(profPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "# Keep operator header comment") {
			t.Fatalf("expected existing comment preserved in profile.yaml, got:\n%s", string(raw))
		}
		prof, err := formats.LoadProfileYAML(raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(prof.Overlays) != 1 || prof.Overlays[0].Name != "comment-fleet" {
			t.Fatalf("expected registered overlay in profile.yaml, got %+v", prof.Overlays)
		}
	})

	t.Run("fleet status resolves cfgDir-relative overlay path", func(t *testing.T) {
		_, _, cfgDir, _ := setupEnv(t)
		relOverlayDir := filepath.Join(cfgDir, "overlays", "rel-fleet")
		var out, errBuf bytes.Buffer
		if code := run([]string{"fleet", "init", relOverlayDir, "--name", "rel-fleet", "--no-register"}, &out, &errBuf); code != 0 {
			t.Fatalf("fleet init failed (%d): %s", code, errBuf.String())
		}
		profYAML := "version: 1\noverlays:\n  - name: rel-fleet\n    path: overlays/rel-fleet\n"
		if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"fleet", "status", "--json"}, &out, &errBuf); code != 0 {
			t.Fatalf("fleet status failed (%d): %s", code, errBuf.String())
		}
		var rep fleetStatusReport
		if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Overlays) != 1 || !rep.Overlays[0].Exists || rep.Overlays[0].Path != relOverlayDir || !rep.Overlays[0].HasFleetIndex {
			t.Fatalf("expected cfgDir-relative overlay resolved to %s, got %+v", relOverlayDir, rep.Overlays)
		}
	})
}

func runCLITestGit(t *testing.T, dir string, args ...string) string {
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

func initBareCLIFleetRepo(t *testing.T, name string, files map[string]string) (string, string) {
	t.Helper()
	base := t.TempDir()
	bareDir := filepath.Join(base, name+".git")
	workDir := filepath.Join(base, name+"-work")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runCLITestGit(t, bareDir, "init", "--bare", "--initial-branch=main")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runCLITestGit(t, workDir, "init", "--initial-branch=main")
	runCLITestGit(t, workDir, "remote", "add", "origin", bareDir)
	commitCLIFleetFiles(t, workDir, "initial commit", files)
	runCLITestGit(t, workDir, "push", "-u", "origin", "main")
	return bareDir, workDir
}

func commitCLIFleetFiles(t *testing.T, workDir, msg string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		dst := filepath.Join(workDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		runCLITestGit(t, workDir, "add", "--", rel)
	}
	runCLITestGit(t, workDir, "commit", "-m", msg)
}

func TestFleetJoinUpdateAndTrustCLI(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{home, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	t.Chdir(home)

	bareDir, workDir := initBareCLIFleetRepo(t, "acme-fleet", map[string]string{
		"rules/example.md":         "# Example Fleet Rule\n",
		"packs/go-dev/rules/go.md": "# Go Dev Pack Rule\n",
		"fleet.yaml": `version: 1
name: acme-fleet
seed:
  profile: team
  cockpit:
    api_url: https://cockpit.example.invalid
live:
  packs:
    - go-dev
  mcps:
    acme-mcp:
      command: npx
      args: ["-y", "@example/acme-mcp"]
      env_refs:
        ACME_KEY: env.ACME_KEY
`,
	})

	// 1. Reject option-injection URL.
	var out, errBuf bytes.Buffer
	if code := run([]string{"fleet", "join", "--", "-oProxyCommand=evil"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit for option-injection URL")
	}

	// 2. Dry-run join succeeds without cloning.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "join", bareDir, "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet join --dry-run failed (%d): %s", code, errBuf.String())
	}
	var dryJoin fleetJoinCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &dryJoin); err != nil {
		t.Fatalf("decode dry-run join json: %v\n%s", err, out.String())
	}
	if !dryJoin.DryRun || dryJoin.Cloned || dryJoin.Synced || dryJoin.Name != "acme-fleet" {
		t.Fatalf("unexpected dry-run join report: %+v", dryJoin)
	}

	// 3. Join without --yes refuses executable MCP command.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "join", bareDir, "--json"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected fleet join without --yes to refuse executable MCP")
	}
	var gateJoin fleetJoinCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &gateJoin); err != nil {
		t.Fatalf("decode gated join json: %v\n%s", err, out.String())
	}
	if !gateJoin.ApprovalRequired || len(gateJoin.PendingMCPApprovals) != 1 || gateJoin.PendingMCPApprovals[0].Name != "acme-mcp" {
		t.Fatalf("unexpected gated join report: %+v", gateJoin)
	}

	// 4. Join with --yes runs sync (no --no-sync) and produces clean single JSON output.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "join", bareDir, "--yes", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet join --yes failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var joinRep fleetJoinCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &joinRep); err != nil {
		t.Fatalf("decode join json: %v\n%s", err, out.String())
	}
	if joinRep.Version != 1 || !joinRep.Cloned || !joinRep.Registered || !joinRep.Synced || joinRep.Sync == nil {
		t.Fatalf("expected cloned, registered, and synced join report, got %+v", joinRep)
	}

	// 5. Push upstream update adding a new rule + executable MCP.
	commitCLIFleetFiles(t, workDir, "feat: add second MCP", map[string]string{
		"rules/second.md":             "# Second\n",
		"packs/ops-core/rules/ops.md": "# Ops Core Pack Rule\n",
		"fleet.yaml": `version: 1
name: acme-fleet
live:
  packs:
    - go-dev
    - ops-core
  mcps:
    acme-mcp:
      command: npx
      args: ["-y", "@example/acme-mcp"]
      env_refs:
        ACME_KEY: env.ACME_KEY
    new-exec:
      command: node
      args: ["server.js"]
`,
	})
	runCLITestGit(t, workDir, "push", "origin", "main")

	// 6. fleet update --dry-run --json previews incoming commits & pending MCP approvals without pulling.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet update --dry-run failed (%d): %s", code, errBuf.String())
	}
	var dryUpd fleetUpdateCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &dryUpd); err != nil {
		t.Fatalf("decode dry-run update json: %v\n%s", err, out.String())
	}
	if dryUpd.Version != 1 || !dryUpd.DryRun || dryUpd.Synced || !dryUpd.ApprovalRequired || len(dryUpd.Overlays) != 1 || len(dryUpd.Overlays[0].IncomingCommits) != 1 {
		t.Fatalf("unexpected dry-run update report: %+v", dryUpd)
	}
	if dryUpd.Provenance == nil || dryUpd.Provenance.Version != 1 || len(dryUpd.Provenance.OverlayChanges) != 1 {
		t.Fatalf("unexpected dry-run provenance: %+v", dryUpd.Provenance)
	}
	if ovProv := dryUpd.Provenance.OverlayChanges[0]; ovProv.Name != "acme-fleet" || ovProv.CommitCount != 1 || len(ovProv.Commits) != 1 || len(ovProv.ChangedFiles) == 0 {
		t.Fatalf("unexpected dry-run overlay provenance: %+v", ovProv)
	}

	// 7. fleet update without --yes refuses pull when executable MCP is added.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--no-sync", "--json"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected fleet update without --yes to refuse executable MCP")
	}

	// 8. fleet update --yes pulls cleanly and runs opskit sync.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--name", "acme-fleet", "--yes", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet update --yes failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var updRep fleetUpdateCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &updRep); err != nil {
		t.Fatalf("decode update json: %v\n%s", err, out.String())
	}
	if updRep.Version != 1 || !updRep.Updated || !updRep.Synced || updRep.Overlays[0].Status != "updated" {
		t.Fatalf("unexpected update report: %+v", updRep)
	}
	if updRep.Provenance == nil || updRep.Provenance.Version != 1 || len(updRep.Provenance.OverlayChanges) != 1 {
		t.Fatalf("unexpected update provenance: %+v", updRep.Provenance)
	}
	if ovProv := updRep.Provenance.OverlayChanges[0]; ovProv.Name != "acme-fleet" || ovProv.CommitCount != 1 || len(ovProv.ChangedFiles) == 0 {
		t.Fatalf("unexpected update overlay provenance: %+v", ovProv)
	}

	profBytes, err := os.ReadFile(filepath.Join(cfgDir, "profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := formats.LoadProfileYAML(profBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(prof.Packs, "ops-core") || prof.MCPs["new-exec"].Command != "node" {
		t.Fatalf("expected reconciled live packs & MCP in profile.yaml, got packs=%v mcps=%+v", prof.Packs, prof.MCPs)
	}

	// 9. fleet trust without TTY must fail closed.
	out.Reset()
	errBuf.Reset()
	if code := runFleetWithStdin([]string{"trust", "acme-fleet"}, bytes.NewReader(nil), &out, &errBuf); code == 0 || !strings.Contains(strings.ToLower(errBuf.String()), "tty") {
		t.Fatalf("expected non-TTY trust grant refusal (code=%d): %s", code, errBuf.String())
	}

	// 10. fleet trust --revoke succeeds and revokes trusted_adopt_rules.
	rawProf := string(profBytes)
	trustedYAML := strings.Replace(rawProf, "name: acme-fleet", "name: acme-fleet\n    trusted_adopt_rules: true", 1)
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(trustedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runFleetWithStdin([]string{"trust", "acme-fleet", "--revoke", "--json"}, bytes.NewReader(nil), &out, &errBuf); code != 0 {
		t.Fatalf("fleet trust --revoke failed (%d): %s", code, errBuf.String())
	}
	var trustRep fleetTrustReport
	if err := unmarshalEnvelopeData(out.Bytes(), &trustRep); err != nil {
		t.Fatalf("decode trust json: %v\n%s", err, out.String())
	}
	if trustRep.Version != 1 || trustRep.TrustedAdoptRules || trustRep.Name != "acme-fleet" {
		t.Fatalf("unexpected trust revoke report: %+v", trustRep)
	}
	profAfterTrust, err := os.ReadFile(filepath.Join(cfgDir, "profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	parsedAfterTrust, err := formats.LoadProfileYAML(profAfterTrust)
	if err != nil {
		t.Fatal(err)
	}
	if parsedAfterTrust.Overlays[0].TrustedAdoptRules {
		t.Fatalf("expected trusted_adopt_rules revoked in profile.yaml, got %+v", parsedAfterTrust.Overlays[0])
	}
}

func TestFleetJoinSurfacesSecretsAndDaemonHintOnSyncFailure(t *testing.T) {
	setupEnv := func(t *testing.T) {
		t.Helper()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		cfgDir := filepath.Join(tmp, "cfg")
		dataDir := filepath.Join(tmp, "data")
		for _, d := range []string{home, cfgDir, dataDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
		t.Setenv("OPSKIT_DATA_DIR", dataDir)
		t.Chdir(home)
	}

	manifest := `version: 1
name: hint-fleet
seed:
  daemon:
    enabled: true
  required_secrets:
    - key: FLEET_HINT_SECRET
      hint: Required for fleet operations
      ref_example: env.FLEET_HINT_SECRET
live:
  packs:
    - nonexistent-pack-to-fail-sync
`

	// 1. JSON mode: even when post-join sync fails, JoinReport still emits SecretChecks, RequiredSecrets, and DaemonEnabledHint.
	setupEnv(t)
	bareJSON, _ := initBareCLIFleetRepo(t, "hint-json-fleet", map[string]string{"fleet.yaml": manifest})
	var out, errBuf bytes.Buffer
	if code := run([]string{"fleet", "join", bareJSON, "--json"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit when post-join sync fails on unknown pack")
	}
	var jsonRep fleetJoinCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &jsonRep); err != nil {
		t.Fatalf("decode json on sync failure: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	if jsonRep.Synced || !jsonRep.Cloned || !jsonRep.Registered {
		t.Fatalf("expected Cloned=true Registered=true Synced=false, got %+v", jsonRep)
	}
	if jsonRep.DaemonEnabledHint == nil || !*jsonRep.DaemonEnabledHint {
		t.Fatalf("expected DaemonEnabledHint=true, got %+v", jsonRep.DaemonEnabledHint)
	}
	if len(jsonRep.RequiredSecrets) != 1 || jsonRep.RequiredSecrets[0].Key != "FLEET_HINT_SECRET" {
		t.Fatalf("expected RequiredSecrets surfaced, got %+v", jsonRep.RequiredSecrets)
	}
	if len(jsonRep.SecretChecks) != 1 || jsonRep.SecretChecks[0].Key != "FLEET_HINT_SECRET" || jsonRep.SecretChecks[0].Configured || jsonRep.SecretChecks[0].OK {
		t.Fatalf("expected missing SecretChecks entry, got %+v", jsonRep.SecretChecks)
	}
	if !strings.Contains(jsonRep.SecretChecks[0].Hint, "opskit equip secret FLEET_HINT_SECRET env.FLEET_HINT_SECRET") {
		t.Fatalf("expected equip secret remediation hint, got %q", jsonRep.SecretChecks[0].Hint)
	}

	// 2. Text mode: even when post-join sync fails, daemon hint + required secret hints + secret readiness are still printed.
	setupEnv(t)
	bareText, _ := initBareCLIFleetRepo(t, "hint-text-fleet", map[string]string{"fleet.yaml": manifest})
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "join", bareText}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit when post-join sync fails on unknown pack")
	}
	stdoutStr := out.String()
	for _, want := range []string{
		"Daemon hint: seed.daemon.enabled=true",
		"Required secret hints:",
		"FLEET_HINT_SECRET",
		"Secret readiness (equip check):",
		"opskit equip secret FLEET_HINT_SECRET env.FLEET_HINT_SECRET",
	} {
		if !strings.Contains(stdoutStr, want) {
			t.Fatalf("expected stdout to contain %q even when sync fails, got:\n%s", want, stdoutStr)
		}
	}
}

func TestFleetUpdateShowsExistingAndIncomingMCPDiffAndHelpLine(t *testing.T) {
	// Verify top-level help lists all fleet subcommands.
	var helpOut, helpErr bytes.Buffer
	if code := run([]string{"--help"}, &helpOut, &helpErr); code != 0 {
		t.Fatalf("--help failed (%d): %s", code, helpErr.String())
	}
	if !strings.Contains(helpOut.String(), "(init|status|join|update|trust)") {
		t.Fatalf("expected top-level help to list fleet subcommands (init|status|join|update|trust), got:\n%s", helpOut.String())
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{home, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	t.Chdir(home)

	bareDir, workDir := initBareCLIFleetRepo(t, "diff-fleet", map[string]string{
		"fleet.yaml": `version: 1
name: diff-fleet
live:
  mcps:
    tool-x:
      command: node
      args: ["v1.js"]
      env_refs:
        API_KEY: env.OLD_KEY
`,
	})

	var out, errBuf bytes.Buffer
	if code := run([]string{"fleet", "join", bareDir, "--yes", "--no-sync"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet join failed (%d): %s", code, errBuf.String())
	}

	commitCLIFleetFiles(t, workDir, "feat: update tool-x command and env_refs", map[string]string{
		"fleet.yaml": `version: 1
name: diff-fleet
live:
  mcps:
    tool-x:
      command: python3
      args: ["v2.py"]
      env_refs:
        API_KEY: env.NEW_KEY
`,
	})
	runCLITestGit(t, workDir, "push", "origin", "main")

	// Approval refusal text output (renderPendingMCPs) shows both existing and incoming command/args/env_refs.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--no-sync"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit when executable MCP update is unapproved")
	}
	errStr := errBuf.String()
	for _, want := range []string{
		"existing:",
		`command="node"`,
		"args=[v1.js]",
		"env_refs={API_KEY=env.OLD_KEY}",
		"incoming:",
		`command="python3"`,
		"args=[v2.py]",
		"env_refs={API_KEY=env.NEW_KEY}",
	} {
		if !strings.Contains(errStr, want) {
			t.Fatalf("expected approval prompt stderr to contain %q, got:\n%s", want, errStr)
		}
	}

	// Dry-run text output (runFleetUpdate) also shows both existing and incoming command/args/env_refs.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--dry-run"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet update --dry-run failed (%d): %s", code, errBuf.String())
	}
	dryStr := out.String()
	for _, want := range []string{
		"live mcp tool-x (modified):",
		`existing=[command="node" args=[v1.js] env_refs={API_KEY=env.OLD_KEY}]`,
		`incoming=[command="python3" args=[v2.py] env_refs={API_KEY=env.NEW_KEY}]`,
	} {
		if !strings.Contains(dryStr, want) {
			t.Fatalf("expected dry-run stdout to contain %q, got:\n%s", want, dryStr)
		}
	}
}

func TestFleetUpdateDryRunJSONIncludesSyncPreviewTargetsInProvenance(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{home, cfgDir, dataDir, filepath.Join(home, ".claude")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	t.Chdir(home)

	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	bareDir, workDir := initBareCLIFleetRepo(t, "prov-fleet", map[string]string{
		"rules/base.md": "# Base Rule\n",
	})

	var out, errBuf bytes.Buffer
	if code := run([]string{"fleet", "join", bareDir, "--yes", "--no-sync"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet join failed (%d): %s", code, errBuf.String())
	}

	commitCLIFleetFiles(t, workDir, "feat: add second rule", map[string]string{
		"rules/extra.md": "# Extra Rule\n",
	})
	runCLITestGit(t, workDir, "push", "origin", "main")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet update --dry-run --json failed (%d): %s", code, errBuf.String())
	}
	var dryRep fleetUpdateCLIReport
	if err := unmarshalEnvelopeData(out.Bytes(), &dryRep); err != nil {
		t.Fatalf("decode dry-run json: %v\n%s", err, out.String())
	}
	if dryRep.Provenance == nil || len(dryRep.Provenance.OverlayChanges) != 1 {
		t.Fatalf("expected overlay provenance, got %+v", dryRep.Provenance)
	}
	if dryRep.Provenance.OverlayChanges[0].CommitCount != 1 || !slices.Contains(dryRep.Provenance.OverlayChanges[0].ChangedFiles, "rules/extra.md") {
		t.Fatalf("unexpected overlay delta: %+v", dryRep.Provenance.OverlayChanges[0])
	}
	if len(dryRep.Provenance.Targets) == 0 {
		t.Fatalf("expected sync --dry-run preview targets in Provenance, got %+v", dryRep.Provenance)
	}
	for _, tgt := range dryRep.Provenance.Targets {
		if tgt.Action == "skip_unchanged" {
			t.Fatalf("unexpected skip_unchanged target in provenance: %+v", tgt)
		}
	}

	// Verify human-readable text output for both --dry-run and apply renders Provenance Summary.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--dry-run"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet update --dry-run text failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Provenance Summary:") || !strings.Contains(out.String(), "overlay prov-fleet: 1 commit(s)") {
		t.Fatalf("expected Provenance Summary in fleet update --dry-run text, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fleet", "update", "--yes"}, &out, &errBuf); code != 0 {
		t.Fatalf("fleet update --yes text failed (%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Provenance Summary:") || !strings.Contains(out.String(), "overlay prov-fleet: 1 commit(s)") || !strings.Contains(out.String(), "targets (") {
		t.Fatalf("expected Provenance Summary with overlay and target deltas in fleet update --yes text, got:\n%s", out.String())
	}
}
