package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/contextbundle"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/store"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

func isolateEnv(t *testing.T, base string) (homeDir, cfgDir, dataDir string) {
	t.Helper()
	homeDir = filepath.Join(base, "home")
	cfgDir = filepath.Join(base, "cfg")
	dataDir = filepath.Join(base, "data")
	for _, d := range []string{homeDir, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	t.Setenv("PATH", hermeticPATH(t, base))
	return homeDir, cfgDir, dataDir
}

// hermeticPATH is the PATH tests run with: only the tools the suite shells out
// to (git; bash and sh because adopt resolves a hook command's interpreter on
// PATH, so its plan evidence differs without them). It leaves out go on purpose
// (see TestHermeticPATHHasNoGoTool). Harness adapters probe PATH
// for their CLIs (claude, codex, hermes, ...), so inheriting the developer's PATH
// made sync plans, and every golden built from them, depend on which agents
// happen to be installed on the machine.
//
// On Unix the tools are symlinked into an otherwise empty directory under base,
// because the directory holding git (/usr/bin, /opt/homebrew/bin) usually holds
// agent CLIs too. On Windows Git for Windows cannot be relocated, so the PATH is
// the directory of git plus Git's own mingw64/usr bin directories, none
// of which hold agent CLIs.
func hermeticPATH(t *testing.T, base string) string {
	t.Helper()
	tools := map[string]string{}
	for _, tool := range []string{"git", "bash", "sh"} {
		bin, err := exec.LookPath(tool)
		if err != nil {
			t.Logf("hermeticPATH: %s not found on PATH", tool)
			continue
		}
		tools[tool] = bin
	}
	if runtime.GOOS != "windows" {
		binDir := filepath.Join(base, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", binDir, err)
		}
		for tool, bin := range tools {
			if err := os.Symlink(bin, filepath.Join(binDir, tool)); err != nil {
				t.Fatalf("symlink %s: %v", tool, err)
			}
		}
		return binDir
	}
	var dirs []string
	add := func(d string) {
		for _, have := range dirs {
			if have == d {
				return
			}
		}
		dirs = append(dirs, d)
	}
	for _, bin := range tools {
		add(filepath.Dir(bin))
	}
	if out, err := exec.Command("git", "--exec-path").Output(); err == nil {
		execPath := filepath.FromSlash(strings.TrimSpace(string(out)))
		root := filepath.Dir(filepath.Dir(filepath.Dir(execPath))) // <git>/mingw64/libexec/git-core -> <git>
		for _, d := range []string{execPath, filepath.Join(root, "mingw64", "bin"), filepath.Join(root, "usr", "bin")} {
			if info, err := os.Stat(d); err == nil && info.IsDir() {
				add(d)
			}
		}
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "opskit ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "opskit") {
		t.Fatalf("unexpected help output: %q", out.String())
	}
}

// TestCLIRemovedCommandsAreUnknown pins that the old-kit commands left no
// special handling behind: they get the ordinary unknown-command error and are
// absent from the help text.
func TestCLIRemovedCommandsAreUnknown(t *testing.T) {
	for _, name := range []string{"migrate", "cutover"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{name, "--json"}, &out, &errBuf); code != 2 {
			t.Fatalf("%s: exit=%d, want 2", name, code)
		}
		if want := "opskit: unknown command \"" + name + "\""; !strings.Contains(errBuf.String(), want) {
			t.Fatalf("%s: stderr lacks %q:\n%s", name, want, errBuf.String())
		}
		if strings.Contains(errBuf.String(), "\n  "+name+" ") {
			t.Fatalf("%s: still listed in help:\n%s", name, errBuf.String())
		}
	}
}

// TestCLIDoctorCIJSON runs doctor --ci on a repository the test builds, not on this one's live
// working tree: CI's "Doctor CI Smoke Check" step runs doctor --ci --json on the real repository,
// and internal/denylist TestRepoDenylistClean scans it.
func TestCLIDoctorCIJSON(t *testing.T) {
	tmp := t.TempDir()
	isolateEnv(t, tmp)
	repoDir := filepath.Join(tmp, "repo")
	scanFixtureRepo(t, repoDir)

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "--repo", repoDir, "--ci", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("doctor --ci --json exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var rep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v\nraw=%s", err, out.String())
	}
	if rep.Summary.Total < 16 || rep.Summary.Fail != 0 || rep.Summary.Skip != 0 {
		t.Fatalf("unexpected doctor summary: %+v", rep.Summary)
	}
}

func TestCLIDoctorOutsideRepoSkipsAndFailsCI(t *testing.T) {
	outside := t.TempDir()
	isolateEnv(t, outside)

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()
	if err := os.Chdir(outside); err != nil {
		t.Fatalf("Chdir: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "--ci", "--json"}, &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected --ci outside repo to fail closed on StatusSkip, stdout=%s", out.String())
	}
	var rep doctor.Report
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v", err)
	}
	if rep.Summary.Skip != 1 {
		t.Fatalf("expected 1 skipped check outside repo, got %+v", rep.Summary)
	}
}

func TestCLIDoctorEquipMissingKeychainWarning(t *testing.T) {
	tmp := t.TempDir()
	_, cfgDir, _ := isolateEnv(t, tmp)
	if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte("version: 1\nsecrets:\n  LOCAL_KEY: keychain:opskit-nonexistent-test\n"), 0o600); err != nil {
		t.Fatalf("write equip.yaml: %v", err)
	}
	repoDir := filepath.Join(tmp, "repo")
	scanFixtureRepo(t, repoDir)

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "--repo", repoDir, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("doctor exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "1 unmet") {
		t.Fatalf("expected unmet secret count in doctor output, got:\n%s", out.String())
	}
}

func TestCLIEquipCheckAndExecEnvDedup(t *testing.T) {
	tmp := t.TempDir()
	equipPath := filepath.Join(tmp, "equip.yaml")
	if err := os.WriteFile(equipPath, []byte("version: 1\nsecrets:\n  DEMO_TOKEN: env.OPSKIT_TEST_DEMO_TOKEN\n"), 0o600); err != nil {
		t.Fatalf("write equip.yaml: %v", err)
	}
	t.Setenv("OPSKIT_TEST_DEMO_TOKEN", "in-memory-token-val")

	var out, errBuf bytes.Buffer
	if code := run([]string{"equip", "check", "--equip", equipPath}, &out, &errBuf); code != 0 {
		t.Fatalf("equip check exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), "in-memory-token-val") {
		t.Fatalf("equip check leaked secret value: %s", out.String())
	}
	if !strings.Contains(out.String(), "met") {
		t.Fatalf("expected met status in equip check output: %s", out.String())
	}

	deduped := setEnvDedup([]string{"PATH=/usr/bin", "DEMO_TOKEN=old", "demo_token=old2"}, "DEMO_TOKEN", "newval", true)
	count := 0
	for _, entry := range deduped {
		if strings.HasPrefix(strings.ToUpper(entry), "DEMO_TOKEN=") {
			count++
			if entry != "DEMO_TOKEN=newval" {
				t.Fatalf("unexpected dedup entry: %q", entry)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 DEMO_TOKEN entry after dedup, got %d (%v)", count, deduped)
	}

	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(tmp, "missing-cfg"))
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"exec-env", "--", "go", "version"}, &out, &errBuf); code != 0 {
		t.Fatalf("exec-env without --secret failed: code=%d stderr=%s", code, errBuf.String())
	}
}

func TestCLIEndToEndEnrollProfileSyncDoctorAll9Adapters(t *testing.T) {
	tmp := t.TempDir()
	homeDir, _, dataDir := isolateEnv(t, tmp)
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
		t.Fatalf("mkdir .git/info: %v", err)
	}

	var out, errBuf bytes.Buffer

	// 1. Enroll public repo.
	if code := run([]string{"enroll", "--repo", repoDir, "--profile", "standard", "--public-repo"}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 2. Init machine profile and explicitly enable all 9 harnesses + set-mcp.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"profile", "init", "--default", "standard"}, &out, &errBuf); code != 0 {
		t.Fatalf("profile init failed: code=%d stderr=%s", code, errBuf.String())
	}
	for _, h := range []string{"antigravity", "claude", "codex", "gemini", "grok", "hermes", "kimi", "opencode", "t3"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"profile", "set-harness", h, "--enabled=true"}, &out, &errBuf); code != 0 {
			t.Fatalf("profile set-harness %s failed: code=%d stderr=%s", h, code, errBuf.String())
		}
	}
	if code := run([]string{"profile", "set-mcp", "custom", "--command", "echo", "--args", "hello"}, &out, &errBuf); code != 0 {
		t.Fatalf("profile set-mcp failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 3. Initial sync --check must exit 1 (needs apply).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repoDir, "--check"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected initial sync --check exit 1, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 4. Apply sync across all 9 adapters.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repoDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync apply failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var applyRes syncer.ApplyResult
	if err := unmarshalEnvelopeData(out.Bytes(), &applyRes); err != nil {
		t.Fatalf("decode ApplyResult: %v", err)
	}
	if applyRes.Applied == 0 {
		t.Fatalf("expected Applied > 0, got %+v", applyRes)
	}

	// Verify key outputs and zero symlinks. enroll --public-repo writes projection: local, so the
	// rules go to the untracked CLAUDE.local.md and no CLAUDE.md pointer is written.
	if claudeLocal, err := os.ReadFile(filepath.Join(repoDir, "CLAUDE.local.md")); err != nil || !strings.Contains(string(claudeLocal), "# ") {
		t.Fatalf("CLAUDE.local.md = (%q, %v), want the compiled rules", string(claudeLocal), err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "CLAUDE.md")); !os.IsNotExist(err) {
		t.Fatalf("expected no CLAUDE.md pointer with projection: local, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "GEMINI.md")); !os.IsNotExist(err) {
		t.Fatalf("expected repo GEMINI.md not to be emitted, got err=%v", err)
	}
	geminiSettings, err := os.ReadFile(filepath.Join(homeDir, ".gemini", "settings.json"))
	if err != nil || !strings.Contains(string(geminiSettings), `"AGENTS.override.md"`) {
		t.Fatalf("expected ~/.gemini/settings.json context.fileName with AGENTS.override.md, got %q (err=%v)", string(geminiSettings), err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".opskit", "kit.lock")); err != nil {
		t.Fatalf("missing repo kit.lock: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "kit.lock")); err != nil {
		t.Fatalf("missing machine kit.lock: %v", err)
	}
	excludeData, err := os.ReadFile(filepath.Join(repoDir, ".git", "info", "exclude"))
	if err != nil || !strings.Contains(string(excludeData), ".opskit/kit.lock") {
		t.Fatalf("public_repo exclude missing .opskit/kit.lock: %q (err=%v)", string(excludeData), err)
	}
	for _, root := range []string{repoDir, homeDir} {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
			if werr == nil && d.Type()&os.ModeSymlink != 0 {
				t.Fatalf("unexpected symlink created at %s", p)
			}
			return nil
		})
	}

	// 5. Second sync --check must exit 0 (fully idempotent).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repoDir, "--check"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected 2nd sync --check exit 0, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 6. Doctor --ci --json must exit 0 with 0 fails and 0 skips. The projected hooks run `opskit` by
	// name and doctor checks that it resolves, so put a stand-in on the otherwise hermetic PATH.
	stubDir := t.TempDir()
	stubName := "opskit"
	if runtime.GOOS == "windows" {
		stubName += ".exe"
	}
	if err := os.WriteFile(filepath.Join(stubDir, stubName), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--repo", repoDir, "--ci", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor --ci --json failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 7. Doctor --board prints mechanism status board covering all 9 harnesses + sync + canary.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--repo", repoDir, "--board"}, &out, &errBuf); code != 0 {
		t.Fatalf("doctor --board failed: code=%d stderr=%s", code, errBuf.String())
	}
	boardText := out.String()
	for _, want := range []string{"antigravity", "claude", "codex", "gemini", "grok", "hermes", "kimi", "opencode", "t3", "sync", "canary", "budget"} {
		if !strings.Contains(boardText, want) {
			t.Errorf("board output missing %q:\n%s", want, boardText)
		}
	}
}

func TestCLISyncSkipsUninstalledHarnesses(t *testing.T) {
	tmp := t.TempDir()
	homeDir, _, _ := isolateEnv(t, tmp)
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(gitInfoDir(t, repoDir), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"enroll", "--repo", repoDir, "--profile", "solo"}, &out, &errBuf); code != 0 {
		t.Fatalf("enroll failed: code=%d stderr=%s", code, errBuf.String())
	}
	if code := run([]string{"profile", "init", "--default", "solo"}, &out, &errBuf); code != 0 {
		t.Fatalf("profile init failed: code=%d stderr=%s", code, errBuf.String())
	}

	// Clean home + hermetic PATH (no agent CLIs) -> zero detected harnesses -> zero files written until enabled or installed.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repoDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync failed: code=%d stderr=%s", code, errBuf.String())
	}
	var res1 syncer.ApplyResult
	if err := unmarshalEnvelopeData(out.Bytes(), &res1); err != nil {
		t.Fatalf("decode ApplyResult: %v", err)
	}
	if res1.Applied != 0 || len(res1.Items) != 0 {
		t.Fatalf("expected 0 items when no harness is installed, got %+v", res1)
	}

	// Detecting ~/.claude causes only claude targets to sync cleanly.
	if err := os.MkdirAll(filepath.Join(homeDir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repoDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync after ~/.claude created failed: code=%d stderr=%s", code, errBuf.String())
	}
	var res2 syncer.ApplyResult
	if err := unmarshalEnvelopeData(out.Bytes(), &res2); err != nil {
		t.Fatalf("decode ApplyResult 2: %v", err)
	}
	if res2.Applied == 0 {
		t.Fatalf("expected claude targets applied once detected, got %+v", res2)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "GEMINI.md")); err == nil {
		t.Fatalf("unexpected GEMINI.md written when gemini is not installed")
	}
}

func TestCLIEquipSecretAndExecEnvProfileFallbackAndValidation(t *testing.T) {
	tmp := t.TempDir()
	_, cfgDir, _ := isolateEnv(t, tmp)
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer

	// Invalid set-harness must fail with exit 2.
	if code := run([]string{"profile", "set-harness", "unknown-tool"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown harness, got %d (stderr=%s)", code, errBuf.String())
	}
	// Mutually exclusive sync scopes must fail with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo-only", "--machine-only", "--repo", repoDir}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for --repo-only --machine-only, got %d", code)
	}

	// 1. Test `opskit equip secret` preserving comments + `equip check`.
	equipPath := filepath.Join(cfgDir, "equip.yaml")
	if err := os.WriteFile(equipPath, []byte("# machine secret refs\nversion: 1\nsecrets:\n  EXISTING_REF: env.OPSKIT_TEST_EXISTING\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPSKIT_TEST_EXISTING", "val1")
	t.Setenv("OPSKIT_TEST_NEW", "val2")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"equip", "secret", "NEW_KEY", "env.OPSKIT_TEST_NEW", "--equip", equipPath}, &out, &errBuf); code != 0 {
		t.Fatalf("equip secret failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	equipBytes, err := os.ReadFile(equipPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(equipBytes), "# machine secret refs") || !strings.Contains(string(equipBytes), "NEW_KEY: env.OPSKIT_TEST_NEW") {
		t.Fatalf("unexpected equip.yaml after secret update:\n%s", string(equipBytes))
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"equip", "check", "--equip", equipPath}, &out, &errBuf); code != 0 {
		t.Fatalf("equip check failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 2. Test `profile set-mcp --env-ref` and `exec-env` falling back to profile.yaml when equip.yaml is removed.
	if err := os.Remove(equipPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"profile", "init", "--default", "standard"}, &out, &errBuf); code != 0 {
		t.Fatalf("profile init failed: code=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"profile", "set-mcp", "demo", "--command", "echo", "--env-ref", "DEMO_API_KEY=env.OPSKIT_TEST_NEW"}, &out, &errBuf); code != 0 {
		t.Fatalf("profile set-mcp --env-ref failed: code=%d stderr=%s", code, errBuf.String())
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()
	if err := os.Chdir(repoDir); err != nil {
		t.Fatal(err)
	}

	// The child is this test binary (see TestMain), not `go`: the go command leaves a
	// detached telemetry process that writes under HOME after it exits, so the
	// temporary folder's removal raced it.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(testPrintEnvVar, "DEMO_API_KEY")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"exec-env", "--secret", "DEMO_API_KEY", "--", exe}, &out, &errBuf); code != 0 {
		t.Fatalf("exec-env fallback via profile.yaml failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if out.String() != "val2" {
		t.Fatalf("exec-env child saw DEMO_API_KEY=%q, want the value resolved through profile.yaml (%q)", out.String(), "val2")
	}
}

// testPrintEnvVar makes the test binary print one variable and exit (see TestMain).
const testPrintEnvVar = "OPSKIT_TEST_PRINT_ENV"

// TestHermeticPATHHasNoGoTool guards the cleanup of every test that uses isolateEnv:
// the go command starts a detached telemetry process that writes under HOME after
// the command returns, so a test that ran it under a temporary HOME failed its
// folder's removal at random ("directory not empty"). Without go on the test PATH,
// such a test fails every time instead.
func TestHermeticPATHHasNoGoTool(t *testing.T) {
	isolateEnv(t, t.TempDir())
	if p, err := exec.LookPath("go"); err == nil {
		t.Fatalf("the hermetic test PATH holds the go command (%s); a test that runs it races its own temporary folder's removal", p)
	}
}

func TestCLIContextAndMCPStdio(t *testing.T) {
	tmp := t.TempDir()
	_, _, _ = isolateEnv(t, tmp)
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed one curated entry directly so search_memory has something to surface.
	memPath, err := paths.Default().MemoryDBPath()
	if err != nil {
		t.Fatal(err)
	}
	memStore, err := store.OpenMemoryStore(memPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memStore.WriteEntry(context.Background(), store.Entry{
		ID: "seed-1", Project: "repo", Scope: "project", Runtime: "claude", Kind: "decision",
		Title: "Seeded decision", Summary: "Sum", Body: "Body", Tags: []string{"arcB", "tagA"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = memStore.Close()

	var out, errBuf bytes.Buffer
	// Verify `opskit context --full --json`.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"context", "--full", "--json", "--repo", repoDir}, &out, &errBuf); code != 0 {
		t.Fatalf("context failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var bundle contextbundle.Bundle
	if err := unmarshalEnvelopeData(out.Bytes(), &bundle); err != nil {
		t.Fatalf("decode context bundle: %v\n%s", err, out.String())
	}
	if bundle.ProjectSlug != "repo" || bundle.Profile != "standard" {
		t.Fatalf("unexpected bundle metadata: %+v", bundle)
	}

	// Drive `opskit mcp` over stdio with initialize, notification, tools/list, ops_context, and search_memory.
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ops_context","arguments":{"mode":"delta"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_memory","arguments":{"query":"Seeded"}}}`,
	}, "\n") + "\n"

	out.Reset()
	errBuf.Reset()
	if code := runWithStdin([]string{"mcp", "--repo", repoDir, "--runtime", "claude"}, strings.NewReader(requests), &out, &errBuf); code != 0 {
		t.Fatalf("opskit mcp failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses (notification must stay silent), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"ops_context"`) || !strings.Contains(lines[1], `"bus_manage"`) || strings.Contains(lines[1], `"room_read"`) {
		t.Fatalf("tools/list unexpected gated tools: %s", lines[1])
	}
	if !strings.Contains(lines[2], "project=repo") {
		t.Fatalf("ops_context response unexpected: %s", lines[2])
	}
	if !strings.Contains(lines[3], "Seeded decision") || !strings.Contains(lines[3], "{arcB,tagA}") {
		t.Fatalf("search_memory failed to surface the seeded entry with its tags: %s", lines[3])
	}

	// S1: Nonexistent --repo fails loudly on context/mcp.
	var badOut, badErr bytes.Buffer
	if code := run([]string{"context", "--repo", filepath.Join(tmp, "does-not-exist")}, &badOut, &badErr); code != 1 {
		t.Fatalf("expected context --repo nonexistent exit 1, got %d (%s)", code, badErr.String())
	}

	// M13: Malformed profile.yaml must fail context/mcp instead of silently falling back offline.
	badCfg := filepath.Join(tmp, "bad-cfg")
	_ = os.MkdirAll(badCfg, 0o700)
	_ = os.WriteFile(filepath.Join(badCfg, "profile.yaml"), []byte("version: 1\nunknown_field: true\n"), 0o600)
	t.Setenv("OPSKIT_CONFIG_DIR", badCfg)
	badOut.Reset()
	badErr.Reset()
	if code := run([]string{"context", "--repo", repoDir}, &badOut, &badErr); code != 1 || !strings.Contains(badErr.String(), "parse") {
		t.Fatalf("expected malformed profile.yaml failure, got code=%d stderr=%q", code, badErr.String())
	}
}
