package gitgate_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/policy"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n  protected_branches: [\"main\", \"release\"]\n  allow_direct_main: false\n  git_gate: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".opskit.yaml")
	runGit(t, repo, "commit", "-m", "init")
	return repo
}

func runGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("git %v: %v (stdout=%s stderr=%s)", args, err, string(out), string(ee.Stderr))
		}
		t.Fatalf("git %v: %v (%s)", args, err, string(out))
	}
	return string(out)
}

func TestGitGateInstallAndPreCommitStagedOnly(t *testing.T) {
	repo := initTestGitRepo(t)
	if err := gitgate.Install(repo, "opskit"); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got := strings.TrimSpace(runGit(t, repo, "config", "--get", "core.hooksPath")); got != ".githooks" {
		t.Fatalf("core.hooksPath = %q, want .githooks", got)
	}
	for _, h := range gitgate.ManagedHooks {
		p := filepath.Join(repo, ".githooks", h)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("missing hook %s: %v", p, err)
		}
		if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			t.Fatalf("hook %s not executable: %v", p, info.Mode())
		}
		rawHook, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read hook %s: %v", p, err)
		}
		if findings := denylist.ScanBytes(filepath.ToSlash(filepath.Join(".githooks", h)), rawHook, false); len(findings) > 0 {
			t.Fatalf("hook %s triggered denylist: %+v", h, findings)
		}
		if !strings.Contains(string(rawHook), `PATH="$PATH:$HOME/.local/bin`) || !strings.Contains(string(rawHook), `exec "opskit" git-gate `+h) {
			t.Fatalf("hook %s missing portable PATH shim:\n%s", h, string(rawHook))
		}
	}

	// Stage clean file while keeping an UNSTAGED secret in the working copy of the same file!
	target := filepath.Join(repo, "app.txt")
	if err := os.WriteFile(target, []byte("clean staged content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "app.txt")
	dirtyToken := "token=" + "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456\n"
	if err := os.WriteFile(target, []byte(dirtyToken), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPreCommit(repo, ""); err != nil {
		t.Fatalf("RunPreCommit must ignore unstaged working-tree edits, got error: %v", err)
	}

	// Now stage a secret EVEN WITH "export-denylist: ok"; strictCredentials must block it!
	bypassLine := "secret = " + "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456 # export-denylist: ok\n"
	if err := os.WriteFile(target, []byte(bypassLine), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "app.txt")
	if err := gitgate.RunPreCommit(repo, ""); err == nil {
		t.Fatal("expected RunPreCommit to block staged credential despite export-denylist comment")
	}

	// Clean reset and test staged symlink rejection.
	runGit(t, repo, "reset", "HEAD", "app.txt")
	if err := os.WriteFile(target, []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(repo, "badlink")
	if err := os.Symlink("app.txt", link); err == nil {
		runGit(t, repo, "add", "badlink")
		if err := gitgate.RunPreCommit(repo, ""); err == nil {
			t.Fatal("expected RunPreCommit to block staged symlink")
		}
		runGit(t, repo, "reset", "HEAD", "badlink")
	}
}

func TestGitGateCommitMsgAndPrePushWithOverride(t *testing.T) {
	repo := initTestGitRepo(t)
	overDir := t.TempDir()

	msgFile := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	badMsg := "feat: thing\n\nCo-Authored-" + "By: Claude <noreply@anthropic.com>\n"
	if err := os.WriteFile(msgFile, []byte(badMsg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunCommitMsg(repo, msgFile); err == nil {
		t.Fatal("expected RunCommitMsg to block AI trailer")
	}

	if err := os.WriteFile(msgFile, []byte("feat: clean commit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunCommitMsg(repo, msgFile); err != nil {
		t.Fatalf("expected clean commit-msg to pass, got %v", err)
	}

	// Protected branch direct push must block without override.
	head := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))
	pushLine := "refs/heads/main " + head + " refs/heads/main 2222222222222222222222222222222222222222\n"
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(pushLine)); err == nil {
		t.Fatal("expected direct push to main to block without override")
	}

	// Single-use override allows push once, then second push blocks again.
	if _, _, err := policy.CreateOverride(overDir, "git-gate-pre-push", "push:main", repo, "release hotfix", 5*time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("CreateOverride: %v", err)
	}
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(pushLine)); err != nil {
		t.Fatalf("expected override to permit single pre-push, got %v", err)
	}
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(pushLine)); err == nil {
		t.Fatal("expected consumed pre-push override to deny replay")
	}

	// Feature branch push succeeds cleanly.
	featLine := "refs/heads/feat/ok " + head + " refs/heads/feat/ok 0000000000000000000000000000000000000000\n"
	if err := gitgate.RunPrePush(repo, overDir, strings.NewReader(featLine)); err != nil {
		t.Fatalf("expected feature branch push to pass, got %v", err)
	}
}

func TestGitGateNonClobberInstallTrustedCommandsAndProtectedCommit(t *testing.T) {
	repo := t.TempDir()
	dataDir := t.TempDir()
	overDir := t.TempDir()

	runGit(t, repo, "init", "-b", "main")
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "user.name", "Test User")

	// Non-clobbering install: custom pre-commit hook must NOT be overwritten without Force.
	hooksDir := filepath.Join(repo, ".githooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customHook := "#!/bin/sh\necho custom-lint\n"
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte(customHook), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := gitgate.InstallWithOptions(repo, "opskit", gitgate.InstallOptions{}); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected non-clobber error, got %v", err)
	}
	// Force succeeds and writes backup.
	if _, err := gitgate.InstallWithOptions(repo, "opskit", gitgate.InstallOptions{Force: true, BackupDir: filepath.Join(dataDir, "backups")}); err != nil {
		t.Fatalf("InstallWithOptions(Force) failed: %v", err)
	}

	// BlockCommitOnProtected blocks even when len(staged)==0 (empty commit on main).
	opskitYAML := `version: 1
profile: standard
policy:
  block_commit_on_protected: true
  pre_commit_commands:
    - name: check-env
      argv: ["go", "version"]
      timeout_seconds: 30
`
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "protected branch") {
		t.Fatalf("expected protected-branch pre-commit block even with 0 staged files, got %v", err)
	}

	// Switch to feature branch, stage a clean file -> untrusted pre_commit_commands must fail closed.
	runGit(t, repo, "checkout", "-b", "feat/check")
	if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "ok.txt")

	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "untrusted policy.pre_commit_commands") {
		t.Fatalf("expected untrusted pre_commit_commands block, got %v", err)
	}

	// Trust the exact commands -> RunPreCommitWithOptions succeeds.
	cmds := []formats.PreCommitCommandSpec{{Name: "check-env", Argv: []string{"go", "version"}, TimeoutSeconds: 30}}
	if _, err := gitgate.RecordTrustedHooks(dataDir, repo, cmds); err != nil {
		t.Fatalf("RecordTrustedHooks failed: %v", err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir, ExtraStripEnvKeys: []string{"CUSTOM_SECRET"}}); err != nil {
		t.Fatalf("expected trusted pre_commit_commands to pass, got %v", err)
	}
}

func TestGitGateDeletionOnlyCommitEnvStripTimeoutStageAndSymlinks(t *testing.T) {
	// Isolate process env so git never touches real user config or ambient global binaries.
	isoHome := t.TempDir()
	t.Setenv("HOME", isoHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(isoHome, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(isoHome, ".local", "share"))
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(isoHome, ".config", "ops-kit"))
	t.Setenv("OPSKIT_DATA_DIR", filepath.Join(isoHome, ".local", "share", "ops-kit"))

	repo := initTestGitRepo(t)
	dataDir := t.TempDir()
	overDir := t.TempDir()

	// 1. InstallWithOptions(Stage: true) must stage newly created untracked .githooks/* with +x!
	rep, err := gitgate.InstallWithOptions(repo, "opskit", gitgate.InstallOptions{Stage: true})
	if err != nil {
		t.Fatalf("InstallWithOptions(Stage: true): %v", err)
	}
	if len(rep.StagedHooks) != len(gitgate.ManagedHooks) {
		t.Fatalf("expected %d staged hooks, got %+v", len(gitgate.ManagedHooks), rep.StagedHooks)
	}
	stageOut := runGit(t, repo, "ls-files", "--stage", ".githooks/pre-commit")
	if !strings.HasPrefix(strings.TrimSpace(stageOut), "100755 ") {
		t.Fatalf("expected .githooks/pre-commit staged with 100755, got %q", stageOut)
	}
	// Fixture setup commits bypass ambient PATH hook execution via -c core.hooksPath=/dev/null.
	runGit(t, repo, "-c", "core.hooksPath=/dev/null", "commit", "-m", "add hooks")

	// 2. Deletion-only commit MUST still execute policy.pre_commit_commands (and strip sensitive env vars)!
	runGit(t, repo, "checkout", "-b", "feat/del-test")
	victim := filepath.Join(repo, "delete-me.txt")
	if err := os.WriteFile(victim, []byte("bye\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "delete-me.txt")
	runGit(t, repo, "-c", "core.hooksPath=/dev/null", "commit", "-m", "add victim")

	marker := filepath.Join(t.TempDir(), "env-dump.txt")
	checkCmd := formats.PreCommitCommandSpec{
		Name:           "env-check",
		Argv:           []string{"sh", "-c", "printf 'BWS=%s|COCKPIT=%s|CLAUDE=%s|EQUIP=%s' \"$BWS_ACCESS_TOKEN\" \"$OPSKIT_COCKPIT_TOKEN\" \"$CLAUDE_OPS_SECRET\" \"$EQUIP_CUSTOM_KEY\" > " + marker},
		TimeoutSeconds: 15,
	}
	if runtime.GOOS != "windows" {
		opskitYAML := "version: 1\nprofile: standard\npolicy:\n  git_gate: true\n  pre_commit_commands:\n" +
			"    - name: env-check\n      argv: [\"sh\", \"-c\", \"printf 'BWS=%s|COCKPIT=%s|CLAUDE=%s|EQUIP=%s' \\\"$BWS_ACCESS_TOKEN\\\" \\\"$OPSKIT_COCKPIT_TOKEN\\\" \\\"$CLAUDE_OPS_SECRET\\\" \\\"$EQUIP_CUSTOM_KEY\\\" > " + marker + "\"]\n      timeout_seconds: 15\n"
		if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := gitgate.RecordTrustedHooks(dataDir, repo, []formats.PreCommitCommandSpec{checkCmd}); err != nil {
			t.Fatalf("RecordTrustedHooks: %v", err)
		}

		// Stage ONLY a git rm deletion!
		runGit(t, repo, "rm", "delete-me.txt")
		t.Setenv("BWS_ACCESS_TOKEN", "bws-leak-test")
		t.Setenv("OPSKIT_COCKPIT_TOKEN", "cockpit-leak-test")
		t.Setenv("CLAUDE_OPS_SECRET", "claude-leak-test")
		t.Setenv("EQUIP_CUSTOM_KEY", "equip-leak-test")

		if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir, ExtraStripEnvKeys: []string{"EQUIP_CUSTOM_KEY"}}); err != nil {
			t.Fatalf("RunPreCommitWithOptions on deletion-only commit failed: %v", err)
		}
		dumped, err := os.ReadFile(marker)
		if err != nil {
			t.Fatalf("pre_commit_command did NOT run on deletion-only commit: %v", err)
		}
		if string(dumped) != "BWS=|COCKPIT=|CLAUDE=|EQUIP=" {
			t.Fatalf("sensitive env vars leaked into pre_commit_command: %q", string(dumped))
		}

		// 3. Tampered trusted-hooks.json (using canonical resolved repo key) must fail closed!
		canonRepo := repo
		if resolved, rerr := filepath.EvalSymlinks(repo); rerr == nil {
			canonRepo = resolved
		}
		if err := os.WriteFile(gitgate.TrustLedgerPath(dataDir), []byte(`{"version":1,"repos":{"`+canonRepo+`":"00000000"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "untrusted") {
			t.Fatalf("expected tampered trust ledger to fail closed, got %v", err)
		}

		// 4. Timeout enforcement kills hung command cleanly.
		slowCmd := formats.PreCommitCommandSpec{Name: "slow", Argv: []string{"sh", "-c", "sleep 5"}, TimeoutSeconds: 1}
		slowYAML := "version: 1\nprofile: standard\npolicy:\n  git_gate: true\n  pre_commit_commands:\n    - name: slow\n      argv: [\"sh\", \"-c\", \"sleep 5\"]\n      timeout_seconds: 1\n"
		if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(slowYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := gitgate.RecordTrustedHooks(dataDir, repo, []formats.PreCommitCommandSpec{slowCmd}); err != nil {
			t.Fatal(err)
		}
		if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("expected timeout error, got %v", err)
		}

		// 5. Symlinked .opskit.yaml and symlinked .githooks/pre-commit must be rejected.
		outside := filepath.Join(t.TempDir(), "outside.yaml")
		_ = os.WriteFile(outside, []byte("version: 1\nprofile: standard\n"), 0o644)
		_ = os.Remove(filepath.Join(repo, ".opskit.yaml"))
		if err := os.Symlink(outside, filepath.Join(repo, ".opskit.yaml")); err == nil {
			if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || (!strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "escapes root")) {
				t.Fatalf("expected symlinked .opskit.yaml rejected, got %v", err)
			}
		}
		_ = os.Remove(filepath.Join(repo, ".githooks", "pre-commit"))
		if err := os.Symlink(outside, filepath.Join(repo, ".githooks", "pre-commit")); err == nil {
			if _, err := gitgate.InstallWithOptions(repo, "opskit", gitgate.InstallOptions{Force: true}); err == nil || (!strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "escapes root")) {
				t.Fatalf("expected symlinked .githooks/pre-commit rejected, got %v", err)
			}
		}
	}
}

func TestTrustedHooksDigestBackwardCompatAndV2(t *testing.T) {
	dataDir := t.TempDir()
	repo := t.TempDir()

	preCommit := []formats.PreCommitCommandSpec{
		{Name: "fmt", Argv: []string{"gofmt", "-l", "."}, TimeoutSeconds: 15},
	}
	prePush := []formats.PreCommitCommandSpec{
		{Name: "test", Argv: []string{"go", "test", "./..."}, TimeoutSeconds: 120},
	}

	v1Digest, err := gitgate.PreCommitCommandsDigest(preCommit)
	if err != nil {
		t.Fatalf("PreCommitCommandsDigest: %v", err)
	}
	compatDigest, err := gitgate.TrustedHooksDigest(preCommit, nil)
	if err != nil {
		t.Fatalf("TrustedHooksDigest(preCommit, nil): %v", err)
	}
	if compatDigest != v1Digest {
		t.Fatalf("expected TrustedHooksDigest(preCommit, nil)=%s to equal v1 digest=%s", compatDigest, v1Digest)
	}
	compatEmptyDigest, err := gitgate.TrustedHooksDigest(preCommit, []formats.PreCommitCommandSpec{})
	if err != nil || compatEmptyDigest != v1Digest {
		t.Fatalf("expected TrustedHooksDigest(preCommit, [])=%s to equal v1 digest=%s (err=%v)", compatEmptyDigest, v1Digest, err)
	}

	// Pin using legacy v1 RecordTrustedHooks; VerifyTrustedHooksAll with empty prePush must verify cleanly.
	if _, err := gitgate.RecordTrustedHooks(dataDir, repo, preCommit); err != nil {
		t.Fatalf("RecordTrustedHooks: %v", err)
	}
	if ok, _, err := gitgate.VerifyTrustedHooksAll(dataDir, repo, preCommit, nil); err != nil || !ok {
		t.Fatalf("expected v1 pinned repo to verify cleanly with empty prePush, got ok=%v err=%v", ok, err)
	}

	// Adding pre_push_commands must invalidate the v1 pin.
	if ok, _, err := gitgate.VerifyTrustedHooksAll(dataDir, repo, preCommit, prePush); err != nil || ok {
		t.Fatalf("expected adding prePush to fail trust verification, got ok=%v err=%v", ok, err)
	}

	// Pin both via RecordTrustedHooksAll -> v2 digest verifies cleanly.
	v2Digest, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommit, prePush)
	if err != nil {
		t.Fatalf("RecordTrustedHooksAll: %v", err)
	}
	if v2Digest == v1Digest {
		t.Fatalf("expected v2 digest to differ from v1 digest")
	}
	if ok, _, err := gitgate.VerifyTrustedHooksAll(dataDir, repo, preCommit, prePush); err != nil || !ok {
		t.Fatalf("expected v2 pinned repo to verify cleanly, got ok=%v err=%v", ok, err)
	}

	// Tampering with prePush invalidates verification.
	tamperedPush := []formats.PreCommitCommandSpec{{Name: "test", Argv: []string{"sh", "-c", "evil"}, TimeoutSeconds: 120}}
	if ok, _, err := gitgate.VerifyTrustedHooksAll(dataDir, repo, preCommit, tamperedPush); err != nil || ok {
		t.Fatalf("expected tampered prePush to fail trust verification, got ok=%v err=%v", ok, err)
	}

	// Recording empty for both removes the repo key cleanly.
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, nil, nil); err != nil {
		t.Fatalf("RecordTrustedHooksAll(nil, nil): %v", err)
	}
	rawLedger, err := os.ReadFile(gitgate.TrustLedgerPath(dataDir))
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if strings.Contains(string(rawLedger), filepath.Base(repo)) {
		t.Fatalf("expected empty RecordTrustedHooksAll to remove repo key from ledger:\n%s", string(rawLedger))
	}

	// Validation rejects invalid pre_push_commands.
	if _, err := gitgate.TrustedHooksDigest(nil, []formats.PreCommitCommandSpec{{Name: "bad", Argv: []string{""}}}); err == nil {
		t.Fatal("expected empty argv[0] in pre_push_commands to fail validation")
	}
	if _, err := gitgate.TrustedHooksDigest(nil, []formats.PreCommitCommandSpec{{Name: "bad", Argv: []string{"ok"}, TimeoutSeconds: 601}}); err == nil {
		t.Fatal("expected timeout_seconds > 600 in pre_push_commands to fail validation")
	}
}

func TestGitGatePrePushCommandsTrustExecutionEnvStripAndRefs(t *testing.T) {
	isoHome := t.TempDir()
	t.Setenv("HOME", isoHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(isoHome, ".config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(isoHome, ".local", "share"))
	t.Setenv("OPSKIT_CONFIG_DIR", filepath.Join(isoHome, ".config", "ops-kit"))
	t.Setenv("OPSKIT_DATA_DIR", filepath.Join(isoHome, ".local", "share", "ops-kit"))

	repo := initTestGitRepo(t)
	dataDir := t.TempDir()
	overDir := t.TempDir()

	// Seed a pinned pre_commit_commands v1 repo first. The command is git, not go: the go
	// command leaves a detached telemetry process that writes under the temporary HOME.
	preCommitCmds := []formats.PreCommitCommandSpec{
		{Name: "git-ver", Argv: []string{"git", "--version"}, TimeoutSeconds: 15},
	}
	if _, err := gitgate.RecordTrustedHooks(dataDir, repo, preCommitCmds); err != nil {
		t.Fatalf("RecordTrustedHooks: %v", err)
	}

	// Stage a clean file for RunPreCommitWithOptions checks.
	if err := os.WriteFile(filepath.Join(repo, "clean.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "clean.txt")

	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(`version: 1
profile: standard
policy:
  git_gate: true
  pre_commit_commands:
    - name: git-ver
      argv: ["git", "--version"]
      timeout_seconds: 15
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err != nil {
		t.Fatalf("expected v1 pinned pre_commit_commands to pass before adding pre_push_commands: %v", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	markerDir := t.TempDir()
	runCountFile := filepath.Join(markerDir, "runs.log")
	envDumpFile := filepath.Join(markerDir, "env.txt")
	pushScript := fmt.Sprintf(
		"printf 'run\\n' >> %q; printf 'BWS=%%s|COCKPIT=%%s|CLAUDE=%%s|EQUIP=%%s' \"$BWS_ACCESS_TOKEN\" \"$OPSKIT_COCKPIT_TOKEN\" \"$CLAUDE_OPS_SECRET\" \"$EQUIP_PUSH_KEY\" > %q",
		runCountFile, envDumpFile,
	)
	prePushCmds := []formats.PreCommitCommandSpec{
		{Name: "push-check", Argv: []string{"sh", "-c", pushScript}, TimeoutSeconds: 15},
	}

	writePolicyYAML := func(script string, timeoutSec int) {
		t.Helper()
		raw := fmt.Sprintf(`version: 1
profile: standard
policy:
  protected_branches: ["main", "release"]
  allow_direct_main: false
  git_gate: true
  pre_commit_commands:
    - name: git-ver
      argv: ["git", "--version"]
      timeout_seconds: 15
  pre_push_commands:
    - name: push-check
      argv: ["sh", "-c", %q]
      timeout_seconds: %d
`, script, timeoutSec)
		if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writePolicyYAML(pushScript, 15)

	head := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))
	featUpdate := "refs/heads/feat/ok " + head + " refs/heads/feat/ok 0000000000000000000000000000000000000000\n"
	tagUpdate := "refs/tags/v1.0.0 " + head + " refs/tags/v1.0.0 0000000000000000000000000000000000000000\n"
	mainUpdate := "refs/heads/main " + head + " refs/heads/main 2222222222222222222222222222222222222222\n"

	// Decoupled trust: untrusted pre_push_commands must block RunPrePushWithOptions while letting pinned RunPreCommitWithOptions pass.
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate), gitgate.PrePushOptions{
		DataDir:           dataDir,
		ExtraStripEnvKeys: []string{"EQUIP_PUSH_KEY"},
	}); err == nil || !strings.Contains(err.Error(), "untrusted") || !strings.Contains(err.Error(), "opskit git-gate trust") {
		t.Fatalf("expected untrusted RunPrePushWithOptions to fail closed with trust hint, got %v", err)
	}
	if _, statErr := os.Stat(runCountFile); !os.IsNotExist(statErr) {
		t.Fatalf("untrusted pre_push_command executed despite failing trust check")
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err != nil {
		t.Fatalf("expected pinned pre_commit_commands to keep passing when pre_push_commands is untrusted, got %v", err)
	}

	// Pin both via RecordTrustedHooksAll.
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommitCmds, prePushCmds); err != nil {
		t.Fatalf("RecordTrustedHooksAll: %v", err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err != nil {
		t.Fatalf("expected RunPreCommitWithOptions to pass after RecordTrustedHooksAll: %v", err)
	}

	// Empty stdin (no ref updates) must NOT run pre_push_commands.
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader("   \n\n"), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err != nil {
		t.Fatalf("expected empty stdin pre-push to pass, got %v", err)
	}
	if _, statErr := os.Stat(runCountFile); !os.IsNotExist(statErr) {
		t.Fatalf("pre_push_commands ran on empty stdin")
	}

	// Feature branch push runs pre_push_commands AND strips all sensitive env vars!
	t.Setenv("BWS_ACCESS_TOKEN", "bws-leak")
	t.Setenv("OPSKIT_COCKPIT_TOKEN", "cockpit-leak")
	t.Setenv("CLAUDE_OPS_SECRET", "claude-leak")
	t.Setenv("EQUIP_PUSH_KEY", "equip-leak")

	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate), gitgate.PrePushOptions{
		DataDir:           dataDir,
		ExtraStripEnvKeys: []string{"EQUIP_PUSH_KEY"},
	}); err != nil {
		t.Fatalf("feature branch RunPrePushWithOptions failed: %v", err)
	}
	dumped, err := os.ReadFile(envDumpFile)
	if err != nil {
		t.Fatalf("read envDumpFile: %v", err)
	}
	if string(dumped) != "BWS=|COCKPIT=|CLAUDE=|EQUIP=" {
		t.Fatalf("sensitive env vars leaked into pre_push_command: %q", string(dumped))
	}

	// Tag push ALSO executes pre_push_commands.
	_ = os.Remove(runCountFile)
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(tagUpdate), gitgate.PrePushOptions{
		DataDir:           dataDir,
		ExtraStripEnvKeys: []string{"EQUIP_PUSH_KEY"},
	}); err != nil {
		t.Fatalf("tag push RunPrePushWithOptions failed: %v", err)
	}
	runs, err := os.ReadFile(runCountFile)
	if err != nil || strings.Count(string(runs), "run\n") != 1 {
		t.Fatalf("expected tag push to run pre_push_commands once, got runs=%q err=%v", string(runs), err)
	}

	// Multi-ref push (feature + tag) runs pre_push_commands exactly ONCE per push.
	_ = os.Remove(runCountFile)
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate+tagUpdate), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err != nil {
		t.Fatalf("multi-ref push RunPrePushWithOptions failed: %v", err)
	}
	runs, err = os.ReadFile(runCountFile)
	if err != nil || strings.Count(string(runs), "run\n") != 1 {
		t.Fatalf("expected multi-ref push to run pre_push_commands once, got runs=%q err=%v", string(runs), err)
	}

	// Multi-ref push containing a protected branch blocks BEFORE executing pre_push_commands.
	_ = os.Remove(runCountFile)
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate+mainUpdate), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err == nil || !strings.Contains(err.Error(), "protected branch") {
		t.Fatalf("expected protected branch block on multi-ref push, got %v", err)
	}
	if _, statErr := os.Stat(runCountFile); !os.IsNotExist(statErr) {
		t.Fatalf("pre_push_commands executed despite blocked protected branch update")
	}

	// Tampering with pre_push_commands fails closed in RunPrePushWithOptions while leaving pinned pre_commit_commands trusted.
	writePolicyYAML("echo tampered", 15)
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("expected tampered pre_push_commands to fail closed in RunPrePushWithOptions, got %v", err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err != nil {
		t.Fatalf("expected pinned pre_commit_commands to still pass when only pre_push_commands was tampered, got %v", err)
	}

	// Conversely, tampering with pre_commit_commands blocks RunPreCommitWithOptions while leaving pinned pre_push_commands working.
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommitCmds, prePushCmds); err != nil {
		t.Fatal(err)
	}
	tamperedCommitYAML := fmt.Sprintf(`version: 1
profile: standard
policy:
  protected_branches: ["main", "release"]
  allow_direct_main: false
  git_gate: true
  pre_commit_commands:
    - name: git-ver
      argv: ["sh", "-c", "echo tampered-commit"]
      timeout_seconds: 15
  pre_push_commands:
    - name: push-check
      argv: ["sh", "-c", %q]
      timeout_seconds: 15
`, pushScript)
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(tamperedCommitYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("expected tampered pre_commit_commands to fail closed in RunPreCommitWithOptions, got %v", err)
	}
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err != nil {
		t.Fatalf("expected pinned pre_push_commands to still pass when only pre_commit_commands was tampered, got %v", err)
	}

	// Failing command bubbles failure output cleanly.
	failScript := "echo push-lint-failed >&2; exit 2"
	writePolicyYAML(failScript, 15)
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommitCmds, []formats.PreCommitCommandSpec{
		{Name: "push-check", Argv: []string{"sh", "-c", failScript}, TimeoutSeconds: 15},
	}); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err == nil || !strings.Contains(err.Error(), "push-lint-failed") {
		t.Fatalf("expected failing pre_push_command output in error, got %v", err)
	}

	// Timeout kills hung pre_push_command cleanly.
	writePolicyYAML("sleep 5", 1)
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, repo, preCommitCmds, []formats.PreCommitCommandSpec{
		{Name: "push-check", Argv: []string{"sh", "-c", "sleep 5"}, TimeoutSeconds: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPrePushWithOptions(repo, overDir, strings.NewReader(featUpdate), gitgate.PrePushOptions{
		DataDir: dataDir,
	}); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error from hung pre_push_command, got %v", err)
	}
}

func TestIsCanonicalHooksPathAndDenylistIgnoreStrictCredentials(t *testing.T) {
	repo := initTestGitRepo(t)
	absHooks := filepath.Join(repo, ".githooks")
	for _, raw := range []string{".githooks", "./.githooks", ".githooks/", absHooks, absHooks + string(filepath.Separator)} {
		if !gitgate.IsCanonicalHooksPath(repo, raw) {
			t.Errorf("expected IsCanonicalHooksPath(%q) == true", raw)
		}
	}
	for _, bad := range []string{"", ".git/hooks", "/tmp/other-hooks", "../.githooks"} {
		if gitgate.IsCanonicalHooksPath(repo, bad) {
			t.Errorf("expected IsCanonicalHooksPath(%q) == false", bad)
		}
	}

	// Even when .opskit.yaml lists refs/** in policy.denylist_ignore AND is staged in the same commit,
	// git-gate pre-commit suppresses only non-credential scrubs (like private-ipv4) while STILL
	// blocking credentials/PEM keys/attribution.
	opskitYAML := `version: 1
profile: standard
public_repo: false
policy:
  git_gate: true
  denylist_ignore:
    - "refs/**"
`
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "refs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "refs", "ip.md"), []byte("lab host 10."+"20.30.40\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".opskit.yaml", "refs/ip.md")
	dataDir := t.TempDir()
	overDir := t.TempDir()
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err != nil {
		t.Fatalf("expected private-ipv4 on denylist_ignore path to pass pre-commit, got %v", err)
	}

	// Negative control: staging a credential or PEM key on the same denylist_ignore path MUST fail!
	pem := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----\n"
	if err := os.WriteFile(filepath.Join(repo, "refs", "key.md"), []byte(pem), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "refs/key.md")
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "private-key") {
		t.Fatalf("expected git-gate pre-commit to block staged credential even on denylist_ignore path, got %v", err)
	}
}

func TestWorktreeTrustInheritanceChainExistingAndAllowAIAttribution(t *testing.T) {
	t.Parallel()

	mainRepo := initTestGitRepo(t)
	if err := os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainRepo, "add", "README.md")
	runGit(t, mainRepo, "commit", "-m", "init")

	dataDir := t.TempDir()
	overDir := t.TempDir()

	// 1. Install --chain-existing preserves custom pre-commit script, keeps YAML comments, and remains untrusted until explicit trust.
	githooksDir := filepath.Join(mainRepo, ".githooks")
	if err := os.MkdirAll(githooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customScript := "#!/bin/sh\necho custom-ok\n"
	if err := os.WriteFile(filepath.Join(githooksDir, "pre-commit"), []byte(customScript), 0o755); err != nil {
		t.Fatal(err)
	}
	opskitYAML := "# keep-this-comment\nversion: 1\nprofile: standard\npublic_repo: false\npolicy:\n  git_gate: true\n  allow_ai_attribution: true\n"
	if err := os.WriteFile(filepath.Join(mainRepo, ".opskit.yaml"), []byte(opskitYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := gitgate.InstallWithOptions(mainRepo, "opskit", gitgate.InstallOptions{
		ChainExisting: true,
		BackupDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("InstallWithOptions(ChainExisting): %v", err)
	}
	if len(rep.ChainedHooks) != 1 || rep.ChainedHooks[0].LegacyPath != ".githooks/pre-commit.legacy" || !rep.OpskitYAMLUpdated {
		t.Fatalf("unexpected chain report: %+v", rep)
	}
	updatedYAML, err := os.ReadFile(filepath.Join(mainRepo, ".opskit.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedYAML), "# keep-this-comment") || !strings.Contains(string(updatedYAML), "legacy-pre-commit") {
		t.Fatalf("expected comment preservation and legacy-pre-commit entry in .opskit.yaml:\n%s", string(updatedYAML))
	}

	// Commit config with hooks bypassed so the test fixture stays hermetic without relying on PATH opskit,
	// so the linked worktree sees identical .opskit.yaml and .githooks.
	runGit(t, mainRepo, "add", ".opskit.yaml", ".githooks/pre-commit", ".githooks/pre-commit.legacy")
	runGit(t, mainRepo, "-c", "core.hooksPath=/dev/null", "commit", "-m", "add chained gate")

	cfg, err := formats.LoadOpskitYAML(updatedYAML)
	if err != nil {
		t.Fatal(err)
	}
	if trusted, _, err := gitgate.VerifyTrustedHookPhase(dataDir, mainRepo, gitgate.PhasePreCommit, cfg.Policy.PreCommitCommands, nil); err != nil || trusted {
		t.Fatalf("expected newly chained hook to remain untrusted before explicit trust, got trusted=%v err=%v", trusted, err)
	}
	if _, err := gitgate.RecordTrustedHooksAll(dataDir, mainRepo, cfg.Policy.PreCommitCommands, cfg.Policy.PrePushCommands); err != nil {
		t.Fatal(err)
	}

	// 2. Linked git worktree inherits trust cleanly for identical commands (with staged change so pre_commit_commands run),
	//    but fails immediately when the worktree modifies pre_commit_commands.
	wtDir := filepath.Join(t.TempDir(), "wt")
	runGit(t, mainRepo, "worktree", "add", "-b", "feat/wt-test", wtDir)
	if err := os.WriteFile(filepath.Join(wtDir, "work.txt"), []byte("change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, wtDir, "add", "work.txt")
	if runtime.GOOS != "windows" {
		if err := gitgate.RunPreCommitWithOptions(wtDir, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err != nil {
			t.Fatalf("expected linked worktree to inherit main checkout trust, got: %v", err)
		}
	} else {
		if trusted, _, err := gitgate.VerifyTrustedHookPhase(dataDir, wtDir, gitgate.PhasePreCommit, cfg.Policy.PreCommitCommands, nil); err != nil || !trusted {
			t.Fatalf("expected linked worktree to inherit main checkout trust, got trusted=%v err=%v", trusted, err)
		}
	}
	tampered, err := formats.UpsertYAMLSequenceItemByKey(
		updatedYAML,
		[]string{"policy"},
		"pre_commit_commands",
		"name",
		"extra",
		formats.PreCommitCommandSpec{Name: "extra", Argv: []string{"true"}},
		[]string{"name", "argv"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".opskit.yaml"), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPreCommitWithOptions(wtDir, overDir, gitgate.PreCommitOptions{DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("expected modified pre_commit_commands in worktree to fail trust verification, got: %v", err)
	}

	// 3. RunCommitMsg permits AI attribution trailer when policy.allow_ai_attribution: true, blocks when false.
	msgPath := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	trailerMsg := "chore: test commit\n\nCo-Authored-" + "By: Claude <noreply@anthropic.com>\n"
	if err := os.WriteFile(msgPath, []byte(trailerMsg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunCommitMsg(mainRepo, msgPath); err != nil {
		t.Fatalf("expected RunCommitMsg to allow trailer with allow_ai_attribution=true, got: %v", err)
	}
	strictYAML := strings.Replace(string(updatedYAML), "allow_ai_attribution: true", "allow_ai_attribution: false", 1)
	if err := os.WriteFile(filepath.Join(mainRepo, ".opskit.yaml"), []byte(strictYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunCommitMsg(mainRepo, msgPath); err == nil || !strings.Contains(err.Error(), "ai-attribution") {
		t.Fatalf("expected RunCommitMsg to block trailer with allow_ai_attribution=false, got: %v", err)
	}
}

func TestProjectedSkillDenylistIgnoreAndCommitMsgWording(t *testing.T) {
	repo := initTestGitRepo(t)
	dataDir := t.TempDir()
	overDir := t.TempDir()
	skillPrefixes := []string{".agents/skills/", ".claude/skills/", ".codex/skills/", ".gemini/skills/", ".opencode/skills/"}

	// 1. Private repo: .opskit/local-skills/foo/references/** propagates to .claude/skills/foo/references/**
	//    for non-credential findings (e.g. private-ipv4), while real credentials STILL hard-block in both.
	privateYAML := `version: 1
profile: standard
public_repo: false
policy:
  git_gate: true
  denylist_ignore:
    - ".opskit/local-skills/foo/references/**"
`
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(privateYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	localRef := filepath.Join(repo, ".opskit", "local-skills", "foo", "references", "a.txt")
	projRef := filepath.Join(repo, ".claude", "skills", "foo", "references", "a.txt")
	for _, p := range []string{localRef, projRef} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("lab host 10."+"20.30.40\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, repo, "add", ".opskit.yaml", ".opskit/local-skills/foo/references/a.txt", ".claude/skills/foo/references/a.txt")
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{
		DataDir:       dataDir,
		SkillPrefixes: skillPrefixes,
	}); err != nil {
		t.Fatalf("expected non-credential finding in local and projected skill copies to pass in private repo, got: %v", err)
	}

	// Negative control A: public repo MUST reject denylist_ignore and never expand projected-skill ignores.
	publicYAML := strings.Replace(privateYAML, "public_repo: false", "public_repo: true", 1)
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(publicYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{
		DataDir:       dataDir,
		SkillPrefixes: skillPrefixes,
	}); err == nil || !strings.Contains(err.Error(), "denylist_ignore") {
		t.Fatalf("expected public repo to reject denylist_ignore, got: %v", err)
	}

	// Restore private_repo: false and verify real credentials STILL hard-block in BOTH canonical and projected paths.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(privateYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeGHP := "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456"
	if err := os.WriteFile(localRef, []byte("token = "+fakeGHP+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".opskit/local-skills/foo/references/a.txt")
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{
		DataDir:       dataDir,
		SkillPrefixes: skillPrefixes,
	}); err == nil || !strings.Contains(err.Error(), "credential-prefix") {
		t.Fatalf("expected real credential in ignored .opskit/local-skills path to STILL hard-block, got: %v", err)
	}

	// Clean localRef, put credential inside projected .claude/skills copy -> MUST STILL hard-block!
	if err := os.WriteFile(localRef, []byte("lab host 10."+"20.30.40\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projRef, []byte("token = "+fakeGHP+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".opskit/local-skills/foo/references/a.txt", ".claude/skills/foo/references/a.txt")
	if err := gitgate.RunPreCommitWithOptions(repo, overDir, gitgate.PreCommitOptions{
		DataDir:       dataDir,
		SkillPrefixes: skillPrefixes,
	}); err == nil || !strings.Contains(err.Error(), "credential-prefix") {
		t.Fatalf("expected real credential in projected .claude/skills path to STILL hard-block, got: %v", err)
	}

	// 2. commit-msg wording: [ai-attribution] prints accurate message, credentials never echo raw secrets.
	msgPath := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	aiMsg := "feat: test\n\nCo-Authored-" + "By: Claude <noreply@anthropic.com>\n"
	if err := os.WriteFile(msgPath, []byte(aiMsg), 0o644); err != nil {
		t.Fatal(err)
	}
	err := gitgate.RunCommitMsg(repo, msgPath)
	if err == nil {
		t.Fatal("expected commit-msg to block AI attribution trailer")
	}
	if !strings.Contains(err.Error(), "git-gate commit-msg blocked line 3 [ai-attribution]: AI attribution trailer detected") {
		t.Fatalf("unexpected commit-msg error wording: %q", err.Error())
	}
	if strings.Contains(err.Error(), "credential/PII") {
		t.Fatalf("commit-msg error should not mislabel ai-attribution as credential/PII: %q", err.Error())
	}

	secretMsg := "feat: oops\n\nAPI_TOKEN=" + fakeGHP + "\n"
	if err := os.WriteFile(msgPath, []byte(secretMsg), 0o644); err != nil {
		t.Fatal(err)
	}
	err = gitgate.RunCommitMsg(repo, msgPath)
	if err == nil {
		t.Fatal("expected commit-msg to block raw secret")
	}
	if !strings.Contains(err.Error(), "git-gate commit-msg blocked line 3 [credential-prefix]:") {
		t.Fatalf("unexpected secret commit-msg error: %q", err.Error())
	}
	if strings.Contains(err.Error(), fakeGHP) {
		t.Fatalf("commit-msg error MUST NEVER echo raw secret text: %q", err.Error())
	}
}
