package hookrt_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/hookrt"
)

// weakeningEnv is an isolated machine (home, config, data and override dirs) and a git repository root (a bare
// .git directory is enough for the approval identity).
type weakeningEnv struct {
	home, cfg, data, over, repo string
}

func newWeakeningEnv(t *testing.T) weakeningEnv {
	t.Helper()
	root := t.TempDir()
	e := weakeningEnv{
		home: filepath.Join(root, "home"), cfg: filepath.Join(root, "cfg"), data: filepath.Join(root, "data"),
		over: filepath.Join(root, "overrides"), repo: filepath.Join(root, "repo"),
	}
	for _, d := range []string{e.home, e.cfg, e.data, e.over, filepath.Join(e.repo, ".git")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e weakeningEnv) writeOpskit(t *testing.T, dir, policyBody string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n"+policyBody), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e weakeningEnv) approve(t *testing.T, dir string, items ...string) {
	t.Helper()
	if err := gitgate.RecordPolicyApproval(e.data, dir, items); err != nil {
		t.Fatal(err)
	}
}

// run sends one Bash PreToolUse call from cwd and returns the exit code and the hook's output.
func (e weakeningEnv) run(t *testing.T, cwd, command string) (int, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":` + mustJSON(t, command) + `},"cwd":` + mustJSON(t, cwd) + `}`
	code := hookrt.Run(hookrt.Options{
		Harness: "claude", Event: "PreToolUse", HomeDir: e.home, DataDir: e.data, OverridesDir: e.over,
		Resolver:        isolatedResolver(e.home, e.cfg, e.data),
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(payload), &out, &errBuf)
	return code, out.String()
}

func TestHookDisabledRuleNeedsApproval(t *testing.T) {
	e := newWeakeningEnv(t)
	e.writeOpskit(t, e.repo, "  disabled_rules: [destructive-fs]\n")
	const destructive = "rm -rf /"

	code, out := e.run(t, e.repo, destructive)
	if code != 2 {
		t.Fatalf("an unapproved disabled_rules entry must leave the rule on, got code=%d out=%s", code, out)
	}
	for _, want := range []string{"destructive-fs", "disabled_rules:destructive-fs", "not approved on this machine", "opskit git-gate trust --policy"} {
		if !strings.Contains(out, want) {
			t.Fatalf("block message must contain %q: %s", want, out)
		}
	}

	e.approve(t, e.repo, "disabled_rules:destructive-fs")
	if code, out := e.run(t, e.repo, destructive); code != 0 {
		t.Fatalf("an approved disabled_rules entry switches the rule off, got code=%d out=%s", code, out)
	}

	// Widening: a rule added to the file after the approval stays on.
	e.writeOpskit(t, e.repo, "  disabled_rules: [destructive-fs, git-force-push]\n")
	if code, out := e.run(t, e.repo, "git push --force origin topic"); code != 2 || !strings.Contains(out, "disabled_rules:git-force-push") {
		t.Fatalf("a rule added after the approval must stay on, got code=%d out=%s", code, out)
	}
	if code, out := e.run(t, e.repo, destructive); code != 0 {
		t.Fatalf("the approved item keeps working when another is added, got code=%d out=%s", code, out)
	}

	// Corrupt ledger: nothing is approved, and the hook still answers.
	if err := os.WriteFile(gitgate.TrustLedgerPath(e.data), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = e.run(t, e.repo, destructive)
	if code != 2 {
		t.Fatalf("a corrupt ledger must approve nothing, got code=%d out=%s", code, out)
	}
	// The message names the cause (the approvals could not be read, not that none was given) and the way out: the
	// file is fixed or removed first, since approving again fails while it cannot be parsed.
	if !strings.Contains(out, "could not be read") || !strings.Contains(strings.ToLower(out), "fix or remove the file") || strings.Contains(out, "not approved on this machine") {
		t.Fatalf("a corrupt ledger must be named as the cause of the block: %s", out)
	}
}

func TestHookAllowDirectMainNeedsApproval(t *testing.T) {
	e := newWeakeningEnv(t)
	e.writeOpskit(t, e.repo, "  allow_direct_main: true\n")
	if code, out := e.run(t, e.repo, "git push origin main"); code != 2 || !strings.Contains(out, "allow_direct_main") {
		t.Fatalf("unapproved allow_direct_main must leave git-protected-push on, got code=%d out=%s", code, out)
	}
	e.approve(t, e.repo, "allow_direct_main")
	if code, out := e.run(t, e.repo, "git push origin main"); code != 0 {
		t.Fatalf("approved allow_direct_main allows the push, got code=%d out=%s", code, out)
	}
}

// A .opskit.yaml in a subdirectory applies to commands run there, but it cannot switch off what the repository
// root enforces, even with an approval recorded for the subdirectory's own path.
func TestHookNestedOpskitCannotWeakenRoot(t *testing.T) {
	e := newWeakeningEnv(t)
	sub := filepath.Join(e.repo, "vendor", "pkg")
	e.writeOpskit(t, e.repo, "  extra_secret_paths: [custom.secret]\n")
	e.writeOpskit(t, sub, "  disabled_rules: [destructive-fs]\n")
	e.approve(t, sub, "disabled_rules:destructive-fs")
	e.approve(t, e.repo, "disabled_rules:destructive-fs")
	if code, out := e.run(t, sub, "rm -rf /"); code != 2 || !strings.Contains(out, "not approved on this machine") {
		t.Fatalf("a nested file must not weaken what the root enforces, got code=%d out=%s", code, out)
	}

	// The root asks for it too and it is approved: the subdirectory may use it.
	e.writeOpskit(t, e.repo, "  disabled_rules: [destructive-fs]\n")
	if code, out := e.run(t, sub, "rm -rf /"); code != 0 {
		t.Fatalf("an item the root asks for and a human approved applies in a subdirectory, got code=%d out=%s", code, out)
	}
}

// Settings that tighten the floor need no approval.
func TestHookTighteningNeedsNoApproval(t *testing.T) {
	e := newWeakeningEnv(t)
	e.writeOpskit(t, e.repo, "  protected_branches: [release]\n  extra_secret_paths: [custom.secret]\n  disabled_rules: [destructive-fs]\n")
	if code, out := e.run(t, e.repo, "git push origin release"); code != 2 || !strings.Contains(out, "git-protected-push") {
		t.Fatalf("protected_branches must apply unapproved, got code=%d out=%s", code, out)
	}
	if code, out := e.run(t, e.repo, "cat custom.secret"); code != 2 || !strings.Contains(out, "secret-file-access") {
		t.Fatalf("extra_secret_paths must apply unapproved, got code=%d out=%s", code, out)
	}
}

// The trust ledgers and the daemon token are protected like the override tokens, through the real hook path.
func TestHookProtectsTrustLedger(t *testing.T) {
	e := newWeakeningEnv(t)
	ledger := filepath.ToSlash(gitgate.TrustLedgerPath(e.data))
	for _, cmd := range []string{
		`echo '{"version":2}' > ` + ledger,
		"rm " + ledger,
		"cp evil.json " + ledger,
		"mv " + filepath.ToSlash(filepath.Join(e.data, "daemon.token")) + " stolen",
		// Reviewer: a forged ledger staged under its name in the repository, then copied into the data directory.
		`cp forged.json trusted-hooks.json && cp trusted-hooks.json "$D"/`,
		"cp trusted-hooks.json " + filepath.ToSlash(e.data) + "/",
		`echo '{}' > "$LOCALAPPDATA/ops-kit/trusted-hooks.json"`,
	} {
		if code, out := e.run(t, e.repo, cmd); code != 2 || !strings.Contains(out, "override-tamper") {
			t.Fatalf("%q must be blocked by override-tamper, got code=%d out=%s", cmd, code, out)
		}
	}
	var out, errBuf bytes.Buffer
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":` + mustJSON(t, gitgate.TrustLedgerPath(e.data)) + `,"content":"{}"},"cwd":` + mustJSON(t, e.repo) + `}`
	code := hookrt.Run(hookrt.Options{Harness: "claude", Event: "PreToolUse", HomeDir: e.home, DataDir: e.data, OverridesDir: e.over,
		Resolver: isolatedResolver(e.home, e.cfg, e.data), AnalysisTimeout: testAnalysisTimeout}, strings.NewReader(payload), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "override-tamper") {
		t.Fatalf("a Write to the trust ledger must be blocked, got code=%d out=%s", code, out.String())
	}
}
