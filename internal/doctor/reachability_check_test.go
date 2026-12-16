package doctor_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func TestRulesReachabilityCheck(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(home, ".claude"), cfgDir, dataDir, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	// Mark claude as installed via ~/.claude/settings.json.
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ad := &claude.Adapter{LookPath: func(string) (string, error) { return "", exec.ErrNotFound }}
	res := paths.Default()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: res}

	// 1. Committed/default mode with CLAUDE.md in preserve_paths lacking @AGENTS.md -> StatusWarn.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npreserve_paths: [CLAUDE.md]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("# Custom Claude\nNo agents import.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chk := doctor.NewRulesReachabilityCheck([]harness.HarnessAdapter{ad}, target, res).Run(ctx)
	if chk.Status != doctor.StatusWarn || !strings.Contains(chk.Message, "@AGENTS.md") {
		t.Fatalf("expected StatusWarn for preserved CLAUDE.md without @AGENTS.md, got %+v", chk)
	}

	// 2. Adding @AGENTS.md resolves reachability -> StatusPass.
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte("@AGENTS.md\n# Custom Claude\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chk = doctor.NewRulesReachabilityCheck([]harness.HarnessAdapter{ad}, target, res).Run(ctx)
	if chk.Status != doctor.StatusPass || chk.Mechanism != doctor.MechLive {
		t.Fatalf("expected StatusPass once @AGENTS.md added, got %+v", chk)
	}

	// 3. include_instructions in committed mode must be referenced inside AGENTS.md.
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npreserve_paths: [CLAUDE.md]\ninclude_instructions: [CLAUDE.md]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("<!-- opskit:begin -->\n# Opskit\n<!-- opskit:end -->\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chk = doctor.NewRulesReachabilityCheck([]harness.HarnessAdapter{ad}, target, res).Run(ctx)
	if chk.Status != doctor.StatusWarn || !strings.Contains(chk.Message, "not yet referenced in AGENTS.md") {
		t.Fatalf("expected StatusWarn when include_instructions absent from AGENTS.md, got %+v", chk)
	}

	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("<!-- opskit:begin -->\n## Project Instructions\n\n- `CLAUDE.md`\n<!-- opskit:end -->\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chk = doctor.NewRulesReachabilityCheck([]harness.HarnessAdapter{ad}, target, res).Run(ctx)
	if chk.Status != doctor.StatusPass {
		t.Fatalf("expected StatusPass when include_instructions referenced in AGENTS.md, got %+v", chk)
	}
}

func TestGitSymlinksCheckDetectsIndexed120000CrossOS(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	if out, err := exec.Command("git", "-C", repo, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}

	clean := doctor.NewGitSymlinksCheck(repo, true).Run(ctx)
	if clean.Status != doctor.StatusPass {
		t.Fatalf("expected clean repo to pass git.symlinks, got %+v", clean)
	}

	// Create a synthetic 120000 index entry via git hash-object + update-index (works hermetically on Windows too).
	hashOut, err := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin").Output()
	if err != nil {
		// git hash-object --stdin without input succeeds; create with explicit file if needed
		tmpTarget := filepath.Join(repo, "target.txt")
		if werr := os.WriteFile(tmpTarget, []byte("../.claude/skills"), 0o644); werr != nil {
			t.Fatal(werr)
		}
		hashOut, err = exec.Command("git", "-C", repo, "hash-object", "-w", tmpTarget).Output()
		if err != nil {
			t.Fatalf("git hash-object: %v", err)
		}
	}
	blobSHA := strings.TrimSpace(string(hashOut))
	if out, err := exec.Command("git", "-C", repo, "update-index", "--add", "--cacheinfo", "120000,"+blobSHA+",.codex/skills").CombinedOutput(); err != nil {
		t.Fatalf("git update-index 120000: %v (%s)", err, string(out))
	}

	flagged := doctor.NewGitSymlinksCheck(repo, true).Run(ctx)
	if flagged.Status != doctor.StatusFail || !strings.Contains(flagged.Message, ".codex/skills") {
		t.Fatalf("expected StatusFail naming .codex/skills, got %+v", flagged)
	}
}

func TestRulesSizeAndRefsChecks(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(home, ".codex"), cfgDir, dataDir, filepath.Join(repo, "docs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "real.md"), []byte("# Real\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	atSign := "@"
	smallAgents := strings.Join([]string{
		"# AGENTS",
		"Read [real](docs/real.md), ignore [url](https://example.invalid), ignore `#anchor` and `" + atSign + "codex/pkg`.",
		"```md",
		atSign + "missing-in-fence.md",
		"[dead-in-fence](docs/nope.md)",
		"```",
		"Inline `" + atSign + "missing-inline.md` and `[dead-inline](docs/nope2.md)`.",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte(smallAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	claudeBroken := strings.Join([]string{
		"# CLAUDE",
		atSign + "AGENTS.md",
		atSign + ".claude/rules/deleted-rule.md",
		"See [gone](docs/missing.md)",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte(claudeBroken), 0o644); err != nil {
		t.Fatal(err)
	}

	resolver := paths.Default()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: resolver}
	adapters := []harness.HarnessAdapter{codex.New()}

	sizePass := doctor.NewRulesSizeCheck(adapters, target, resolver).Run(ctx)
	if sizePass.Status != doctor.StatusPass {
		t.Fatalf("expected rules.size pass under 32 KiB, got %+v", sizePass)
	}

	// Exceed universal 32 KiB cap in AGENTS.md -> StatusWarn.
	oversized := strings.Repeat("a", 33*1024)
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte(smallAgents+"\n"+oversized), 0o644); err != nil {
		t.Fatal(err)
	}
	sizeWarn := doctor.NewRulesSizeCheck(adapters, target, resolver).Run(ctx)
	if sizeWarn.Status != doctor.StatusWarn || sizeWarn.Mechanism != doctor.MechPresentInert || !strings.Contains(sizeWarn.Message, "AGENTS.md") {
		t.Fatalf("expected rules.size StatusWarn for oversized AGENTS.md, got %+v", sizeWarn)
	}
	if sizeWarn.Details["cap"] != 32*1024 || sizeWarn.Details["checked"] != 2 {
		t.Fatalf("expected cap=32768 and checked=2 in Details, got %+v", sizeWarn.Details)
	}
	if _, hasHarnesses := sizeWarn.Details["harnesses"]; hasHarnesses {
		t.Fatalf("expected universal rules.size Details not to include harnesses key, got %+v", sizeWarn.Details)
	}

	// rules.refs warns on broken @path + markdown link in CLAUDE.md while skipping code fences/inline code in AGENTS.md.
	refsWarn := doctor.NewRulesRefsCheck(repo, true).Run(ctx)
	if refsWarn.Status != doctor.StatusWarn || refsWarn.Details["count"] != 2 {
		t.Fatalf("expected 2 broken refs in CLAUDE.md, got %+v", refsWarn)
	}
	if !strings.Contains(refsWarn.Message, ".claude/rules/deleted-rule.md") || !strings.Contains(refsWarn.Message, "docs/missing.md") {
		t.Fatalf("expected broken ref paths in message, got %q", refsWarn.Message)
	}
	if strings.Contains(strings.ToLower(refsWarn.Hint), "v6") || !strings.Contains(refsWarn.Hint, "broken instruction links") {
		t.Fatalf("expected public-neutral rules.refs hint, got %q", refsWarn.Hint)
	}

	// Fix CLAUDE.md refs -> StatusPass.
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), []byte(atSign+"AGENTS.md\nSee [real](docs/real.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	refsPass := doctor.NewRulesRefsCheck(repo, true).Run(ctx)
	if refsPass.Status != doctor.StatusPass {
		t.Fatalf("expected rules.refs StatusPass after fixing links, got %+v", refsPass)
	}
}

func TestRulesSizeUniversalWithoutCodexOrKimi(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(home, ".claude"), cfgDir, dataDir, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	resolver := paths.Default()
	target := harness.Target{RepoRoot: repo, HomeDir: home, Paths: resolver}
	claudeOnly := []harness.HarnessAdapter{
		&claude.Adapter{LookPath: func(string) (string, error) { return "", exec.ErrNotFound }},
	}

	// 1. No instruction files present -> StatusPass [absent].
	emptyRes := doctor.NewRulesSizeCheck(nil, target, resolver).Run(ctx)
	if emptyRes.Status != doctor.StatusPass || emptyRes.Mechanism != doctor.MechAbsent ||
		!strings.Contains(emptyRes.Message, "no repository instruction files present") {
		t.Fatalf("expected StatusPass [absent] with no instruction files, got %+v", emptyRes)
	}

	// 2. Oversized AGENTS.md and CLAUDE.md (>32 KiB) must warn even with adapters=nil AND Claude-only adapters.
	bigBody := []byte(strings.Repeat("x", 33*1024))
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), bigBody, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "CLAUDE.md"), bigBody, 0o644); err != nil {
		t.Fatal(err)
	}

	for name, ads := range map[string][]harness.HarnessAdapter{
		"nil-adapters": nil,
		"claude-only":  claudeOnly,
	} {
		res := doctor.NewRulesSizeCheck(ads, target, resolver).Run(ctx)
		if res.Status != doctor.StatusWarn || res.Mechanism != doctor.MechPresentInert {
			t.Fatalf("%s: expected StatusWarn [present-inert], got %+v", name, res)
		}
		if !strings.Contains(res.Message, "AGENTS.md") || !strings.Contains(res.Message, "CLAUDE.md") {
			t.Fatalf("%s: expected both AGENTS.md and CLAUDE.md in warning message, got %q", name, res.Message)
		}
		if res.Details["cap"] != 32*1024 || res.Details["checked"] != 2 {
			t.Fatalf("%s: unexpected Details=%+v", name, res.Details)
		}
		if _, hasHarnesses := res.Details["harnesses"]; hasHarnesses {
			t.Fatalf("%s: unexpected harnesses key in Details=%+v", name, res.Details)
		}
	}
}
