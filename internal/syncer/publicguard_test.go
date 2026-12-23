package syncer_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// privateText is the marker every private source in these tests carries.
const privateText = "Private marker: this sentence must never reach a public file."

// pubFixture is a temporary git repository ("pubrepo", so its overlay slug is pubrepo) with an
// overlay and a config folder of its own: nothing on this machine is read, git included (no global
// or system git config).
type pubFixture struct {
	t      *testing.T
	res    paths.Resolver
	repo   string
	home   string
	ov     string
	cfgDir string
}

func newPubFixture(t *testing.T, harnesses ...string) *pubFixture {
	t.Helper()
	tmp := t.TempDir()
	gitCfg := filepath.Join(tmp, "gitconfig")
	if err := os.WriteFile(gitCfg, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	res, _, home := newTestResolver(t, tmp)
	cfgDir, err := res.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	f := &pubFixture{t: t, res: res, repo: filepath.Join(tmp, "pubrepo"), home: home, ov: filepath.Join(tmp, "private-overlay"), cfgDir: cfgDir}
	for _, d := range []string{f.repo, f.ov} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.git("init", "-q")
	profile := "version: 1\noverlays:\n  - name: private-overlay\n    path: " + f.ov + "\nharnesses:\n"
	for _, h := range harnesses {
		profile += "  " + h + ":\n    enabled: true\n"
	}
	f.writeAt(cfgDir, "profile.yaml", profile)
	return f
}

func (f *pubFixture) git(args ...string) {
	f.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", f.repo}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func (f *pubFixture) writeAt(root, rel, body string) {
	f.t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// opskit writes .opskit.yaml and has git track it.
func (f *pubFixture) opskit(public bool, extra string) {
	f.t.Helper()
	body := "version: 1\nprofile: standard\n"
	if public {
		body += "public_repo: true\n"
	}
	f.writeAt(f.repo, ".opskit.yaml", body+extra)
	f.git("add", "--", ".opskit.yaml")
}

// seedFor is the content a tracked target starts with: valid JSON for a .json file.
func seedFor(rel string) string {
	if strings.HasSuffix(rel, ".json") {
		return "{}\n"
	}
	return "seed\n"
}

// track creates rel with seed content (when absent) and adds it to git's index.
func (f *pubFixture) track(rel string) {
	f.t.Helper()
	if _, err := os.Stat(filepath.Join(f.repo, filepath.FromSlash(rel))); errors.Is(err, os.ErrNotExist) {
		f.writeAt(f.repo, rel, seedFor(rel))
	}
	f.git("add", "--", rel)
}

func (f *pubFixture) read(rel string) string {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.repo, filepath.FromSlash(rel)))
	if err != nil {
		return ""
	}
	return string(raw)
}

// engine is an engine whose guard reads git's index as listed once, now, by the fixture: no row
// depends on the time bound of the real lookup (realGitEngine and the CLI test cover that path).
func (f *pubFixture) engine(adapters ...harness.HarnessAdapter) *syncer.DefaultEngine {
	f.t.Helper()
	eng := f.realGitEngine(adapters...)
	var files []string
	var err error
	if _, statErr := os.Lstat(filepath.Join(f.repo, ".git")); statErr != nil {
		err = repos.ErrNoRepository
	} else {
		out, gitErr := exec.Command("git", "-C", f.repo, "ls-files", "--cached", "-z").Output()
		if gitErr != nil {
			f.t.Fatalf("git ls-files: %v", gitErr)
		}
		for _, p := range strings.Split(string(out), "\x00") {
			if p != "" {
				files = append(files, p)
			}
		}
	}
	eng.TrackedFiles = func(context.Context, string) ([]string, error) { return files, err }
	return eng
}

// realGitEngine is an engine whose guard asks git itself (repos.TrackedFiles).
func (f *pubFixture) realGitEngine(adapters ...harness.HarnessAdapter) *syncer.DefaultEngine {
	return syncer.NewEngine(adapters, f.res, syncer.NewFileLedgerStore())
}

func (f *pubFixture) opts(force bool) syncer.Options {
	return syncer.Options{RepoRoot: f.repo, HomeDir: f.home, RepoOnly: true, Force: force}
}

// rows lists a plan's rows as "action lock_key" lines, for failure messages.
func rows(items []syncer.PlanItem) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString("\n  " + string(it.Action) + " " + it.LockKey)
	}
	return b.String()
}

func findItem(items []syncer.PlanItem, key string) (syncer.PlanItem, bool) {
	for _, it := range items {
		if it.LockKey == key {
			return it, true
		}
	}
	return syncer.PlanItem{}, false
}

// guardRow is one source kind projected into one tracked-file target kind.
type guardRow struct {
	name    string
	harness string
	adapter func() harness.HarnessAdapter
	target  string
	yaml    string            // extra .opskit.yaml lines
	setup   func(*pubFixture) // writes the source
	private bool              // the source is private: tracked + public_repo must refuse
	label   string            // what the refusal names as the source, when private
}

func claudeAdapter() harness.HarnessAdapter { return claude.New() }

func privateRule(name string) string { return "# " + name + "\n\n" + privateText + "\n" }

func guardRows() []guardRow {
	return []guardRow{
		// Rules file AGENTS.md, every source kind.
		{name: "rules/kit-core-only", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md"},
		{name: "rules/embedded-pack", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "packs:\n  - go\n"},
		{name: "rules/overlay-rule", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", private: true, label: "the overlay",
			setup: func(f *pubFixture) { f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule")) }},
		{name: "rules/overlay-repo-rule", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "repos/pubrepo/rules/private-b.md", privateRule("Overlay Repo Rule"))
			}},
		{name: "rules/overlay-pack", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "packs:\n  - private-pack\n", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "packs/private-pack/rules/p.md", privateRule("Overlay Pack Rule"))
			}},
		{name: "rules/overlay-attaches-pack", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "packs/private-pack/rules/p.md", privateRule("Overlay Pack Rule"))
				f.writeAt(f.ov, "repos/pubrepo/repo.yaml", "version: 1\npacks:\n  - private-pack\n")
			}},
		{name: "rules/config-folder-pack", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "packs:\n  - machine-pack\n", private: true, label: "a pack in the config folder",
			setup: func(f *pubFixture) {
				f.writeAt(f.cfgDir, "packs/machine-pack/rules/m.md", privateRule("Config Pack Rule"))
			}},
		{name: "rules/local-rule", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", private: true, label: ".opskit/local-*",
			setup: func(f *pubFixture) { f.writeAt(f.repo, ".opskit/local-rules/l.md", privateRule("Local Rule")) }},
		// A repository's own source file is public exactly when git has it in its index.
		{name: "rules/tracked-local-rule", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "track_local_authored: true\n",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, ".opskit/local-rules/l.md", "# Local\n\nCommitted on purpose.\n")
				f.git("add", "--", ".opskit/local-rules/l.md")
			}},
		{name: "rules/untracked-local-rule-track-authored", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "track_local_authored: true\n", private: true, label: ".opskit/local-*",
			setup: func(f *pubFixture) { f.writeAt(f.repo, ".opskit/local-rules/l.md", privateRule("Local Rule")) }},
		{name: "rules/untracked-include", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "include_instructions:\n  - docs/notes.md\n", private: true, label: "untracked include_instructions",
			setup: func(f *pubFixture) { f.writeAt(f.repo, "docs/notes.md", "notes\n") }},
		{name: "rules/tracked-include", harness: "claude", adapter: claudeAdapter, target: "AGENTS.md", yaml: "include_instructions:\n  - docs/notes.md\n",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, "docs/notes.md", "notes\n")
				f.git("add", "--", "docs/notes.md")
			}},
		// Rules override file (projection: local), tracked by mistake.
		{name: "override/overlay-rule", harness: "claude", adapter: claudeAdapter, target: "CLAUDE.local.md", yaml: "projection: local\n", private: true, label: "the overlay",
			setup: func(f *pubFixture) { f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule")) }},
		{name: "override/kit-core-only", harness: "claude", adapter: claudeAdapter, target: "CLAUDE.local.md", yaml: "projection: local\n"},
		// CLAUDE.md is a fixed pointer: never private, even beside a private AGENTS.md.
		{name: "pointer/claude-md", harness: "claude", adapter: claudeAdapter, target: "CLAUDE.md",
			setup: func(f *pubFixture) { f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule")) }},
		// Skills folder.
		{name: "skill/overlay-repo-skill", harness: "claude", adapter: claudeAdapter, target: ".claude/skills/private-skill/SKILL.md", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "repos/pubrepo/skills/private-skill/SKILL.md", "---\nname: private-skill\ndescription: Overlay skill.\n---\n"+privateText+"\n")
			}},
		{name: "skill/local-skill", harness: "claude", adapter: claudeAdapter, target: ".claude/skills/local-skill/SKILL.md", private: true, label: ".opskit/local-*",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, ".opskit/local-skills/local-skill/SKILL.md", "---\nname: local-skill\ndescription: Local skill.\n---\n"+privateText+"\n")
			}},
		{name: "skill/tracked-local-skill", harness: "claude", adapter: claudeAdapter, target: ".claude/skills/local-skill/SKILL.md", yaml: "track_local_authored: true\n",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, ".opskit/local-skills/local-skill/SKILL.md", "---\nname: local-skill\ndescription: Local skill.\n---\nCommitted on purpose.\n")
				f.writeAt(f.repo, ".opskit/local-skills/local-skill/references/notes.md", "notes\n")
				f.git("add", "--", ".opskit/local-skills/local-skill")
			}},
		{name: "skill/partly-tracked-local-skill", harness: "claude", adapter: claudeAdapter, target: ".claude/skills/local-skill/SKILL.md", yaml: "track_local_authored: true\n", private: true, label: ".opskit/local-*",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, ".opskit/local-skills/local-skill/SKILL.md", "---\nname: local-skill\ndescription: Local skill.\n---\nCommitted on purpose.\n")
				f.git("add", "--", ".opskit/local-skills/local-skill/SKILL.md")
				f.writeAt(f.repo, ".opskit/local-skills/local-skill/references/private.md", privateText+"\n")
			}},
		{name: "skill/embedded-pack-skill", harness: "claude", adapter: claudeAdapter, target: ".claude/skills/decide/SKILL.md", yaml: "packs:\n  - decide\n"},
		// Agents folder and agent manifest.
		{name: "agent/overlay-repo-agent", harness: "claude", adapter: claudeAdapter, target: ".claude/agents/private-agent.md", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "repos/pubrepo/agents/private-agent.md", "---\nname: private-agent\ndescription: Overlay agent.\nmode: subagent\n---\n"+privateText+"\n")
			}},
		{name: "agent/tracked-local-agent", harness: "claude", adapter: claudeAdapter, target: ".claude/agents/local-agent.md", yaml: "track_local_authored: true\n",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, ".opskit/local-agents/local-agent.md", "---\nname: local-agent\ndescription: Local agent.\nmode: subagent\n---\nCommitted on purpose.\n")
				f.git("add", "--", ".opskit/local-agents/local-agent.md")
			}},
		{name: "agent/untracked-local-agent", harness: "claude", adapter: claudeAdapter, target: ".claude/agents/local-agent.md", private: true, label: ".opskit/local-*",
			setup: func(f *pubFixture) {
				f.writeAt(f.repo, ".opskit/local-agents/local-agent.md", "---\nname: local-agent\ndescription: Local agent.\nmode: subagent\n---\n"+privateText+"\n")
			}},
		{name: "agent/embedded-pack-agent", harness: "claude", adapter: claudeAdapter, target: ".claude/agents/design-advisor.md", yaml: "packs:\n  - design-review\n"},
		{name: "agent-manifest/overlay-repo-agent", harness: "antigravity", adapter: func() harness.HarnessAdapter { return antigravity.New() }, target: ".agents/plugins/opskit-agents/plugin.json", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "repos/pubrepo/agents/private-agent.md", "---\nname: private-agent\ndescription: Overlay agent.\nmode: subagent\n---\n"+privateText+"\n")
			}},
		{name: "agent-manifest/embedded-pack-agent", harness: "antigravity", adapter: func() harness.HarnessAdapter { return antigravity.New() }, target: ".agents/plugins/opskit-agents/plugin.json", yaml: "packs:\n  - design-review\n"},
		// MCP config.
		{name: "mcp/overlay-repo-mcp", harness: "claude", adapter: claudeAdapter, target: ".mcp.json", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "repos/pubrepo/repo.yaml", "version: 1\nmcps:\n  private-mcp:\n    command: private-mcp-bin\n")
			}},
		{name: "mcp/repo-config-mcp", harness: "claude", adapter: claudeAdapter, target: ".mcp.json", yaml: "mcps:\n  repo-mcp:\n    command: repo-mcp-bin\n"},
		{name: "mcp/untracked-repo-config-mcp", harness: "claude", adapter: claudeAdapter, target: ".mcp.json", yaml: "mcps:\n  repo-mcp:\n    command: repo-mcp-bin\n", private: true, label: "untracked .opskit.yaml",
			setup: func(f *pubFixture) { f.git("rm", "-q", "--cached", "--", ".opskit.yaml") }},
		// .gemini/settings.json is both an MCP and a hook surface: it is judged as MCP.
		{name: "mcp/gemini-settings-overlay-mcp", harness: "gemini", adapter: func() harness.HarnessAdapter { return gemini.New() }, target: ".gemini/settings.json", private: true, label: "the overlay",
			setup: func(f *pubFixture) {
				f.writeAt(f.ov, "repos/pubrepo/repo.yaml", "version: 1\nmcps:\n  private-mcp:\n    command: private-mcp-bin\n")
			}},
		// Hook config holds only opskit's fixed commands.
		{name: "hooks/antigravity-hooks", harness: "antigravity", adapter: func() harness.HarnessAdapter { return antigravity.New() }, target: ".agents/hooks.json",
			setup: func(f *pubFixture) { f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule")) }},
	}
}

// TestPublicGuardTargetAndSourceTable runs every source kind into every tracked-file target kind in
// three repositories: public with the target tracked, public with it untracked, and not public.
// Only the first, with a private source, refuses; the other two are written as before.
func TestPublicGuardTargetAndSourceTable(t *testing.T) {
	ctx := context.Background()
	variants := []struct {
		name    string
		public  bool
		tracked bool
	}{
		{"public-tracked", true, true},
		{"public-untracked", true, false},
		{"not-public-tracked", false, true},
	}
	for _, row := range guardRows() {
		for _, v := range variants {
			t.Run(row.name+"/"+v.name, func(t *testing.T) {
				f := newPubFixture(t, row.harness)
				f.opskit(v.public, row.yaml)
				if row.setup != nil {
					row.setup(f)
				}
				if v.tracked {
					f.track(row.target)
				}
				before := f.read(row.target)
				eng := f.engine(row.adapter())

				// --force on purpose: a refusal must win over it, and every other row is then written.
				res, err := eng.Apply(ctx, f.opts(true))
				if err != nil {
					t.Fatalf("Apply: %v", err)
				}
				item, ok := findItem(res.Items, row.target)
				if !ok {
					t.Fatalf("no plan row for %s; rows:%s", row.target, rows(res.Items))
				}
				wantRefused := row.private && v.public && v.tracked
				if wantRefused {
					if item.Action != syncer.ActionRefusePrivate || res.Refused == 0 {
						t.Fatalf("%s: want refuse_private, got %s (%s)", row.target, item.Action, item.Reason)
					}
					if got := f.read(row.target); got != before {
						t.Fatalf("%s was written despite the refusal:\n%s", row.target, got)
					}
					for _, want := range []string{row.target, "public_repo: true", row.label, "preserve_paths"} {
						if !strings.Contains(item.Reason, want) {
							t.Errorf("reason lacks %q: %s", want, item.Reason)
						}
					}
					return
				}
				if item.Action == syncer.ActionRefusePrivate {
					t.Fatalf("%s: unexpected refusal: %s", row.target, item.Reason)
				}
				if item.Action != syncer.ActionCreate && item.Action != syncer.ActionHeal && item.Action != syncer.ActionSkipUnchanged {
					t.Fatalf("%s: want it written, got %s (%s)", row.target, item.Action, item.Reason)
				}
				if got := f.read(row.target); got == "" || got == seedFor(row.target) {
					t.Fatalf("%s not written: %q", row.target, got)
				}
			})
		}
	}
}

// TestPublicGuardEveryAdapterRulesFile proves every adapter's AGENTS.md carries a private rule in a
// form the guard sees: if an adapter ever rewrote rule text, this row would stop refusing.
func TestPublicGuardEveryAdapterRulesFile(t *testing.T) {
	ctx := context.Background()
	adapters := map[string]func() harness.HarnessAdapter{
		"antigravity": func() harness.HarnessAdapter { return antigravity.New() },
		"claude":      claudeAdapter,
		"codex":       func() harness.HarnessAdapter { return codex.New() },
		"gemini":      func() harness.HarnessAdapter { return gemini.New() },
		"grok":        func() harness.HarnessAdapter { return grok.New() },
		"hermes":      func() harness.HarnessAdapter { return hermes.New() },
		"kimi":        func() harness.HarnessAdapter { return kimi.New() },
		"opencode":    func() harness.HarnessAdapter { return opencode.New() },
	}
	for name, mk := range adapters {
		for _, private := range []bool{true, false} {
			t.Run(name+map[bool]string{true: "/private", false: "/public"}[private], func(t *testing.T) {
				f := newPubFixture(t, name)
				f.opskit(true, "")
				if private {
					f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
				}
				f.track("AGENTS.md")
				plan, err := f.engine(mk()).Plan(ctx, f.opts(false))
				if err != nil {
					t.Fatalf("Plan: %v", err)
				}
				item, ok := findItem(plan.Items, "AGENTS.md")
				if !ok {
					t.Fatalf("no AGENTS.md row; rows:%s", rows(plan.Items))
				}
				if got := item.Action == syncer.ActionRefusePrivate; got != private {
					t.Fatalf("refused=%t, want %t (%s: %s)", got, private, item.Action, item.Reason)
				}
			})
		}
	}
}

// TestPublicGuardGitUnansweredRefuses: when git does not answer what it tracks in a public repository,
// every file counts as tracked, so a private target is refused even though git never tracked it,
// and the reason says why. Public-only content is still written.
func TestPublicGuardGitUnansweredRefuses(t *testing.T) {
	ctx := context.Background()
	for _, private := range []bool{true, false} {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		if private {
			f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
		}
		eng := f.engine(claude.New())
		eng.TrackedFiles = func(context.Context, string) ([]string, error) {
			return nil, errors.New("git did not answer: no answer within 5s")
		}
		plan, err := eng.Plan(ctx, f.opts(false))
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		item, _ := findItem(plan.Items, "AGENTS.md")
		if got := item.Action == syncer.ActionRefusePrivate; got != private {
			t.Fatalf("private=%t: refused=%t (%s)", private, got, item.Reason)
		}
		if private && !strings.Contains(item.Reason, "git did not answer, so it cannot say whether AGENTS.md is tracked") {
			t.Fatalf("reason does not say git could not answer: %s", item.Reason)
		}
		if private && plan.Refused != 1 {
			t.Fatalf("Refused=%d, want 1", plan.Refused)
		}
	}
}

// hiddenAdapter plans a repo file it declares no surface for: its origin cannot be shown.
type hiddenAdapter struct{ fakeAdapter }

func (h *hiddenAdapter) Surfaces(harness.Target) harness.HarnessSurfaces {
	return harness.HarnessSurfaces{}
}

func TestPublicGuardUnknownOriginIsPrivate(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "hidden")
	f.opskit(true, "")
	f.track("notes/generated.md")
	a := &hiddenAdapter{fakeAdapter{name: "hidden", repoFiles: map[string]string{"notes/generated.md": "harmless looking text\n"}}}
	plan, err := f.engine(a).Plan(ctx, f.opts(true))
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	item, _ := findItem(plan.Items, "notes/generated.md")
	if item.Action != syncer.ActionRefusePrivate || !strings.Contains(item.Reason, "origin is unknown") {
		t.Fatalf("want refuse_private for an undeclared target, got %s (%s)", item.Action, item.Reason)
	}
	if !strings.Contains(item.Reason, "add notes/generated.md to preserve_paths") {
		t.Fatalf("fix does not name the file: %s", item.Reason)
	}
}

// TestPublicGuardMessageAndFix pins the refusal row: it names the file, what it protects and the
// one-step fix, and the fix it names really clears the refusal (both forms).
func TestPublicGuardMessageAndFix(t *testing.T) {
	ctx := context.Background()
	for _, fix := range []string{"preserve_paths:\n  - AGENTS.md\n", "projection: local\n"} {
		f := newPubFixture(t, "claude")
		f.opskit(true, "")
		f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
		f.track("AGENTS.md")
		eng := f.engine(claude.New())
		plan, err := eng.Plan(ctx, f.opts(false))
		if err != nil {
			t.Fatal(err)
		}
		item, _ := findItem(plan.Items, "AGENTS.md")
		want := "refused: git tracks AGENTS.md in this public repository (public_repo: true). The content would include text from the overlay; writing it would publish that text, so nothing was written. Fix: add AGENTS.md to preserve_paths in .opskit.yaml, or set projection: local for this repository; opskit then writes the rules to untracked local files instead."
		if item.Action != syncer.ActionRefusePrivate || item.Reason != want {
			t.Fatalf("row:\n got %s %q\nwant refuse_private %q", item.Action, item.Reason, want)
		}
		if plan.NeedsApply && plan.Refused != 1 {
			t.Fatalf("Refused=%d", plan.Refused)
		}

		f.opskit(true, fix)
		res, err := eng.Apply(ctx, f.opts(false))
		if err != nil {
			t.Fatalf("Apply after fix %q: %v", fix, err)
		}
		if res.Refused != 0 {
			t.Fatalf("fix %q left a refusal; rows:%s", fix, rows(res.Items))
		}
		if strings.Contains(f.read("AGENTS.md"), privateText) {
			t.Fatalf("fix %q put private text into AGENTS.md", fix)
		}
		if !strings.Contains(f.read("CLAUDE.local.md"), privateText) {
			t.Fatalf("fix %q: rules did not reach the untracked CLAUDE.local.md", fix)
		}
	}
}

// TestPublicGuardUnsplice: a tracked AGENTS.md that already holds a private block from before the
// repository was marked public is refused even though nothing changed (skip_unchanged would hide
// it), and the same one-step fix removes the block from the tracked file.
func TestPublicGuardUnsplice(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(false, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	f.track("AGENTS.md")
	eng := f.engine(claude.New())
	if _, err := eng.Apply(ctx, f.opts(false)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read("AGENTS.md"), privateText) {
		t.Fatal("setup: expected the earlier version to have spliced the private rule")
	}

	f.opskit(true, "")
	plan, err := eng.Plan(ctx, f.opts(false))
	if err != nil {
		t.Fatal(err)
	}
	item, _ := findItem(plan.Items, "AGENTS.md")
	if item.Action != syncer.ActionRefusePrivate {
		t.Fatalf("an unchanged private block in a tracked file must be refused, got %s (%s)", item.Action, item.Reason)
	}

	f.opskit(true, "preserve_paths:\n  - AGENTS.md\n")
	plan, err = eng.Plan(ctx, f.opts(false))
	if err != nil {
		t.Fatal(err)
	}
	prune, _ := findItem(plan.Items, "AGENTS.md")
	if prune.Action != syncer.ActionPrune {
		t.Fatalf("after the fix AGENTS.md should be unspliced (prune), got %s (%s)", prune.Action, prune.Reason)
	}
	if _, err := eng.Apply(ctx, f.opts(false)); err != nil {
		t.Fatal(err)
	}
	if got := f.read("AGENTS.md"); strings.Contains(got, privateText) || strings.Contains(got, harness.RuleBeginMarker) {
		t.Fatalf("private block left in AGENTS.md:\n%s", got)
	}
}

// TestPublicGuardDryRunAndCheckCountRefusals: --dry-run and --check write nothing and report the
// refusal in their counts.
func TestPublicGuardDryRunAndCheckCountRefusals(t *testing.T) {
	ctx := context.Background()
	f := newPubFixture(t, "claude")
	f.opskit(true, "")
	f.writeAt(f.ov, "rules/private-a.md", privateRule("Overlay Rule"))
	f.track("AGENTS.md")
	eng := f.engine(claude.New())
	for _, o := range []syncer.Options{{DryRun: true}, {Check: true}} {
		o.RepoRoot, o.HomeDir, o.RepoOnly = f.repo, f.home, true
		res, err := eng.Apply(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		if res.Refused != 1 {
			t.Fatalf("%+v: Refused=%d, want 1", o, res.Refused)
		}
		if f.read("AGENTS.md") != "seed\n" {
			t.Fatalf("%+v wrote AGENTS.md", o)
		}
	}
}
