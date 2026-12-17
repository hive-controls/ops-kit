package harness_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// updateHookFloorGolden regenerates testdata/hooks-<harness>.golden.json. Test-only switch; review
// the diff of the goldens like any other change to what `opskit sync` writes into a harness.
const updateHookFloorGolden = "OPSKIT_UPDATE_HOOKS_GOLDEN"

// hookProjectionCase is one hook-capable harness: where its hooks file lives, a seed holding a
// user's own hooks and keys, and the hooks as an older opskit wrote them (no fail-closed setting).
type hookProjectionCase struct {
	name     string
	adapter  harness.HarnessAdapter
	scope    harness.Scope
	rel      func(home, repo string) string
	lockKey  string
	seed     string
	preToolK string // the harness's PreToolUse event name
}

func hookProjectionCases() []hookProjectionCase {
	return []hookProjectionCase{
		{
			name:    "claude",
			adapter: claude.New(),
			scope:   harness.ScopeMachine,
			rel:     func(home, _ string) string { return filepath.Join(home, ".claude", "settings.json") },
			lockKey: "~/.claude/settings.json",
			seed: `{
  "model": "sonnet",
  "env": {"KEEP": "1"},
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/user/pre-guard", "timeout": 3, "onFailure": "continue"}]},
      {"matcher": "Write", "hooks": [{"type": "command", "command": "/opt/user/pre-write"}]}
    ],
    "Notification": [{"hooks": [{"type": "command", "command": "/opt/user/notify", "onFailure": "block"}]}]
  }
}
`,
			preToolK: "PreToolUse",
		},
		{
			name:    "gemini",
			adapter: gemini.New(),
			scope:   harness.ScopeMachine,
			rel:     func(home, _ string) string { return filepath.Join(home, ".gemini", "settings.json") },
			lockKey: "~/.gemini/settings.json",
			seed: `{
  "theme": "dark",
  "hooks": {
    "BeforeTool": [
      {"matcher": "run_shell_command", "hooks": [{"name": "user-before", "type": "command", "command": "/opt/user/before"}]}
    ]
  }
}
`,
			preToolK: "BeforeTool",
		},
		{
			name:    "antigravity",
			adapter: antigravity.New(),
			scope:   harness.ScopeRepo,
			rel:     func(_, repo string) string { return filepath.Join(repo, ".agents", "hooks.json") },
			lockKey: ".agents/hooks.json",
			seed: `{
  "user-custom": {
    "enabled": true,
    "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "./scripts/user-pre.sh"}]}]
  }
}
`,
			preToolK: "PreToolUse",
		},
	}
}

func hookTestResolver(home string) paths.Resolver {
	return paths.Resolver{
		GOOS:    "darwin",
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return filepath.Join(home, ".config", "ops-kit"), true
			case "OPSKIT_DATA_DIR":
				return filepath.Join(home, ".local", "share", "ops-kit"), true
			}
			return "", false
		},
	}
}

type hookProjectionEnv struct {
	c      hookProjectionCase
	home   string
	repo   string
	path   string
	target harness.Target
	bundle harness.IRBundle
}

func newHookProjectionEnv(t *testing.T, c hookProjectionCase, seed string) hookProjectionEnv {
	t.Helper()
	root := t.TempDir()
	e := hookProjectionEnv{c: c, home: filepath.Join(root, "home"), repo: filepath.Join(root, "repo")}
	e.path = c.rel(e.home, e.repo)
	if err := os.MkdirAll(filepath.Dir(e.path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if seed != "" {
		if err := os.WriteFile(e.path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	enabled := true
	e.bundle = harness.IRBundle{Profile: formats.ProfileConfig{
		Version: 1,
		Hooks:   &formats.HooksConfig{Enabled: &enabled, TimeoutSeconds: 9},
	}}
	e.target = harness.Target{RepoRoot: e.repo, HomeDir: e.home, Paths: hookTestResolver(e.home), ScopeFilter: c.scope}
	return e
}

// sync plans and applies, returning the hooks file's bytes and whether the hook change was a no-op.
func (e hookProjectionEnv) sync(t *testing.T) (content string, noOp bool) {
	t.Helper()
	ctx := context.Background()
	changes, err := e.c.adapter.Plan(ctx, e.bundle, e.target)
	if err != nil {
		t.Fatalf("%s Plan: %v", e.c.name, err)
	}
	noOp = true
	for _, ch := range changes {
		if ch.LockKey != e.c.lockKey {
			continue
		}
		if !ch.NoOp {
			noOp = false
		}
		if err := e.c.adapter.Apply(ctx, ch); err != nil {
			t.Fatalf("%s Apply: %v", e.c.name, err)
		}
	}
	raw, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), noOp
}

func (e hookProjectionEnv) prune(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	changes, err := e.c.adapter.Prune(ctx, []harness.PruneTarget{
		{Scope: e.c.scope, LockKey: e.c.lockKey, Mode: harness.ModeSubtree, ManagedKeys: []string{"opskit-guardrails"}},
	}, e.target)
	if err != nil {
		t.Fatalf("%s Prune: %v", e.c.name, err)
	}
	for _, ch := range changes {
		if err := e.c.adapter.Apply(ctx, ch); err != nil {
			t.Fatalf("%s Apply prune: %v", e.c.name, err)
		}
	}
	raw, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (e hookProjectionEnv) surface(t *testing.T) harness.HookSurface {
	t.Helper()
	for _, hs := range e.c.adapter.Surfaces(e.target).Hooks {
		if hs.LockKey == e.c.lockKey {
			return hs
		}
	}
	t.Fatalf("%s: no hook surface %s", e.c.name, e.c.lockKey)
	return harness.HookSurface{}
}

// failClosedPlacement scans a hooks file the way doctor does. It reports whether opskit's own
// PreToolUse hook carries the harness's fail-closed setting, and which other opskit hooks carry it
// (there must be none).
func failClosedPlacement(t *testing.T, raw string, surf harness.HookSurface, floor harness.HookFloor, preToolEvent string) (onPolicyHook bool, elsewhere []string) {
	t.Helper()
	hooks, err := harness.ExtractHookSurface([]byte(raw), surf)
	if err != nil {
		t.Fatal(err)
	}
	for _, hk := range hooks {
		if !harness.IsOpskitHookCommand(hk.Command) {
			continue
		}
		_, has := hk.Fields[floor.FailClosedKey]
		if hk.Event == preToolEvent {
			onPolicyHook = has && hk.Fields[floor.FailClosedKey] == floor.FailClosedValue
			continue
		}
		if has {
			elsewhere = append(elsewhere, hk.Event)
		}
	}
	return onPolicyHook, elsewhere
}

func hookGoldenPath(name string) string {
	return filepath.Join("testdata", "hooks-"+name+".golden.json")
}

// TestHookProjectionGoldenPerHarness pins exactly what sync writes into each hook-capable harness
// next to a user's own hooks and keys, and what a second sync, a re-sync over an older projection
// and a removal do to it.
func TestHookProjectionGoldenPerHarness(t *testing.T) {
	for _, c := range hookProjectionCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newHookProjectionEnv(t, c, c.seed)
			got, noOp := e.sync(t)
			if noOp {
				t.Fatalf("first sync over the seed must write")
			}

			golden := hookGoldenPath(c.name)
			if os.Getenv(updateHookFloorGolden) == "1" {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("read golden (regenerate with %s=1): %v", updateHookFloorGolden, err)
			}
			if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
				t.Fatalf("projection differs from %s (regenerate with %s=1 and review):\n%s", golden, updateHookFloorGolden, got)
			}

			again, noOp := e.sync(t)
			if !noOp || again != got {
				t.Fatalf("second sync must be a no-op, noOp=%v", noOp)
			}
		})
	}
}

// TestHookProjectionFailClosedOnlyOnPolicyHook fails if the fail-closed setting is missing from
// opskit's PreToolUse policy hook, or present on any other hook: opskit's other events, or a user's
// hooks (which keep their own contract, whatever it is).
func TestHookProjectionFailClosedOnlyOnPolicyHook(t *testing.T) {
	for _, c := range hookProjectionCases() {
		t.Run(c.name, func(t *testing.T) {
			floor := c.adapter.(harness.HookFloorProvider).HookFloor()
			e := newHookProjectionEnv(t, c, c.seed)
			got, _ := e.sync(t)
			surf := e.surface(t)

			onPolicy, elsewhere := failClosedPlacement(t, got, surf, floor, c.preToolK)
			if floor.FailClosedKey == "" {
				// A harness with no documented setting must not get an invented one.
				if strings.Contains(got, "onFailure") || strings.Contains(got, "on_failure") {
					t.Fatalf("%s documents no fail-closed setting but one was written:\n%s", c.name, got)
				}
				return
			}
			if !onPolicy {
				t.Fatalf("%s: policy hook lacks %s=%s:\n%s", c.name, floor.FailClosedKey, floor.FailClosedValue, got)
			}
			if len(elsewhere) != 0 {
				t.Fatalf("%s: fail-closed setting leaked onto opskit hooks for %v:\n%s", c.name, elsewhere, got)
			}

			// Negative controls: the detector must notice both ways of getting this wrong.
			missing := strings.Replace(got, `"`+floor.FailClosedKey+`": "`+floor.FailClosedValue+`"`, `"x": 1`, -1)
			if p, _ := failClosedPlacement(t, missing, surf, floor, c.preToolK); p {
				t.Fatalf("detector accepted a policy hook without %s", floor.FailClosedKey)
			}
			leaked := strings.Replace(got, `"command": "opskit hook `+c.name+` Stop"`, `"command": "opskit hook `+c.name+` Stop", "`+floor.FailClosedKey+`": "`+floor.FailClosedValue+`"`, 1)
			if _, el := failClosedPlacement(t, leaked, surf, floor, c.preToolK); len(el) != 1 {
				t.Fatalf("detector missed a leaked setting on Stop: %v\n%s", el, leaked)
			}
		})
	}
}

// TestHookProjectionPreservesForeignHooksAndKeys: user keys, user hooks and a user hook's own
// onFailure all survive a sync and a removal byte for byte in meaning; a settings file with
// comments is refused untouched (these harnesses' files are strict JSON) rather than rewritten.
func TestHookProjectionPreservesForeignHooksAndKeys(t *testing.T) {
	for _, c := range hookProjectionCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newHookProjectionEnv(t, c, c.seed)
			synced, _ := e.sync(t)
			for _, keep := range []string{"/opt/user/", "./scripts/user-pre.sh", `"theme": "dark"`, `"model": "sonnet"`, `"KEEP": "1"`} {
				if strings.Contains(c.seed, keep) && !strings.Contains(synced, keep) {
					t.Fatalf("%s: user content %q lost after sync:\n%s", c.name, keep, synced)
				}
			}
			if c.name == "claude" {
				// The user's hooks keep the onFailure they chose, including a blocking one on another event.
				if !strings.Contains(synced, `"onFailure": "continue"`) || !strings.Contains(synced, `"onFailure": "block"`) {
					t.Fatalf("user hooks' own onFailure changed:\n%s", synced)
				}
			}

			pruned := e.prune(t)
			if strings.Contains(pruned, "opskit hook ") || strings.Contains(pruned, "opskit-guardrails") {
				t.Fatalf("%s: removal left opskit hooks behind:\n%s", c.name, pruned)
			}
			if c.name == "claude" && (!strings.Contains(pruned, `"onFailure": "continue"`) || !strings.Contains(pruned, `"onFailure": "block"`)) {
				t.Fatalf("removal changed the user's own onFailure:\n%s", pruned)
			}
			// Removal leaves the seed's meaning exactly: no opskit key, no empty container.
			if strings.Contains(pruned, "timeout\": 9") {
				t.Fatalf("%s: removal left a projected timeout behind:\n%s", c.name, pruned)
			}
		})
	}

	t.Run("comments are refused untouched", func(t *testing.T) {
		for _, c := range hookProjectionCases() {
			seed := "// user comment\n" + c.seed
			e := newHookProjectionEnv(t, c, seed)
			if _, err := c.adapter.Plan(context.Background(), e.bundle, e.target); err == nil {
				t.Fatalf("%s: a settings file with comments must be refused, not rewritten", c.name)
			}
			raw, _ := os.ReadFile(e.path)
			if string(raw) != seed {
				t.Fatalf("%s: refused file was modified", c.name)
			}
		}
	})
}

// TestClaudeResyncUpgradesOlderProjectionAndRemovalLeavesNothing: a settings file written before the
// fail-closed setting existed is rewritten by the next sync, and removing the projection takes the
// setting with it.
func TestClaudeResyncUpgradesOlderProjectionAndRemovalLeavesNothing(t *testing.T) {
	c := hookProjectionCases()[0]
	older := `{
  "hooks": {
    "SessionStart": [{"hooks": [{"type": "command", "command": "opskit hook claude SessionStart", "timeout": 9}]}],
    "PreToolUse": [
      {"matcher": "Bash|Read|Edit|Write|MultiEdit", "hooks": [{"type": "command", "command": "opskit hook claude PreToolUse", "timeout": 9}]}
    ],
    "PostToolUse": [{"matcher": "Bash|Read|Edit|Write|MultiEdit", "hooks": [{"type": "command", "command": "opskit hook claude PostToolUse", "timeout": 9}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "opskit hook claude Stop", "timeout": 9}]}]
  }
}
`
	e := newHookProjectionEnv(t, c, older)
	floor := c.adapter.(harness.HookFloorProvider).HookFloor()
	surf := e.surface(t)
	if on, _ := failClosedPlacement(t, older, surf, floor, "PreToolUse"); on {
		t.Fatal("fixture error: the older projection must lack onFailure")
	}
	got, noOp := e.sync(t)
	if noOp {
		t.Fatal("re-sync over an older projection must rewrite it")
	}
	if on, el := failClosedPlacement(t, got, surf, floor, "PreToolUse"); !on || len(el) != 0 {
		t.Fatalf("re-sync did not upgrade the policy hook (on=%v elsewhere=%v):\n%s", on, el, got)
	}
	if n := strings.Count(got, "opskit hook claude PreToolUse"); n != 1 {
		t.Fatalf("re-sync duplicated the policy hook (%d):\n%s", n, got)
	}
	if strings.Contains(got, `"Bash|Read|Edit|Write|MultiEdit"`) || strings.Count(got, `"matcher": "Bash|PowerShell|Read|Edit|Write|MultiEdit"`) != 2 {
		t.Fatalf("re-sync did not bring the PowerShell tool into both matchers:\n%s", got)
	}
	pruned := e.prune(t)
	if strings.Contains(pruned, "onFailure") || strings.Contains(pruned, "opskit") {
		t.Fatalf("removal left something behind:\n%s", pruned)
	}
}

// TestHookFloorMatchesProjectedMatcher pins the single source: the projected PreToolUse matcher is
// the floor's matcher, and Claude Code's floor names exactly the tools it hooks, PowerShell among them.
func TestHookFloorMatchesProjectedMatcher(t *testing.T) {
	for _, c := range hookProjectionCases() {
		t.Run(c.name, func(t *testing.T) {
			floor := c.adapter.(harness.HookFloorProvider).HookFloor()
			e := newHookProjectionEnv(t, c, "")
			got, _ := e.sync(t)
			hooks, err := harness.ExtractHookSurface([]byte(got), e.surface(t))
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, hk := range hooks {
				if hk.Event == c.preToolK && harness.IsOpskitHookCommand(hk.Command) {
					found = true
					if hk.Matcher != floor.Matcher() {
						t.Fatalf("projected matcher %q != floor matcher %q", hk.Matcher, floor.Matcher())
					}
				}
			}
			if !found {
				t.Fatalf("no projected PreToolUse hook:\n%s", got)
			}
		})
	}

	floor := claude.New().HookFloor()
	if floor.Matcher() != "Bash|PowerShell|Read|Edit|Write|MultiEdit" {
		t.Fatalf("claude matcher = %q", floor.Matcher())
	}
	hooked, unhooked, everyOther := floor.Coverage()
	if len(unhooked) != 0 || everyOther || len(hooked) != 6 {
		t.Fatalf("claude must hook six tools, PowerShell among them, and say every other tool is not hooked, got %v / %v every-other-hooked=%v", hooked, unhooked, everyOther)
	}
	if !floor.FailsClosed() {
		t.Fatal("claude's floor must fail closed")
	}
	for _, f := range []harness.HookFloor{gemini.New().HookFloor(), antigravity.New().HookFloor()} {
		if f.FailsClosed() || f.FailClosedKey != "" || f.Matcher() != "*" {
			t.Fatalf("gemini/antigravity have no documented fail-closed setting and hook every tool: %+v", f)
		}
	}
	if ag := antigravity.New().HookFloor(); ag.EvidenceOn("darwin") != harness.EvidenceMeasured ||
		ag.EvidenceOn("windows") != harness.EvidenceMeasured || ag.EvidenceOn("linux") != harness.EvidenceDocumented {
		t.Fatal("antigravity failure outcomes are measured on macOS and Windows, documented on Linux")
	}
	if g := gemini.New().HookFloor(); g.EvidenceOn("darwin") == harness.EvidenceMeasured {
		t.Fatal("gemini outcomes are documented, not measured")
	}
}

// TestDisablingHooksRemovesTheProjectionThroughSync is the documented removal order: with
// hooks.enabled false, the next sync removes every opskit hook (by plan or by the stale-entry prune)
// and keeps the user's.
func TestDisablingHooksRemovesTheProjectionThroughSync(t *testing.T) {
	for _, c := range hookProjectionCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newHookProjectionEnv(t, c, c.seed)
			e.sync(t)
			off := false
			e.bundle.Profile.Hooks.Enabled = &off
			changes, err := c.adapter.Plan(context.Background(), e.bundle, e.target)
			if err != nil {
				t.Fatal(err)
			}
			for _, ch := range changes {
				if ch.LockKey == c.lockKey {
					if err := c.adapter.Apply(context.Background(), ch); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c.name != "gemini" {
				// Claude Code and Antigravity plan nothing when hooks are disabled; the sync engine removes
				// their entries by pruning the managed key still recorded in kit.lock. (Gemini CLI's hooks
				// share one settings subtree with its MCP and context keys, so its plan removes them itself.)
				e.prune(t)
			}
			raw, _ := os.ReadFile(e.path)
			if strings.Contains(string(raw), "opskit hook ") || strings.Contains(string(raw), "opskit-guardrails") {
				t.Fatalf("disabling hooks left opskit hooks behind:\n%s", raw)
			}
			if !strings.Contains(string(raw), "user") {
				t.Fatalf("disabling hooks removed user content:\n%s", raw)
			}
		})
	}
}

// TestProjectedTimeoutIsTheEffectiveTimeout: projection writes the same effective timeout the hook
// process derives its budget from, so a configured 1 or 2 is projected as 3 everywhere.
func TestProjectedTimeoutIsTheEffectiveTimeout(t *testing.T) {
	for _, c := range hookProjectionCases() {
		t.Run(c.name, func(t *testing.T) {
			e := newHookProjectionEnv(t, c, "")
			e.bundle.Profile.Hooks.TimeoutSeconds = 1
			got, _ := e.sync(t)
			want := "\"timeout\": 3"
			if c.name == "gemini" {
				want = "\"timeout\": 3000"
			}
			if !strings.Contains(got, want) || strings.Contains(got, "\"timeout\": 1") {
				t.Fatalf("a configured timeout of 1 must be projected as 3 (%s):\n%s", want, got)
			}
		})
	}
}
