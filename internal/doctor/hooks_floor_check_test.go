package doctor_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type floorEnv struct {
	home, repo string
	target     harness.Target
	adapters   []harness.HarnessAdapter
}

// newFloorEnv builds an isolated home where Claude Code, Gemini CLI and Antigravity are installed
// and opskit's hooks are projected by the real adapters, so the check reads what sync wrote.
func newFloorEnv(t *testing.T, goos string) floorEnv {
	t.Helper()
	root := t.TempDir()
	e := floorEnv{home: filepath.Join(root, "home"), repo: filepath.Join(root, "repo")}
	for _, d := range []string{
		filepath.Join(e.home, ".claude"),
		filepath.Join(e.home, ".gemini", "antigravity"),
		filepath.Join(e.repo, ".agents"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := paths.Resolver{
		GOOS:    goos,
		HomeDir: func() (string, error) { return e.home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return filepath.Join(root, "cfg"), true
			case "OPSKIT_DATA_DIR":
				return filepath.Join(root, "data"), true
			}
			return "", false
		},
	}
	e.target = harness.Target{RepoRoot: e.repo, HomeDir: e.home, Paths: res}
	noPath := func(string) (string, error) { return "", os.ErrNotExist }
	e.adapters = []harness.HarnessAdapter{
		&claude.Adapter{LookPath: noPath},
		&gemini.Adapter{LookPath: noPath},
		antigravity.New(),
		codex.New(),
	}
	return e
}

// sync projects the hooks for every adapter that has them, through the adapters' own Plan/Apply.
func (e floorEnv) sync(t *testing.T) {
	t.Helper()
	enabled := true
	bundle := harness.IRBundle{Profile: formats.ProfileConfig{Version: 1, Hooks: &formats.HooksConfig{Enabled: &enabled}}}
	for _, ad := range e.adapters {
		if !ad.Capabilities().Hooks {
			continue
		}
		changes, err := ad.Plan(context.Background(), bundle, e.target)
		if err != nil {
			t.Fatalf("%s Plan: %v", ad.Name(), err)
		}
		for _, ch := range changes {
			if err := ad.Apply(context.Background(), ch); err != nil {
				t.Fatalf("%s Apply: %v", ad.Name(), err)
			}
		}
	}
}

func (e floorEnv) check(t *testing.T, name string, lookPath func(string) (string, error)) doctor.CheckResult {
	t.Helper()
	for _, c := range doctor.NewHookFloorChecks(e.adapters, e.target, lookPath) {
		if c.ID() == "hooks.floor."+name {
			return c.Run(context.Background())
		}
	}
	t.Fatalf("no hooks.floor.%s check", name)
	return doctor.CheckResult{}
}

func opskitOnPath(string) (string, error) { return filepath.Join("bin", "opskit"), nil }

func TestHookFloorChecksOneRowPerHookHarness(t *testing.T) {
	e := newFloorEnv(t, "linux")
	var ids []string
	for _, c := range doctor.NewHookFloorChecks(e.adapters, e.target, opskitOnPath) {
		ids = append(ids, c.ID())
	}
	want := []string{"hooks.floor.antigravity", "hooks.floor.claude", "hooks.floor.gemini"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("rows = %v, want %v (codex has no native hooks and gets none)", ids, want)
	}
}

func TestHookFloorClaudeRowStatesToolsAndFailureOutcome(t *testing.T) {
	e := newFloorEnv(t, "linux")
	e.sync(t)
	r := e.check(t, "claude", opskitOnPath)

	// Never live: the outcome is documented here, not measured, and tools outside the matcher are not hooked.
	if r.Status != doctor.StatusPass || r.Mechanism != doctor.MechArmed {
		t.Fatalf("wired Claude Code with a failure-blocking hook and a resolvable binary must be pass/armed, got %+v", r)
	}
	for _, want := range []string{
		"hooked: Bash, PowerShell, Read, Edit, Write, MultiEdit",
		"NOT hooked: every other tool",
		"PowerShell: read as PowerShell (documented)",
		"`literal-only` for the rest, where only protected file and secret names are checked",
		"any other tool's command text is read as bash",
		"crashes, cannot start or times out blocks the call",
		"documented, not measured",
		"`opskit` resolves",
	} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("message lacks %q:\n%s", want, r.Message)
		}
	}
	if got, _ := r.Details["unhooked_tools"].([]string); len(got) != 0 {
		t.Fatalf("no tool is named as unhooked any more, got %v", got)
	}
	fe, _ := r.Details["shell_front_ends"].([]map[string]string)
	if len(fe) != 1 || fe[0]["tool"] != "PowerShell" || fe[0]["dialect"] != "powershell" || fe[0]["coverage"] != "literal-only outside the subset" {
		t.Fatalf("details must state the PowerShell front-end, got %v", r.Details["shell_front_ends"])
	}
	if r.Details["on_crash"] != "blocks" || r.Details["on_timeout"] != "blocks" {
		t.Fatalf("details outcomes = %v / %v", r.Details["on_crash"], r.Details["on_timeout"])
	}
}

func TestHookFloorGeminiAndAntigravityAreArmedNeverLive(t *testing.T) {
	e := newFloorEnv(t, "linux")
	e.sync(t)

	g := e.check(t, "gemini", opskitOnPath)
	if g.Status != doctor.StatusPass || g.Mechanism != doctor.MechArmed {
		t.Fatalf("gemini must be armed, not live: %+v", g)
	}
	for _, want := range []string{"hooked: every tool", "crashes or cannot start lets the call continue", "times out has an outcome that is not known", "documented, not measured", "opskit cannot make a failed hook block in gemini"} {
		if !strings.Contains(g.Message, want) {
			t.Errorf("gemini message lacks %q:\n%s", want, g.Message)
		}
	}
	if strings.Contains(g.Message, "NOT hooked") {
		t.Errorf("gemini hooks every tool, message must not claim otherwise:\n%s", g.Message)
	}

	// Antigravity: documented on Linux, measured on macOS and Windows.
	for goos, wantEvidence := range map[string]string{"linux": "documented, not measured", "windows": "measured: on macOS and Windows", "darwin": "measured: on macOS and Windows"} {
		e2 := newFloorEnv(t, goos)
		e2.sync(t)
		a := e2.check(t, "antigravity", opskitOnPath)
		if a.Status != doctor.StatusPass || a.Mechanism != doctor.MechArmed {
			t.Fatalf("%s: antigravity must be armed, not live: %+v", goos, a)
		}
		if !strings.Contains(a.Message, wantEvidence) || !strings.Contains(a.Message, "crashes, cannot start or times out lets the call continue") {
			t.Errorf("%s: antigravity message lacks %q / the continue outcome:\n%s", goos, wantEvidence, a.Message)
		}
		if goos != "linux" && strings.Contains(a.Message, "documented, not measured") {
			t.Errorf("%s outcome is measured, message must not say documented:\n%s", goos, a.Message)
		}
		if !strings.Contains(a.Message, "opskit cannot make a failed hook block in antigravity") {
			t.Errorf("antigravity must say plainly that opskit cannot make a failure block:\n%s", a.Message)
		}
	}
}

func TestHookFloorMissingBinary(t *testing.T) {
	e := newFloorEnv(t, "linux")
	e.sync(t)
	missing := func(string) (string, error) { return "", os.ErrNotExist }

	c := e.check(t, "claude", missing)
	if c.Status != doctor.StatusFail || c.Mechanism != doctor.MechPresentInert {
		t.Fatalf("claude blocks every hooked call when the binary is missing: want fail/present-inert, got %+v", c)
	}
	if !strings.Contains(c.Message, "every hooked tool call in claude is blocked") || !strings.Contains(c.Hint, "PATH") {
		t.Fatalf("message/hint must say what happens and what to fix:\n%s\n%s", c.Message, c.Hint)
	}

	g := e.check(t, "gemini", missing)
	if g.Status != doctor.StatusWarn || g.Mechanism != doctor.MechPresentInert || !strings.Contains(g.Message, "the policy floor is off") {
		t.Fatalf("gemini lets the call continue when the binary is missing: want warn/present-inert and 'floor is off', got %+v", g)
	}
}

func TestHookFloorStaleClaudeProjectionIsArmedNotLive(t *testing.T) {
	e := newFloorEnv(t, "linux")
	settings := filepath.Join(e.home, ".claude", "settings.json")
	older := `{"hooks":{"PreToolUse":[{"matcher":"Bash|Read|Edit|Write|MultiEdit","hooks":[{"type":"command","command":"opskit hook claude PreToolUse","timeout":10}]}]}}`
	if err := os.WriteFile(settings, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	r := e.check(t, "claude", opskitOnPath)
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechArmed {
		t.Fatalf("a projection without onFailure must be warn/armed, got %+v", r)
	}
	if !strings.Contains(r.Message, `lacks "onFailure": "block"`) || !strings.Contains(r.Message, "crashes, cannot start or times out lets the call continue") || strings.Contains(r.Message, "blocks the call") {
		t.Fatalf("a stale projection must say calls continue and never that they block:\n%s", r.Message)
	}
	if !strings.Contains(r.Hint, "opskit sync") || !strings.Contains(r.Hint, "--force") || !strings.Contains(r.Hint, "edited by hand") {
		t.Fatalf("hint must name sync and, for a hand-edited entry, --force:\n%s", r.Hint)
	}

	// Negative control: the same file after a real sync is clean again.
	e.sync(t)
	if r := e.check(t, "claude", opskitOnPath); r.Status != doctor.StatusPass || r.Details["fails_closed"] != true {
		t.Fatalf("after sync the claude row must be clean and fail closed, got %+v", r)
	}
}

func TestHookFloorNotProjectedAndNotInstalled(t *testing.T) {
	e := newFloorEnv(t, "linux")
	// Installed, hooks never projected: the floor is off, and the row says so.
	r := e.check(t, "claude", opskitOnPath)
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechAbsent || !strings.Contains(r.Message, "policy floor is off") {
		t.Fatalf("unprojected hooks must be warn/absent with the floor off, got %+v", r)
	}

	// A harness that is not installed says so and nothing more.
	bare := newFloorEnv(t, "linux")
	if err := os.RemoveAll(filepath.Join(bare.home, ".claude")); err != nil {
		t.Fatal(err)
	}
	n := bare.check(t, "claude", opskitOnPath)
	if n.Status != doctor.StatusPass || n.Mechanism != doctor.MechAbsent || n.Message != "not installed" {
		t.Fatalf("uninstalled harness row = %+v", n)
	}
}

func TestHookFloorBinaryNamedByHookIsTheOneResolved(t *testing.T) {
	e := newFloorEnv(t, "linux")
	e.sync(t)
	var asked []string
	look := func(name string) (string, error) {
		asked = append(asked, name)
		return filepath.Join("bin", name), nil
	}
	_ = e.check(t, "claude", look)
	if len(asked) != 1 || asked[0] != "opskit" {
		t.Fatalf("doctor must resolve the program the projected hook names, asked %v", asked)
	}
}

// TestHookFloorStaleProjectionWithMissingBinaryDoesNotClaimBlocking: the one effective answer. A
// projection without onFailure plus an unresolvable binary lets calls continue (the hook cannot run
// and the harness does not block on that), so the row must not say "blocked".
func TestHookFloorStaleProjectionWithMissingBinaryDoesNotClaimBlocking(t *testing.T) {
	e := newFloorEnv(t, "linux")
	older := `{"hooks":{"PreToolUse":[{"matcher":"Bash|Read|Edit|Write|MultiEdit","hooks":[{"type":"command","command":"opskit hook claude PreToolUse","timeout":10}]}]}}`
	if err := os.WriteFile(filepath.Join(e.home, ".claude", "settings.json"), []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := func(string) (string, error) { return "", os.ErrNotExist }
	r := e.check(t, "claude", missing)
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechPresentInert {
		t.Fatalf("want warn/present-inert, got %+v", r)
	}
	for _, bad := range []string{"is blocked", "blocks the call"} {
		if strings.Contains(r.Message, bad) {
			t.Fatalf("message claims blocking (%q) though the projection lacks onFailure:\n%s", bad, r.Message)
		}
	}
	for _, want := range []string{`lacks "onFailure": "block"`, "the policy floor is off", "lets the call continue"} {
		if !strings.Contains(r.Message, want) {
			t.Fatalf("message lacks %q:\n%s", want, r.Message)
		}
	}
	if r.Details["fails_closed"] != false {
		t.Fatalf("fails_closed detail = %v", r.Details["fails_closed"])
	}
}

// TestHooksWiringAndFloorAgreeOnTheBinary: hooks.wiring is not live while hooks.floor says the
// program the hook names does not resolve; both read the same helper.
func TestHooksWiringAndFloorAgreeOnTheBinary(t *testing.T) {
	e := newFloorEnv(t, "linux")
	e.sync(t)
	missing := func(string) (string, error) { return "", os.ErrNotExist }

	wiring := doctor.NewHooksWiringCheck(e.adapters, e.target, missing).Run(context.Background())
	if wiring.Status != doctor.StatusWarn || wiring.Mechanism != doctor.MechPresentInert || !strings.Contains(wiring.Message, "does not resolve") {
		t.Fatalf("wiring must warn when the hook binary does not resolve, got %+v", wiring)
	}
	if got, _ := wiring.Details["unresolved_binary"].([]string); len(got) != 3 {
		t.Fatalf("all three projected harnesses are unresolved, got %v", wiring.Details["unresolved_binary"])
	}
	for _, name := range []string{"claude", "gemini", "antigravity"} {
		if r := e.check(t, name, missing); r.Details["binary_resolved"] != false {
			t.Fatalf("%s floor row disagrees: %+v", name, r)
		}
	}

	// Negative control: with the binary resolvable both are clean.
	wiring = doctor.NewHooksWiringCheck(e.adapters, e.target, opskitOnPath).Run(context.Background())
	if wiring.Status != doctor.StatusPass || wiring.Mechanism != doctor.MechLive {
		t.Fatalf("wiring with a resolvable binary must be pass/live, got %+v", wiring)
	}
	for _, name := range []string{"claude", "gemini", "antigravity"} {
		if r := e.check(t, name, opskitOnPath); r.Details["binary_resolved"] != true {
			t.Fatalf("%s floor row disagrees: %+v", name, r)
		}
	}
}

func (e floorEnv) writeProfile(t *testing.T, body string) {
	t.Helper()
	dir, _ := e.target.Paths.ConfigDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "profile.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDoctorAfterDisablingHooksSaysSoInsteadOfAskingForSync: with hooks.enabled false and the entries
// removed, doctor must not report them "missing" and tell the user to sync them back in (sync would not);
// it states the choice. The negative control is the same machine without the profile setting.
func TestDoctorAfterDisablingHooksSaysSoInsteadOfAskingForSync(t *testing.T) {
	e := newFloorEnv(t, "linux")
	if err := os.WriteFile(filepath.Join(e.home, ".gemini", "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.writeProfile(t, "version: 1\nhooks:\n  enabled: false\n")

	for _, name := range []string{"claude", "gemini", "antigravity"} {
		r := e.check(t, name, opskitOnPath)
		if r.Status != doctor.StatusPass || r.Mechanism != doctor.MechAbsent || !strings.Contains(r.Message, "disabled in profile.yaml") || !strings.Contains(r.Message, "off by choice") {
			t.Fatalf("%s floor row after disabling must be pass/absent and say it is disabled by choice, got %+v", name, r)
		}
	}
	w := doctor.NewHooksWiringCheck(e.adapters, e.target, opskitOnPath).Run(context.Background())
	if w.Status != doctor.StatusPass || w.Mechanism != doctor.MechAbsent || !strings.Contains(w.Message, "disabled in profile.yaml") || w.Hint != "" {
		t.Fatalf("wiring after disabling must be pass/absent with no `opskit sync` hint, got %+v", w)
	}

	// Negative control: no hooks block in the profile keeps the existing finding.
	e.writeProfile(t, "version: 1\n")
	if r := e.check(t, "claude", opskitOnPath); r.Status != doctor.StatusWarn || !strings.Contains(r.Message, "policy floor is off") {
		t.Fatalf("without hooks.enabled: false the unprojected hook is still a finding, got %+v", r)
	}
}

// TestDoctorFlagsHooksStillInstalledAfterDisabling: entries sync did not remove (a hand-edited one) make the
// row warn, not claim the floor is off.
func TestDoctorFlagsHooksStillInstalledAfterDisabling(t *testing.T) {
	e := newFloorEnv(t, "linux")
	e.sync(t)
	e.writeProfile(t, "version: 1\nhooks:\n  enabled: false\n")

	r := e.check(t, "claude", opskitOnPath)
	if r.Status != doctor.StatusWarn || r.Mechanism != doctor.MechArmed || !strings.Contains(r.Message, "still installed") || !strings.Contains(r.Hint, "--force") {
		t.Fatalf("leftover hook after disabling must warn/armed and name the fix, got %+v", r)
	}
	w := doctor.NewHooksWiringCheck(e.adapters, e.target, opskitOnPath).Run(context.Background())
	if w.Status != doctor.StatusWarn || !strings.Contains(w.Message, "still installed") || !strings.Contains(w.Message, "claude") {
		t.Fatalf("wiring must name the leftover hooks, got %+v", w)
	}
}
