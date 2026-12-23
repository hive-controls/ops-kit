package hookrt_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

type failClosedEnv struct {
	home, cfg, data, over, repo string
	res                         *paths.Resolver
}

func newFailClosedEnv(t *testing.T) failClosedEnv {
	t.Helper()
	t.Setenv("HOOK_TEST_HELPER", "1")
	root := t.TempDir()
	e := failClosedEnv{
		home: filepath.Join(root, "home"), cfg: filepath.Join(root, "cfg"), data: filepath.Join(root, "data"),
		over: filepath.Join(root, "overrides"), repo: filepath.Join(root, "repo"),
	}
	for _, d := range []string{e.home, e.cfg, e.data, e.over, filepath.Join(e.repo, ".git")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", e.home)
	t.Setenv("USERPROFILE", e.home)
	t.Setenv("OPSKIT_CONFIG_DIR", e.cfg)
	t.Setenv("OPSKIT_DATA_DIR", e.data)
	e.res = isolatedResolver(e.home, e.cfg, e.data)
	return e
}

// profile writes profile.yaml with the harness hook timeout the projection would have written.
func (e failClosedEnv) profile(t *testing.T, timeoutSeconds int) {
	t.Helper()
	body := "version: 1\nhooks:\n  enabled: true\n  timeout_seconds: " + strconv.Itoa(timeoutSeconds) + "\n"
	if err := os.WriteFile(filepath.Join(e.cfg, "profile.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// trustedPreToolHook declares and trusts one blocking lifecycle PreToolUse hook running argv.
func (e failClosedEnv) trustedPreToolHook(t *testing.T, argv []string, hookTimeoutSeconds int) {
	t.Helper()
	cfg := &formats.LifecycleHooksConfig{PreToolUse: []formats.LifecycleHookSpec{{
		Name: "slow", Argv: argv, Matcher: "*", TimeoutSeconds: hookTimeoutSeconds, OnFailure: "block",
	}}}
	writeOpskitLifecycleYAML(t, e.repo, cfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(e.data, e.repo, cfg); err != nil {
		t.Fatal(err)
	}
}

func (e failClosedEnv) payload(t *testing.T, harnessName, command string) string {
	t.Helper()
	switch harnessName {
	case "antigravity":
		return `{"hookEventName":"PreToolUse","cwd":` + mustJSON(t, e.repo) + `,"toolCall":{"id":"tc","name":"run_command","args":{"CommandLine":` + mustJSON(t, command) + `}}}`
	case "gemini":
		return `{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":` + mustJSON(t, command) + `},"cwd":` + mustJSON(t, e.repo) + `}`
	default:
		return `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":` + mustJSON(t, command) + `},"cwd":` + mustJSON(t, e.repo) + `}`
	}
}

func eventFor(harnessName string) string {
	if harnessName == "gemini" {
		return "BeforeTool"
	}
	return "PreToolUse"
}

func (e failClosedEnv) run(t *testing.T, harnessName, stdin string, mutate func(*hookrt.Options)) (code int, stdout, stderr string, elapsed time.Duration) {
	t.Helper()
	opts := hookrt.Options{
		Harness: harnessName, Event: eventFor(harnessName),
		HomeDir: e.home, DataDir: e.data, EquipPath: filepath.Join(e.cfg, "equip.yaml"),
		Resolver: e.res, OverridesDir: e.over,
		AnalysisTimeout: testAnalysisTimeout,
	}
	if mutate != nil {
		mutate(&opts)
	}
	var out, errBuf bytes.Buffer
	start := time.Now()
	code = hookrt.Run(opts, strings.NewReader(stdin), &out, &errBuf)
	return code, out.String(), errBuf.String(), time.Since(start)
}

// wantRefusal asserts the harness hears a refusal: Antigravity honours a deny only as exit 0 with
// deny JSON, Claude Code and Gemini CLI as exit 2 with their JSON.
func wantRefusal(t *testing.T, harnessName string, code int, stdout string) {
	t.Helper()
	wantCode := 2
	if harnessName == "antigravity" {
		wantCode = 0
	}
	if code != wantCode {
		t.Fatalf("%s refusal exit code = %d, want %d (stdout=%s)", harnessName, code, wantCode, stdout)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("%s refusal stdout is not JSON: %v (%q)", harnessName, err, stdout)
	}
	if harnessName == "claude" {
		hso, _ := doc["hookSpecificOutput"].(map[string]any)
		if hso["permissionDecision"] != "deny" {
			t.Fatalf("claude refusal lacks permissionDecision=deny: %s", stdout)
		}
		return
	}
	if doc["decision"] != "deny" || strings.TrimSpace(strOf(doc["reason"])) == "" {
		t.Fatalf("%s refusal lacks decision=deny with a reason: %s", harnessName, stdout)
	}
}

func strOf(v any) string { s, _ := v.(string); return s }

// TestLifecycleBudgetAnswersInsideTheHarnessTimeout: a lifecycle PreToolUse hook that outlives the
// harness's hook timeout must not make the process outlive it. The aggregate budget is derived from
// the configured timeout (profile hooks.timeout_seconds), so the process refuses and returns before
// the harness would have killed it, which for Antigravity (a killed hook lets the call run) is the
// only thing standing between a hang and a silent allow.
func TestLifecycleBudgetAnswersInsideTheHarnessTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a hanging lifecycle hook is refused inside the harness timeout (waits for it)")
	}
	const timeoutSeconds = 3
	for _, h := range []string{"antigravity", "claude"} {
		t.Run(h, func(t *testing.T) {
			e := newFailClosedEnv(t)
			e.profile(t, timeoutSeconds)
			// The lifecycle hook's own 10 s limit is longer than the whole harness timeout.
			e.trustedPreToolHook(t, helperArgv(t, "sleep", "30s"), 10)

			code, stdout, _, elapsed := e.run(t, h, e.payload(t, h, "git status"), nil)
			wantRefusal(t, h, code, stdout)
			if !strings.Contains(stdout, "aggregate event timeout exceeded") {
				t.Fatalf("refusal must name the budget, got %s", stdout)
			}
			if limit := timeoutSeconds * time.Second; elapsed >= limit {
				t.Fatalf("process answered after %v, not inside the %v harness timeout", elapsed, limit)
			}
		})
	}
}

// movedClock stands for `spent` of the harness timeout already used before lifecycle hooks start:
// Run counts from the time Now reports at entry, so no test needs to wait for a real clock.
func movedClock(spent time.Duration) func() time.Time {
	return func() time.Time { return time.Now().Add(-spent) }
}

// runWithSpent runs a PreToolUse call whose single trusted lifecycle hook touches a marker, with
// `spent` of the timeout already used, and reports whether the call was allowed and the hook ran.
func runWithSpent(t *testing.T, profileSeconds int, spent time.Duration) (allowed, hookRan bool) {
	t.Helper()
	e := newFailClosedEnv(t)
	if profileSeconds > 0 {
		e.profile(t, profileSeconds)
	}
	marker := filepath.Join(e.home, "ran")
	e.trustedPreToolHook(t, helperArgv(t, "touch", marker), 10)
	code, stdout, stderr, _ := e.run(t, "antigravity", e.payload(t, "antigravity", "git status"), func(o *hookrt.Options) { o.Now = movedClock(spent) })
	_, statErr := os.Stat(marker)
	hookRan = statErr == nil
	if code != 0 {
		t.Fatalf("antigravity exits 0 for allow and deny alike, got %d stderr=%s", code, stderr)
	}
	return strings.Contains(stdout, `"decision":"allow"`), hookRan
}

// TestLifecycleBudgetTracksTheConfiguredTimeout drives the budget with a controllable clock, not
// elapsed time. With the default 10 s timeout the budget is 10 s minus a 2.5 s reserve = 7.5 s counted
// from process entry; the configured timeout and the count from entry are each pinned by a pair of
// runs that differ only in that one thing. Runs that must fit leave at least 7 s, so a slow hook start
// cannot flip them; TestEventClockDeadlinePerConfiguredTimeout pins the short timeouts exactly.
func TestLifecycleBudgetTracksTheConfiguredTimeout(t *testing.T) {
	cases := []struct {
		name           string
		profileSeconds int // 0: no profile, the 10 s default
		spent          time.Duration
		wantAllowed    bool
	}{
		{"default timeout, nothing spent", 0, 0, true},
		{"default timeout, 8 s spent: past the 7.5 s budget", 0, 8 * time.Second, false},
		{"a 3 s timeout leaves 2 s: 3 s spent does not", 3, 3 * time.Second, false},
		{"a 20 s timeout leaves 15 s: 8 s spent fits", 20, 8 * time.Second, true},
		{"a 20 s timeout leaves 15 s: 16 s spent does not", 20, 16 * time.Second, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			allowed, ran := runWithSpent(t, c.profileSeconds, c.spent)
			if allowed != c.wantAllowed || ran != c.wantAllowed {
				t.Fatalf("allowed=%v hookRan=%v, want both %v", allowed, ran, c.wantAllowed)
			}
		})
	}
}

// TestUnreadableProfileRefusesInsteadOfHanging: a broken profile.yaml must refuse the call (and use the
// default timeout for its own clock), never panic or hang.
func TestUnreadableProfileRefusesInsteadOfHanging(t *testing.T) {
	e := newFailClosedEnv(t)
	if err := os.WriteFile(filepath.Join(e.cfg, "profile.yaml"), []byte("version: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _, _ := e.run(t, "antigravity", e.payload(t, "antigravity", "git status"), nil)
	wantRefusal(t, "antigravity", code, stdout)
	if !strings.Contains(stdout, "invalid profile configuration") {
		t.Fatalf("unexpected refusal: %s", stdout)
	}
}

// TestLingerGraceDoesNotGrowWithTheTimeout: when a killed lifecycle hook's grandchild keeps the pipes
// open, the process stops waiting for them after the linger grace, with a 60 s harness timeout too.
// The grandchild holds the pipes until the test lets it go, which the test does only once the Stop
// event has answered: the answer can then come only from the grace ending the wait, never from the
// grandchild closing the pipes. The grace's length (500 ms, not half of a 60 s timeout's reserve) is
// pinned by TestEventClockDeadlinePerConfiguredTimeout; this test reads what the run did, not how long
// it took, and its timer only catches a hang.
func TestLingerGraceDoesNotGrowWithTheTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a lingering hook's pipes are let go after the grace with a long timeout (waits for it)")
	}
	e := newFailClosedEnv(t)
	e.profile(t, 60)
	release := filepath.Join(t.TempDir(), "release")
	cfg := &formats.LifecycleHooksConfig{Stop: []formats.LifecycleHookSpec{{
		Name: "lingers", Argv: helperArgv(t, "linger", release), TimeoutSeconds: 1, OnFailure: "warn",
	}}}
	writeOpskitLifecycleYAML(t, e.repo, cfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(e.data, e.repo, cfg); err != nil {
		t.Fatal(err)
	}
	letGo := func() { _ = os.WriteFile(release, nil, 0o600) }
	// Let the grandchild go and wait for it to say so, so it does not hold the test binary open
	// when the test directory is removed.
	t.Cleanup(func() {
		letGo()
		for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(release + ".gone"); err == nil {
				return
			}
		}
	})
	type answer struct {
		code   int
		stderr string
	}
	done := make(chan answer, 1)
	go func() {
		code, _, stderr, _ := e.run(t, "claude", `{"hook_event_name":"Stop","cwd":`+mustJSON(t, e.repo)+`}`, func(o *hookrt.Options) { o.Event = "Stop" })
		done <- answer{code, stderr}
	}()
	var got answer
	select {
	case got = <-done:
	case <-time.After(90 * time.Second): // inside the grandchild's own two minutes
		t.Fatal("Stop hung: it waited for the lingering grandchild's pipes instead of letting them go after the linger grace")
	}
	if _, err := os.Stat(release + ".gone"); err == nil {
		t.Fatal("the grandchild was gone before Stop answered: the test proves nothing")
	}
	if got.code != 0 || !strings.Contains(got.stderr, "timed out after 1s") {
		t.Fatalf("expected the lingering hook to be reported as timed out, code=%d stderr=%s", got.code, got.stderr)
	}
}

// TestEveryWayToRefuseIsSpokenInTheHarnessOwnVoice pins the measured fact that Antigravity (CLI
// 1.5.32, macOS) lets the call run on exit 1, exit 2, invalid JSON, a timeout and a missing program,
// and honours a deny ONLY as exit 0 with {"decision":"deny","reason":...}. Every path by which
// `opskit hook <harness> PreToolUse` can end in a refusal must therefore say it through emitDeny,
// the single function that owns how each harness hears one.
func TestEveryWayToRefuseIsSpokenInTheHarnessOwnVoice(t *testing.T) {
	type refusal struct {
		name  string
		setup func(t *testing.T, e failClosedEnv)
		stdin func(t *testing.T, e failClosedEnv, h string) string
		opts  func(*hookrt.Options)
		skip  func() string
	}
	cmdStatus := func(t *testing.T, e failClosedEnv, h string) string { return e.payload(t, h, "git status") }
	cases := []refusal{
		{name: "payload is not JSON", stdin: func(*testing.T, failClosedEnv, string) string { return "{not json" }},
		{name: "payload is empty", stdin: func(*testing.T, failClosedEnv, string) string { return "" }},
		{name: "payload is a JSON array", stdin: func(*testing.T, failClosedEnv, string) string { return "[1,2,3]" }},
		{name: "policy denies the command", stdin: func(t *testing.T, e failClosedEnv, h string) string {
			return e.payload(t, h, "env bash -c 'rm -rf /'")
		}},
		{name: "profile.yaml cannot be parsed", stdin: cmdStatus, setup: func(t *testing.T, e failClosedEnv) {
			if err := os.WriteFile(filepath.Join(e.cfg, "profile.yaml"), []byte("version: [\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "repo .opskit.yaml cannot be parsed", stdin: cmdStatus, setup: func(t *testing.T, e failClosedEnv) {
			if err := os.WriteFile(filepath.Join(e.repo, ".opskit.yaml"), []byte("version: [\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "blocking lifecycle hook fails", stdin: cmdStatus, setup: func(t *testing.T, e failClosedEnv) {
			e.trustedPreToolHook(t, helperArgv(t, "record", filepath.Join(e.home, "cap.json"), "7", "-", "boom"), 5)
		}},
		{name: "blocking lifecycle hook is untrusted", stdin: cmdStatus, setup: func(t *testing.T, e failClosedEnv) {
			writeOpskitLifecycleYAML(t, e.repo, &formats.LifecycleHooksConfig{PreToolUse: []formats.LifecycleHookSpec{{
				Name: "untrusted", Argv: helperArgv(t, "touch", filepath.Join(e.home, "ran")), Matcher: "*", OnFailure: "block",
			}}})
		}},
		{name: "internal panic", stdin: cmdStatus, opts: func(o *hookrt.Options) {
			rtk := true
			o.RTKOverride = &rtk
			o.LookPath = func(string) (string, error) { panic(errors.New("injected panic")) }
			if o.Harness == "antigravity" && o.Resolver != nil {
				// The rtk lookup, where the panic is injected, runs only for text read as bash: Antigravity's
				// run_command on macOS (on Windows it is PowerShell).
				r := *o.Resolver
				r.GOOS = "darwin"
				o.Resolver = &r
			}
		}},
	}
	for _, h := range []string{"antigravity", "claude", "gemini"} {
		for _, c := range cases {
			t.Run(h+"/"+c.name, func(t *testing.T) {
				e := newFailClosedEnv(t)
				if c.setup != nil {
					c.setup(t, e)
				}
				code, stdout, stderr, _ := e.run(t, h, c.stdin(t, e, h), c.opts)
				wantRefusal(t, h, code, stdout)
				if c.name == "internal panic" && !strings.Contains(stderr, "internal error") {
					t.Fatalf("a panic must be reported on stderr, got %q", stderr)
				}
			})
		}
	}
}

// TestPanicOutsidePreToolUseIsNotSwallowed: the refusal-on-panic path is for calls that can be
// refused; a panic on an event with nothing to refuse still surfaces.
func TestPanicOutsidePreToolUseIsNotSwallowed(t *testing.T) {
	e := newFailClosedEnv(t)
	defer func() {
		if recover() == nil {
			t.Fatal("a panic during SessionStart must propagate")
		}
	}()
	e.run(t, "claude", `{"hook_event_name":"SessionStart","cwd":`+mustJSON(t, e.repo)+`}`, func(o *hookrt.Options) {
		o.Event = "SessionStart"
		o.SessionStartContext = func(context.Context, string) string { panic("boom") }
	})
}

// TestPanicIsJudgedByTheEventThePayloadNames: with no event on the command line the payload names it,
// and both what a panic does and what the refusal says follow that name.
func TestPanicIsJudgedByTheEventThePayloadNames(t *testing.T) {
	t.Run("payload names PreToolUse: refused, in that event's name", func(t *testing.T) {
		e := newFailClosedEnv(t)
		code, stdout, _, _ := e.run(t, "claude", e.payload(t, "claude", "git status"), func(o *hookrt.Options) {
			o.Event = ""
			rtk := true
			o.RTKOverride = &rtk
			o.LookPath = func(string) (string, error) { panic("boom") }
		})
		wantRefusal(t, "claude", code, stdout)
		if !strings.Contains(stdout, `"hookEventName":"PreToolUse"`) {
			t.Fatalf("refusal must carry the event the payload named: %s", stdout)
		}
	})
	t.Run("payload names SessionStart: nothing to refuse, the panic surfaces", func(t *testing.T) {
		e := newFailClosedEnv(t)
		defer func() {
			if recover() == nil {
				t.Fatal("a panic while serving SessionStart must propagate even though no event was given on the command line")
			}
		}()
		e.run(t, "claude", `{"hook_event_name":"SessionStart","cwd":`+mustJSON(t, e.repo)+`}`, func(o *hookrt.Options) {
			o.Event = ""
			o.SessionStartContext = func(context.Context, string) string { panic("boom") }
		})
	})
}

// TestPanicBetweenDecideAndCommitBlocksAndSpendsNoOverride: an internal failure after the policy
// decided (it found an override token that covers a force push) and before the commit that spends it
// must refuse the call and leave the token intact. The panic is injected where the lifecycle stage
// first reads the resolver (the equip.yaml path): a recording run without lifecycle hooks counts the
// resolver lookups that precede that stage, so the panic lands on the first lookup after Decide.
func TestPanicBetweenDecideAndCommitBlocksAndSpendsNoOverride(t *testing.T) {
	e := newFailClosedEnv(t)
	marker := filepath.Join(e.home, "ran")
	tokens := func() int {
		matches, _ := filepath.Glob(filepath.Join(e.over, "override.*.json"))
		return len(matches)
	}
	mint := func() {
		t.Helper()
		if _, _, err := policy.CreateOverride(e.over, "git-force-push", "git:push:force", e.repo, "test", 10*time.Minute, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	lookups := 0
	panicAt := 0
	counting := *e.res
	inner := e.res.LookupEnv
	counting.LookupEnv = func(k string) (string, bool) {
		lookups++
		if panicAt > 0 && lookups == panicAt {
			panic("injected failure between Decide and Commit")
		}
		return inner(k)
	}
	run := func() (int, string, string) {
		lookups = 0
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness: "claude", Event: "PreToolUse", HomeDir: e.home, DataDir: e.data, Resolver: &counting, OverridesDir: e.over,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin feat/x"},"cwd":`+mustJSON(t, e.repo)+`}`), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// Recording run, no lifecycle hooks: allowed, token spent.
	mint()
	writeOpskitLifecycleYAML(t, e.repo, nil)
	if code, out, _ := run(); code != 0 || strings.Contains(out, "deny") || tokens() != 0 {
		t.Fatalf("control: want allow with the token spent, code=%d tokens=%d out=%s", code, tokens(), out)
	}
	before := lookups

	// Same call with a trusted lifecycle hook: more lookups, all after Decide.
	cfg := &formats.LifecycleHooksConfig{PreToolUse: []formats.LifecycleHookSpec{{
		Name: "touch", Argv: helperArgv(t, "touch", marker), Matcher: "Bash", OnFailure: "block",
	}}}
	writeOpskitLifecycleYAML(t, e.repo, cfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(e.data, e.repo, cfg); err != nil {
		t.Fatal(err)
	}
	mint()
	if code, out, _ := run(); code != 0 || strings.Contains(out, "deny") || tokens() != 0 {
		t.Fatalf("control: want allow with the hook run and the token spent, code=%d tokens=%d out=%s", code, tokens(), out)
	}
	if lookups <= before {
		t.Fatalf("the lifecycle stage must read the resolver after Decide (%d lookups with hooks, %d without)", lookups, before)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("control: the lifecycle hook must have run: %v", err)
	}
	_ = os.Remove(marker)

	// Failure injected at the first lookup of the lifecycle stage.
	mint()
	panicAt = before + 1
	code, out, stderr := run()
	wantRefusal(t, "claude", code, out)
	if !strings.Contains(stderr, "internal error") {
		t.Fatalf("the failure must be reported, stderr=%q", stderr)
	}
	if n := tokens(); n != 1 {
		t.Fatalf("a failure before Commit must not spend the override: %d tokens left, want 1", n)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the lifecycle hook must not have run")
	}
}
