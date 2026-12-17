package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// hookFloorStaleHint is the fix for a projection that lacks the harness's fail-closed setting, whether
// written before the setting existed (plain sync rewrites it) or edited by hand (only --force does).
const hookFloorStaleHint = "run `opskit sync` to rewrite the projected hook; if the entry was edited by hand, plain sync refuses to overwrite it (local edits differ from kit.lock) and `opskit sync --force` replaces it, keeping a 0600 backup"

// NewHookFloorChecks builds one check ("hooks.floor.<harness>") per adapter that declares a
// harness.HookFloor. Each states plainly, for an installed harness, which tools reach opskit's
// PreToolUse hook, what the harness does with the call when that hook fails (blocks, lets the call
// continue, or is not known), whether the projected hook carries the harness's fail-closed setting,
// and whether the binary the hook names resolves. lookPath is exec.LookPath unless a test injects one.
//
// Mechanism: live only where a failed hook blocks in every failure mode and the hook can run;
// armed where any failure lets the call continue or the outcome is not known.
func NewHookFloorChecks(adapters []harness.HarnessAdapter, target harness.Target, lookPath func(string) (string, error)) []Check {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	var providers []harness.HarnessAdapter
	for _, a := range adapters {
		if _, ok := a.(harness.HookFloorProvider); ok {
			providers = append(providers, a)
		}
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Name() < providers[j].Name() })

	checks := make([]Check, 0, len(providers))
	for _, adapter := range providers {
		a := adapter
		checks = append(checks, CheckFunc{
			CheckID: "hooks.floor." + a.Name(),
			Fn: func(ctx context.Context) CheckResult {
				return runHookFloorCheck(ctx, a, target, lookPath)
			},
		})
	}
	return checks
}

func runHookFloorCheck(ctx context.Context, a harness.HarnessAdapter, target harness.Target, lookPath func(string) (string, error)) CheckResult {
	floor := a.(harness.HookFloorProvider).HookFloor()
	res := CheckResult{ID: "hooks.floor." + a.Name(), Name: "Policy Floor: " + a.Name()}

	det := a.Detect(ctx, target)
	if !det.Installed {
		res.Status, res.Mechanism, res.Message = StatusPass, MechAbsent, "not installed"
		return res
	}

	goos := target.Paths.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	hooked, unhooked, hookedAll := floor.Coverage()
	res.Details = map[string]any{
		"harness":        a.Name(),
		"hooked_tools":   hooked,
		"hooked_all":     hookedAll,
		"unhooked_tools": unhooked,
		"on_crash":       string(floor.OnCrash),
		"on_timeout":     string(floor.OnTimeout),
		"evidence":       floor.EvidenceOn(goos),
	}
	if floor.Note != "" {
		res.Details["evidence_note"] = floor.Note
	}
	if floor.MeasuredNote != "" {
		res.Details["measured_note"] = floor.MeasuredNote
	}
	shell, frontEnds := describeShellFrontEnds(a.Name(), goos)
	res.Details["shell_front_ends"] = frontEnds

	hook, state := findProjectedPreToolHook(a, target)
	if hooksDisabledInProfile(target) {
		res.Details["hooks_disabled_in_profile"] = true
		if state == floorProjected {
			res.Status, res.Mechanism = StatusWarn, MechArmed
			res.Message = "hooks.enabled is false in profile.yaml but opskit's PreToolUse hook is still installed (sync leaves a hand-edited entry alone), so the floor is still on here"
			res.Hint = "run `opskit sync` (`opskit sync --force` replaces a hand-edited entry, keeping a 0600 backup) to remove it, or set hooks.enabled back to true"
			return res
		}
		res.Status, res.Mechanism = StatusPass, MechAbsent
		res.Message = "hooks are disabled in profile.yaml (hooks.enabled: false): opskit's PreToolUse hook is not installed and the policy floor is off by choice"
		return res
	}
	switch state {
	case floorNoSurface:
		res.Status, res.Mechanism = StatusPass, MechAbsent
		res.Message = "hook wiring is repo-scoped and no repository is in scope, so it was not inspected; " + describeHookFloor(floor, goos, floor.FailsClosed()) + shell
		return res
	case floorNotProjected:
		res.Status, res.Mechanism = StatusWarn, MechAbsent
		res.Message = "opskit's PreToolUse hook is not installed, so the policy floor is off for this harness"
		res.Hint = "run `opskit sync` to install verified harness guardrails"
		return res
	}

	// One answer to "does a failed hook block", used by every branch and by the description: the
	// harness must block on failure AND the projected hook must carry the setting that makes it so.
	settingOK := floor.FailClosedKey == "" || hook.Fields[floor.FailClosedKey] == floor.FailClosedValue
	failsClosed := floor.FailsClosed() && settingOK
	res.Details["fail_closed_projected"] = settingOK
	res.Details["fails_closed"] = failsClosed
	description := describeHookFloor(floor, goos, failsClosed)
	if !floor.FailsClosed() && floor.FailClosedKey == "" {
		description += fmt.Sprintf("; opskit cannot make a failed hook block in %s", a.Name())
	}
	description += shell
	staleNote := ""
	if !settingOK {
		staleNote = fmt.Sprintf("the projected PreToolUse hook lacks %q: %q; ", floor.FailClosedKey, floor.FailClosedValue)
		res.Hint = hookFloorStaleHint
	}

	bin := projectedHookBinary(hook, lookPath)
	res.Details["hook_command"] = hook.Command
	res.Details["binary_resolved"] = bin.err == nil
	if bin.err != nil {
		res.Details["binary_error"] = bin.err.Error()
		res.Mechanism = MechPresentInert
		if failsClosed {
			res.Status = StatusFail
			res.Message = fmt.Sprintf("`%s`, named by the projected hook, does not resolve on this PATH: every hooked tool call in %s is blocked until it does; %s", bin.exe, a.Name(), description)
		} else {
			res.Status = StatusWarn
			res.Message = fmt.Sprintf("%s`%s`, named by the projected hook, does not resolve on this PATH: the hook cannot run, so the policy floor is off for every hooked tool call in %s; %s", staleNote, bin.exe, a.Name(), description)
		}
		pathHint := fmt.Sprintf("put the directory holding %s on the PATH the harness starts with (a GUI-launched harness may not inherit your shell's PATH)", bin.exe)
		if res.Hint != "" {
			res.Hint = pathHint + "; " + res.Hint
		} else {
			res.Hint = pathHint + ", or run `opskit sync` from the install you want"
		}
		return res
	}
	res.Details["binary_path"] = bin.path

	// Never `live`: that means verified now, and the failure outcome is documented here, not
	// measured, and some tools are not hooked at all. `armed` is the most this check can honestly say.
	res.Mechanism = MechArmed
	if !settingOK {
		res.Status = StatusWarn
		res.Message = staleNote + description
		return res
	}
	res.Status = StatusPass
	res.Message = description + "; `" + bin.exe + "` resolves on this PATH"
	return res
}

// describeHookFloor renders a HookFloor as one plain sentence: what is hooked, what is not, and what
// a failed hook does. failsClosed is the single effective answer (see runHookFloorCheck); when the
// harness would block but the projection does not carry the setting, the outcome is the harness's
// default, which is to let the call continue.
func describeHookFloor(f harness.HookFloor, goos string, failsClosed bool) string {
	hooked, unhooked, hookedAll := f.Coverage()

	var parts []string
	switch {
	case hookedAll && len(unhooked) == 0:
		parts = append(parts, "hooked: every tool")
	case len(hooked) > 0 || hookedAll:
		parts = append(parts, "hooked: "+listTools(hooked, hookedAll, "every other tool"))
	default:
		parts = append(parts, "hooked: no tool")
	}
	if len(unhooked) > 0 || !hookedAll {
		parts = append(parts, "NOT hooked: "+listTools(unhooked, !hookedAll, "every other tool"))
	}

	onCrash, onTimeout := f.OnCrash, f.OnTimeout
	evidence := "documented, not measured"
	note := f.Note
	if f.EvidenceOn(goos) == harness.EvidenceMeasured {
		evidence, note = "measured", f.MeasuredNote
	}
	if f.FailsClosed() && !failsClosed {
		onCrash, onTimeout = harness.FailureContinues, harness.FailureContinues
		evidence, note = "documented, not measured", ""
	}
	if note != "" {
		evidence += ": " + note
	}
	if onCrash == onTimeout {
		parts = append(parts, fmt.Sprintf("a hook that crashes, cannot start or times out %s (%s)", outcomePhrase(onCrash), evidence))
	} else {
		parts = append(parts, fmt.Sprintf("a hook that crashes or cannot start %s, one that times out %s (%s)", outcomePhrase(onCrash), outcomePhrase(onTimeout), evidence))
	}
	return strings.Join(parts, "; ")
}

// describeShellFrontEnds says how the hook reads each hooked tool's command text on goos, from hookrt's dialect
// table (the same rows the hook uses): a PowerShell row gets the full rules only on the PowerShell it parses and
// `literal-only` outside it. It returns the sentence (with a leading "; ") and the rows for the details.
func describeShellFrontEnds(harnessName, goos string) (string, []map[string]string) {
	rows := hookrt.ShellDialects(harnessName, goos)
	if len(rows) == 0 {
		return "; command text is read as bash", nil
	}
	var parts []string
	var details []map[string]string
	for _, r := range rows {
		if r.Dialect != policy.DialectPowerShell {
			parts = append(parts, fmt.Sprintf("%s: read as bash (%s)", r.Tool, r.Evidence))
			details = append(details, map[string]string{"tool": r.Tool, "dialect": "bash", "coverage": "every rule", "evidence": r.Evidence})
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: read as PowerShell (%s): every rule on the commands opskit's PowerShell reader parses; `literal-only` for the rest, where only protected file and secret names are checked", r.Tool, r.Evidence))
		details = append(details, map[string]string{"tool": r.Tool, "dialect": string(r.Dialect), "coverage": "literal-only outside the subset", "evidence": r.Evidence})
	}
	return "; command text: " + strings.Join(parts, "; ") + "; any other tool's command text is read as bash", details
}

func listTools(named []string, other bool, otherLabel string) string {
	out := append([]string(nil), named...)
	if other {
		out = append(out, otherLabel)
	}
	return strings.Join(out, ", ")
}

func outcomePhrase(o harness.FailureOutcome) string {
	switch o {
	case harness.FailureBlocks:
		return "blocks the call"
	case harness.FailureContinues:
		return "lets the call continue"
	default:
		return "has an outcome that is not known"
	}
}

type floorSurfaceState int

const (
	floorProjected floorSurfaceState = iota
	floorNoSurface
	floorNotProjected
)

// findProjectedPreToolHook returns opskit's PreToolUse hook as written in the harness's primary hook
// surface, or says why there is none to inspect.
func findProjectedPreToolHook(a harness.HarnessAdapter, target harness.Target) (harness.ExtractedHook, floorSurfaceState) {
	hasRepoRoot := strings.TrimSpace(target.RepoRoot) != ""
	surfaces := primaryHookSurfaces(writableHookSurfaces(a.Surfaces(target).Hooks), hasRepoRoot)
	if len(surfaces) == 0 {
		return harness.ExtractedHook{}, floorNoSurface
	}
	for _, hs := range surfaces {
		raw, err := os.ReadFile(hs.Path)
		if err != nil {
			continue
		}
		hooks, err := harness.ExtractHookSurface(raw, hs)
		if err != nil {
			continue
		}
		for _, hk := range hooks {
			if canonicalHookEvent(hk.Event) == "PreToolUse" && harness.IsOpskitHookCommand(hk.Command) {
				return hk, floorProjected
			}
		}
	}
	return harness.ExtractedHook{}, floorNotProjected
}

// hooksDisabledInProfile reports whether profile.yaml turns hooks off explicitly (hooks.enabled: false).
// An absent profile or hooks block is not "disabled": those keep the existing wiring findings.
func hooksDisabledInProfile(target harness.Target) bool {
	path, err := resolveTargetPaths(target).ProfilePath()
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	prof, err := formats.LoadProfileYAML(raw)
	return err == nil && prof.Hooks != nil && prof.Hooks.Enabled != nil && !*prof.Hooks.Enabled
}

// hookExecutable returns the program a projected hook command runs (its first word).
func hookExecutable(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], `"'`)
}

// hookBinary is the answer to "does the program the projected hook names resolve". hooks.floor and
// hooks.wiring both use it, so they cannot disagree.
type hookBinary struct {
	exe  string
	path string
	err  error
}

func projectedHookBinary(hook harness.ExtractedHook, lookPath func(string) (string, error)) hookBinary {
	b := hookBinary{exe: hookExecutable(hook.Command)}
	b.path, b.err = resolveHookBinary(b.exe, lookPath)
	return b
}

func resolveHookBinary(exe string, lookPath func(string) (string, error)) (string, error) {
	if exe == "" {
		return "", fmt.Errorf("hook command names no program")
	}
	if filepath.IsAbs(exe) {
		info, err := os.Stat(exe)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			return "", fmt.Errorf("%s is a directory", exe)
		}
		return exe, nil
	}
	return lookPath(exe)
}
