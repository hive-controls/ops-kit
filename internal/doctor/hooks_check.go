package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

var canonicalLifecycleEvents = []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"}

// HarnessHookCapability describes native hook support and event coverage for one harness adapter.
type HarnessHookCapability struct {
	Harness        string   `json:"harness"`
	HooksSupported bool     `json:"hooks_supported"`
	Installed      bool     `json:"installed"`
	RepoOnly       bool     `json:"repo_only,omitempty"`
	Events         []string `json:"events,omitempty"`
	MissingEvents  []string `json:"missing_events,omitempty"`
}

// HookCapabilitiesSummary aggregates honest per-harness hook support, partial event
// gaps, installed harnesses lacking native hook sync, and repo lifecycle_hooks status.
type HookCapabilitiesSummary struct {
	Capabilities            []HarnessHookCapability `json:"capabilities,omitempty"`
	SupportedHarnesses      []string                `json:"supported_harnesses,omitempty"`
	UnsupportedHarnesses    []string                `json:"unsupported_harnesses,omitempty"`
	InstalledWithoutHooks   []string                `json:"installed_without_hooks,omitempty"`
	PartialEventNotes       []string                `json:"partial_event_notes,omitempty"`
	LifecycleHooksCount     int                     `json:"lifecycle_hooks_count,omitempty"`
	LifecycleHooksEvents    []string                `json:"lifecycle_hooks_events,omitempty"`
	LifecycleHooksTrusted   bool                    `json:"lifecycle_hooks_trusted,omitempty"`
	LifecycleHooksUntrusted bool                    `json:"lifecycle_hooks_untrusted,omitempty"`
	LifecycleHooksDigest    string                  `json:"lifecycle_hooks_digest,omitempty"`
	LifecycleHooksLoadErr   error                   `json:"-"`
	LifecycleHooksTrustErr  error                   `json:"-"`
}

// HasNotes reports whether s carries actionable capability warnings or untrusted lifecycle_hooks notices.
func (s HookCapabilitiesSummary) HasNotes() bool {
	return len(s.PartialEventNotes) > 0 ||
		len(s.InstalledWithoutHooks) > 0 ||
		s.LifecycleHooksUntrusted ||
		s.LifecycleHooksTrustErr != nil ||
		s.LifecycleHooksLoadErr != nil
}

// FormatSummaryLines renders concise 1-2 line human-readable hook capability notes for CLI output.
func (s HookCapabilitiesSummary) FormatSummaryLines() []string {
	var parts []string
	if len(s.SupportedHarnesses) > 0 {
		parts = append(parts, "supported="+strings.Join(s.SupportedHarnesses, ","))
	} else {
		parts = append(parts, "supported=none")
	}
	if len(s.PartialEventNotes) > 0 {
		parts = append(parts, strings.Join(s.PartialEventNotes, ", "))
	}
	if len(s.InstalledWithoutHooks) > 0 {
		parts = append(parts, "no native hook sync: "+strings.Join(s.InstalledWithoutHooks, ", "))
	}
	lines := []string{"hooks capability: " + strings.Join(parts, "; ")}
	if s.LifecycleHooksLoadErr != nil {
		lines = append(lines, fmt.Sprintf("hooks lifecycle: failed to load repo lifecycle_hooks (%v)", s.LifecycleHooksLoadErr))
	} else if s.LifecycleHooksCount > 0 {
		if s.LifecycleHooksTrustErr != nil {
			lines = append(lines, fmt.Sprintf("hooks lifecycle: %d repo lifecycle_hooks trust error (%v)", s.LifecycleHooksCount, s.LifecycleHooksTrustErr))
		} else if s.LifecycleHooksUntrusted {
			lines = append(lines, fmt.Sprintf("hooks lifecycle: %d repo lifecycle_hooks untrusted (run `opskit hook trust`)", s.LifecycleHooksCount))
		} else {
			lines = append(lines, fmt.Sprintf("hooks lifecycle: %d trusted repo lifecycle hook(s)", s.LifecycleHooksCount))
		}
	}
	return lines
}

// SummarizeHookCapabilities inspects adapters against target and resolver, reporting native
// hook support based on Capabilities().Hooks, missing canonical events, harnesses lacking
// native hook sync, and repo lifecycle_hooks trust status.
func SummarizeHookCapabilities(adapters []harness.HarnessAdapter, target harness.Target, resolver paths.Resolver) HookCapabilitiesSummary {
	return summarizeHookCapabilitiesWithContext(context.Background(), adapters, target, resolver)
}

func summarizeHookCapabilitiesWithContext(ctx context.Context, adapters []harness.HarnessAdapter, target harness.Target, resolver paths.Resolver) HookCapabilitiesSummary {
	if ctx == nil {
		ctx = context.Background()
	}
	res := resolver
	if res.GOOS == "" && res.HomeDir == nil && res.LookupEnv == nil {
		res = resolveTargetPaths(target)
	}
	if target.Paths.GOOS == "" && target.Paths.HomeDir == nil && target.Paths.LookupEnv == nil {
		target.Paths = res
	}

	var summary HookCapabilitiesSummary
	summary.Capabilities = make([]HarnessHookCapability, 0, len(adapters))

	for _, ad := range adapters {
		name := ad.Name()
		caps := ad.Capabilities()
		det := ad.Detect(ctx, target)

		if !caps.Hooks {
			summary.UnsupportedHarnesses = append(summary.UnsupportedHarnesses, name)
			if det.Installed {
				summary.InstalledWithoutHooks = append(summary.InstalledWithoutHooks, name)
			}
			summary.Capabilities = append(summary.Capabilities, HarnessHookCapability{
				Harness:        name,
				HooksSupported: false,
				Installed:      det.Installed,
			})
			continue
		}

		summary.SupportedHarnesses = append(summary.SupportedHarnesses, name)
		surfaces := ad.Surfaces(target)
		hookSurfaces := writableHookSurfaces(surfaces.Hooks)
		if len(hookSurfaces) == 0 && strings.TrimSpace(target.RepoRoot) == "" {
			probeTarget := target
			probeTarget.RepoRoot = filepath.Join(os.TempDir(), "opskit-capability-probe")
			hookSurfaces = writableHookSurfaces(ad.Surfaces(probeTarget).Hooks)
		}
		repoOnly := len(hookSurfaces) > 0 && !hasMachineHookSurface(hookSurfaces)
		declaredEvents, missingEvents := summarizeHookSurfaceEvents(hookSurfaces)

		summary.Capabilities = append(summary.Capabilities, HarnessHookCapability{
			Harness:        name,
			HooksSupported: true,
			Installed:      det.Installed,
			RepoOnly:       repoOnly,
			Events:         declaredEvents,
			MissingEvents:  missingEvents,
		})
		if det.Installed && len(missingEvents) > 0 {
			summary.PartialEventNotes = append(summary.PartialEventNotes, fmt.Sprintf("%s lacks %s", name, strings.Join(missingEvents, "/")))
		}
	}

	sort.Slice(summary.Capabilities, func(i, j int) bool {
		return summary.Capabilities[i].Harness < summary.Capabilities[j].Harness
	})
	sort.Strings(summary.SupportedHarnesses)
	sort.Strings(summary.UnsupportedHarnesses)
	sort.Strings(summary.InstalledWithoutHooks)
	sort.Strings(summary.PartialEventNotes)

	if strings.TrimSpace(target.RepoRoot) != "" {
		lcCfg, lcLoadErr := hookrt.LoadEffectiveLifecycleHooks(ctx, res, target.RepoRoot)
		if lcLoadErr != nil {
			summary.LifecycleHooksLoadErr = lcLoadErr
		} else if hookrt.HasLifecycleHooks(lcCfg) {
			summary.LifecycleHooksCount = hookrt.CountLifecycleHooks(lcCfg)
			summary.LifecycleHooksEvents = activeLifecycleEventNames(lcCfg)
			dataDir, dErr := res.DataDir()
			if dErr != nil {
				summary.LifecycleHooksTrustErr = dErr
			} else {
				trusted, digest, terr := hookrt.VerifyTrustedLifecycleHooks(dataDir, target.RepoRoot, lcCfg)
				summary.LifecycleHooksDigest = digest
				summary.LifecycleHooksTrustErr = terr
				if terr == nil {
					summary.LifecycleHooksTrusted = trusted
					summary.LifecycleHooksUntrusted = !trusted
				}
			}
		}
	}

	return summary
}

// NewHooksWiringCheck verifies whether installed verified hook harnesses
// have active opskit hook registrations on disk using each adapter's declared Surfaces
// (and that the program the projected hook names resolves, as hooks.floor.<harness> reports),
// reports honest per-harness lifecycle hook capabilities, and checks whether active
// repository lifecycle_hooks are trusted in the machine-local trust ledger.
func NewHooksWiringCheck(adapters []harness.HarnessAdapter, target harness.Target, lookPath func(string) (string, error)) Check {
	inner := newHooksWiringCheck(adapters, target, lookPath)
	return CheckFunc{
		CheckID: inner.ID(),
		Fn: func(ctx context.Context) CheckResult {
			r := annotatePolicyDisabledRules(inner.Run(ctx), target.RepoRoot)
			if dataDir, err := resolveTargetPaths(target).DataDir(); err == nil {
				r = annotatePolicyWeakenings(r, dataDir, target.RepoRoot)
			}
			return r
		},
	}
}

func newHooksWiringCheck(adapters []harness.HarnessAdapter, target harness.Target, lookPath func(string) (string, error)) Check {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	return CheckFunc{
		CheckID: "hooks.wiring",
		Fn: func(ctx context.Context) CheckResult {
			if hooksDisabledInProfile(target) {
				return hooksDisabledWiring(ctx, adapters, target)
			}
			res := resolveTargetPaths(target)
			summary := summarizeHookCapabilitiesWithContext(ctx, adapters, target, res)

			var installed []string
			var missing []string
			hasRepoRoot := strings.TrimSpace(target.RepoRoot) != ""

			for _, ad := range adapters {
				if !ad.Capabilities().Hooks {
					continue
				}
				det := ad.Detect(ctx, target)
				if !det.Installed {
					continue
				}
				surfaces := ad.Surfaces(target)
				hookSurfaces := writableHookSurfaces(surfaces.Hooks)
				if len(hookSurfaces) == 0 {
					continue
				}
				// Repo-only hook adapters (e.g. antigravity) cannot be wired when outside a repo.
				if !hasRepoRoot && !hasMachineHookSurface(hookSurfaces) {
					continue
				}
				name := ad.Name()
				installed = append(installed, name)

				for _, hs := range primaryHookSurfaces(hookSurfaces, hasRepoRoot) {
					if !surfaceHasOpskitHook(hs) {
						missing = append(missing, fmt.Sprintf("%s (%s)", name, hs.LockKey))
					}
				}
			}

			sort.Strings(installed)
			sort.Strings(missing)

			// A hook that is wired but names a program the harness cannot start is not "live".
			var unresolved []string
			unresolvedExe := ""
			for _, ad := range adapters {
				if _, ok := ad.(harness.HookFloorProvider); !ok || !ad.Detect(ctx, target).Installed {
					continue
				}
				if hook, st := findProjectedPreToolHook(ad, target); st == floorProjected {
					if b := projectedHookBinary(hook, lookPath); b.err != nil {
						unresolved = append(unresolved, ad.Name())
						unresolvedExe = b.exe
					}
				}
			}
			sort.Strings(unresolved)

			capSummaries := make([]map[string]any, 0, len(summary.Capabilities))
			for _, capInfo := range summary.Capabilities {
				entry := map[string]any{
					"harness":         capInfo.Harness,
					"hooks_supported": capInfo.HooksSupported,
					"installed":       capInfo.Installed,
				}
				if capInfo.RepoOnly {
					entry["repo_only"] = true
				}
				if capInfo.HooksSupported {
					entry["events"] = capInfo.Events
					if len(capInfo.MissingEvents) > 0 {
						entry["missing_events"] = capInfo.MissingEvents
					}
				}
				capSummaries = append(capSummaries, entry)
			}

			details := map[string]any{
				"capabilities": capSummaries,
			}
			if len(missing) > 0 {
				details["missing_hooks"] = missing
			}
			if len(summary.UnsupportedHarnesses) > 0 {
				details["unsupported_harnesses"] = summary.UnsupportedHarnesses
			}
			if len(summary.InstalledWithoutHooks) > 0 {
				details["installed_without_hooks"] = summary.InstalledWithoutHooks
			}
			if len(summary.PartialEventNotes) > 0 {
				details["partial_event_support"] = summary.PartialEventNotes
			}
			if summary.LifecycleHooksCount > 0 {
				details["lifecycle_hooks_count"] = summary.LifecycleHooksCount
				details["lifecycle_hooks_events"] = summary.LifecycleHooksEvents
				details["lifecycle_hooks_trusted"] = summary.LifecycleHooksTrusted
				if summary.LifecycleHooksDigest != "" {
					details["lifecycle_hooks_digest"] = summary.LifecycleHooksDigest
				}
			}

			capNotes := formatCapabilityNotes(summary.PartialEventNotes, summary.InstalledWithoutHooks)

			if len(missing) > 0 {
				msg := fmt.Sprintf("installed harness(es) missing opskit hooks: %s", strings.Join(missing, ", "))
				hint := "run `opskit sync` to install verified harness guardrails"
				if summary.LifecycleHooksUntrusted || summary.LifecycleHooksTrustErr != nil {
					msg += fmt.Sprintf("; %d repo lifecycle_hooks untrusted", summary.LifecycleHooksCount)
					hint += "; run `opskit hook trust` from an interactive terminal"
				}
				if capNotes != "" {
					msg += "; " + capNotes
				}
				return CheckResult{
					ID:        "hooks.wiring",
					Name:      "Verified Harness Hooks",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   msg,
					Hint:      hint,
					Details:   details,
				}
			}

			if len(unresolved) > 0 {
				details["unresolved_binary"] = unresolved
				return CheckResult{
					ID:        "hooks.wiring",
					Name:      "Verified Harness Hooks",
					Status:    StatusWarn,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("opskit hooks are wired but `%s` does not resolve on this PATH, so they cannot run: %s (see hooks.floor.<harness>)", unresolvedExe, strings.Join(unresolved, ", ")),
					Hint:      fmt.Sprintf("put the directory holding %s on the PATH the harness starts with", unresolvedExe),
					Details:   details,
				}
			}

			if summary.LifecycleHooksLoadErr != nil {
				return CheckResult{
					ID:        "hooks.wiring",
					Name:      "Verified Harness Hooks",
					Status:    StatusWarn,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("failed to load repo lifecycle_hooks: %v", summary.LifecycleHooksLoadErr),
					Hint:      "fix .opskit.yaml / overlay repo.yaml lifecycle_hooks and run `opskit hook trust`",
					Details:   details,
				}
			}

			if summary.LifecycleHooksTrustErr != nil {
				return CheckResult{
					ID:        "hooks.wiring",
					Name:      "Verified Harness Hooks",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   fmt.Sprintf("repo lifecycle_hooks trust verification failed (%d hook(s)): %v", summary.LifecycleHooksCount, summary.LifecycleHooksTrustErr),
					Hint:      "inspect .opskit.yaml / overlay repo.yaml and run `opskit hook trust` from an interactive terminal",
					Details:   details,
				}
			}

			if summary.LifecycleHooksUntrusted {
				msg := fmt.Sprintf("%d repo lifecycle_hooks entry(s) untrusted (hooks will not execute)", summary.LifecycleHooksCount)
				if capNotes != "" {
					msg += "; " + capNotes
				}
				return CheckResult{
					ID:        "hooks.wiring",
					Name:      "Verified Harness Hooks",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   msg,
					Hint:      "inspect .opskit.yaml / overlay repo.yaml and run `opskit hook trust` from an interactive terminal",
					Details:   details,
				}
			}

			if len(installed) == 0 {
				msg := "no verified hook harnesses installed"
				if len(summary.InstalledWithoutHooks) > 0 {
					msg += fmt.Sprintf("; no native hook sync: %s", strings.Join(summary.InstalledWithoutHooks, ", "))
				}
				return CheckResult{
					ID:        "hooks.wiring",
					Name:      "Verified Harness Hooks",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   msg,
					Details:   details,
				}
			}

			msg := fmt.Sprintf("opskit hooks wired for: %s", strings.Join(installed, ", "))
			if summary.LifecycleHooksCount > 0 {
				msg += fmt.Sprintf(" (%d trusted repo lifecycle hook(s))", summary.LifecycleHooksCount)
			}
			if capNotes != "" {
				msg += "; " + capNotes
			}
			return CheckResult{
				ID:        "hooks.wiring",
				Name:      "Verified Harness Hooks",
				Status:    StatusPass,
				Mechanism: MechLive,
				Message:   msg,
				Details:   details,
			}
		},
	}
}

// hooksDisabledWiring is hooks.wiring when profile.yaml has hooks.enabled: false: nothing is "missing",
// and any opskit hook still installed (a hand-edited entry sync leaves alone) is reported as such.
func hooksDisabledWiring(ctx context.Context, adapters []harness.HarnessAdapter, target harness.Target) CheckResult {
	hasRepoRoot := strings.TrimSpace(target.RepoRoot) != ""
	var left []string
	for _, ad := range adapters {
		if !ad.Capabilities().Hooks || !ad.Detect(ctx, target).Installed {
			continue
		}
		for _, hs := range primaryHookSurfaces(writableHookSurfaces(ad.Surfaces(target).Hooks), hasRepoRoot) {
			if surfaceHasOpskitHook(hs) {
				left = append(left, fmt.Sprintf("%s (%s)", ad.Name(), hs.LockKey))
			}
		}
	}
	sort.Strings(left)
	res := CheckResult{ID: "hooks.wiring", Name: "Verified Harness Hooks", Details: map[string]any{"hooks_disabled_in_profile": true}}
	if len(left) > 0 {
		res.Details["still_installed"] = left
		res.Status, res.Mechanism = StatusWarn, MechArmed
		res.Message = "hooks.enabled is false in profile.yaml but opskit hooks are still installed: " + strings.Join(left, ", ")
		res.Hint = "run `opskit sync` (`opskit sync --force` replaces a hand-edited entry, keeping a 0600 backup), or set hooks.enabled back to true"
		return res
	}
	res.Status, res.Mechanism = StatusPass, MechAbsent
	res.Message = "opskit hooks are disabled in profile.yaml (hooks.enabled: false); none are installed"
	return res
}

func resolveTargetPaths(target harness.Target) paths.Resolver {
	res := target.Paths
	if res.GOOS == "" && res.HomeDir == nil && res.LookupEnv == nil {
		res = paths.Default()
	}
	if strings.TrimSpace(target.HomeDir) != "" && target.Paths.HomeDir == nil {
		home := target.HomeDir
		res.HomeDir = func() (string, error) { return home, nil }
	}
	return res
}

func summarizeHookSurfaceEvents(hooks []harness.HookSurface) (declared []string, missingCanonical []string) {
	seenDeclared := make(map[string]bool)
	supportedCanonical := make(map[string]bool)
	for _, hs := range hooks {
		for _, ev := range hs.Events {
			trimmed := strings.TrimSpace(ev)
			if trimmed == "" {
				continue
			}
			if !seenDeclared[trimmed] {
				seenDeclared[trimmed] = true
				declared = append(declared, trimmed)
			}
			if canon := canonicalHookEvent(trimmed); canon != "" {
				supportedCanonical[canon] = true
			}
		}
	}
	sort.Strings(declared)
	for _, canon := range canonicalLifecycleEvents {
		if !supportedCanonical[canon] {
			missingCanonical = append(missingCanonical, canon)
		}
	}
	return declared, missingCanonical
}

func canonicalHookEvent(ev string) string {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "sessionstart", "session_start":
		return "SessionStart"
	case "pretooluse", "beforetool", "pre_tool_use", "before_tool":
		return "PreToolUse"
	case "posttooluse", "aftertool", "post_tool_use", "after_tool":
		return "PostToolUse"
	case "stop":
		return "Stop"
	default:
		return ""
	}
}

func activeLifecycleEventNames(cfg *formats.LifecycleHooksConfig) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	if len(cfg.SessionStart) > 0 {
		out = append(out, "SessionStart")
	}
	if len(cfg.PreToolUse) > 0 {
		out = append(out, "PreToolUse")
	}
	if len(cfg.PostToolUse) > 0 {
		out = append(out, "PostToolUse")
	}
	if len(cfg.Stop) > 0 {
		out = append(out, "Stop")
	}
	return out
}

func formatCapabilityNotes(partialEventNotes, installedUnsupported []string) string {
	var parts []string
	if len(partialEventNotes) > 0 {
		parts = append(parts, strings.Join(partialEventNotes, ", "))
	}
	if len(installedUnsupported) > 0 {
		parts = append(parts, "no native hook sync: "+strings.Join(installedUnsupported, ", "))
	}
	return strings.Join(parts, "; ")
}

func writableHookSurfaces(hooks []harness.HookSurface) []harness.HookSurface {
	if len(hooks) == 0 {
		return nil
	}
	out := make([]harness.HookSurface, 0, len(hooks))
	for _, hs := range hooks {
		if hs.InspectOnly {
			continue
		}
		out = append(out, hs)
	}
	return out
}

func hasMachineHookSurface(hooks []harness.HookSurface) bool {
	for _, hs := range hooks {
		if hs.Scope == harness.ScopeMachine {
			return true
		}
	}
	return false
}

// primaryHookSurfaces returns the hook surfaces whose wiring is verified: machine hooks
// (claude/gemini) and repo-only hook adapters (antigravity). Repo-scoped Claude/Gemini settings
// are optional, and a repo surface cannot be inspected without a repository.
func primaryHookSurfaces(hooks []harness.HookSurface, hasRepoRoot bool) []harness.HookSurface {
	hasMachine := hasMachineHookSurface(hooks)
	var out []harness.HookSurface
	for _, hs := range hooks {
		if hs.Scope == harness.ScopeRepo && (hasMachine || !hasRepoRoot) {
			continue
		}
		if strings.TrimSpace(hs.Path) == "" {
			continue
		}
		out = append(out, hs)
	}
	return out
}

func surfaceHasOpskitHook(hs harness.HookSurface) bool {
	raw, err := os.ReadFile(hs.Path)
	if err != nil {
		return false
	}
	hooks, err := harness.ExtractHookSurface(raw, hs)
	if err != nil {
		return false
	}
	for _, hk := range hooks {
		if harness.IsOpskitHookCommand(hk.Command) {
			return true
		}
	}
	return false
}

// annotatePolicyDisabledRules tells the user when the repo's policy.disabled_rules does not do what it says,
// using the same loader the hook runtime uses to build repo policy. Entries naming a permanent rule
// (secret-file-access, override-tamper) or a rule repo config cannot disable (git-gate) warn; entries naming
// no policy rule are only noted, because the same list also names content rules consumed by `opskit sync`.
//
// The hook policy engine reads only the repo's .opskit.yaml (a broken profile.yaml does not switch it off), so
// "stays enforced" is claimed only where the hook mechanism is live: wired and verified, with no harness
// missing its hooks. Every other state says what is actually true.
func annotatePolicyDisabledRules(r CheckResult, repoRoot string) CheckResult {
	if strings.TrimSpace(repoRoot) == "" {
		return r
	}
	cfg, present, err := hookrt.LoadRepoOpskitConfig(repoRoot)
	if err != nil {
		r = withDetails(r)
		r.Details["policy_disabled_rules_audit_error"] = err.Error()
		if r.Status == StatusPass {
			r.Status = StatusWarn
		}
		r.Message = appendNote(r.Message, fmt.Sprintf("policy.disabled_rules audit skipped: repo config could not be read (%v)", err))
		if r.Hint == "" {
			r.Hint = "fix .opskit.yaml so opskit doctor can audit policy.disabled_rules"
		}
		return r
	}
	if !present || cfg.Policy == nil {
		return r
	}
	audit := policy.AuditDisabledRules(cfg.Policy.DisabledRules)
	if len(audit.Permanent) == 0 && len(audit.NotDisableable) == 0 && len(audit.Unrecognized) == 0 {
		return r
	}

	r = withDetails(r)
	var notes []string
	if len(audit.Permanent) > 0 {
		r.Details["policy_disabled_rules_permanent"] = audit.Permanent
		notes = append(notes, fmt.Sprintf("policy.disabled_rules lists permanent rule(s) %s: ignored; %s", strings.Join(audit.Permanent, ", "), enforcementClause(r)))
		if r.Hint == "" {
			r.Hint = "remove the permanent rule(s) from policy.disabled_rules in .opskit.yaml; repo config cannot disable them"
		}
	}
	if len(audit.NotDisableable) > 0 {
		r.Details["policy_disabled_rules_not_disableable"] = audit.NotDisableable
		notes = append(notes, fmt.Sprintf("policy.disabled_rules lists rule(s) %s that repo config cannot disable (a human can still override them once): ignored", strings.Join(audit.NotDisableable, ", ")))
		if r.Hint == "" {
			r.Hint = "remove the entry from policy.disabled_rules in .opskit.yaml; it has no effect"
		}
	}
	if len(audit.Permanent) > 0 || len(audit.NotDisableable) > 0 {
		if r.Status == StatusPass {
			r.Status = StatusWarn
		}
	}
	if len(audit.Unrecognized) > 0 {
		r.Details["policy_disabled_rules_unrecognized"] = audit.Unrecognized
		notes = append(notes, fmt.Sprintf("policy.disabled_rules entries that are not policy rule IDs (content-rule names for sync, or typos): %s", strings.Join(audit.Unrecognized, ", ")))
	}
	r.Message = appendNote(r.Message, strings.Join(notes, "; "))
	return r
}

// annotatePolicyWeakenings reports the settings of the repo's .opskit.yaml that switch part of the floor off
// (policy.Weakenings): which a human approved on this machine and take effect, and which are ignored, with the
// command a human runs at a terminal to approve them. The hook and git-gate apply exactly this split.
func annotatePolicyWeakenings(r CheckResult, dataDir, repoRoot string) CheckResult {
	if strings.TrimSpace(repoRoot) == "" {
		return r
	}
	cfg, present, err := hookrt.LoadRepoOpskitConfig(repoRoot)
	if err != nil || !present || cfg.Policy == nil {
		return r
	}
	_, a := gitgate.ApplyPolicyApproval(dataDir, repoRoot, *cfg.Policy)
	if len(a.Requested) == 0 {
		return r
	}
	r = withDetails(r)
	r.Details["policy_weakenings_requested"] = a.Requested
	r.Details["policy_weakenings_approved"] = a.Approved
	r.Details["policy_weakenings_unapproved"] = a.Unapproved
	var notes []string
	if len(a.Approved) > 0 {
		notes = append(notes, fmt.Sprintf("approved on this machine and in effect, switching part of the policy floor off: %s", strings.Join(a.Approved, ", ")))
	}
	if len(a.Unapproved) > 0 {
		why := "not approved on this machine"
		if a.Err != nil {
			r.Details["policy_weakenings_error"] = a.Err.Error()
			why = fmt.Sprintf("not honoured because the approvals could not be read (%v; fix or remove that file first: approving again fails while it cannot be read)", a.Err)
		}
		notes = append(notes, fmt.Sprintf(".opskit.yaml asks for %s, %s, so the floor still applies them", strings.Join(a.Unapproved, ", "), why))
		if r.Status == StatusPass {
			r.Status = StatusWarn
		}
		if r.Hint == "" {
			r.Hint = "read .opskit.yaml; to approve its settings, a human runs from an interactive terminal: " + policy.ApprovalInstruction(a.Root)
		}
	}
	r.Message = appendNote(r.Message, strings.Join(notes, "; "))
	return r
}

// enforcementClause states, for the check's mechanism state, whether the permanent rules are actually enforced.
func enforcementClause(r CheckResult) string {
	missing, _ := r.Details["missing_hooks"].([]string)
	switch {
	case r.Mechanism == MechLive && len(missing) == 0:
		return "they stay enforced"
	case r.Mechanism == MechArmed && len(missing) > 0:
		return fmt.Sprintf("enforced only where opskit hooks are wired; missing: %s", strings.Join(missing, ", "))
	case r.Mechanism == MechArmed:
		return "enforced only where opskit hooks are wired (see the findings above)"
	case r.Mechanism == MechPresentInert:
		return "this check could not verify hook wiring (see above); the hook policy reads only .opskit.yaml, so that failure does not by itself disable it"
	default:
		return fmt.Sprintf("opskit hooks are not active here (mechanism %s), so nothing is enforced until hooks are wired", r.Mechanism)
	}
}

func withDetails(r CheckResult) CheckResult {
	details := make(map[string]any, len(r.Details)+3)
	for k, v := range r.Details {
		details[k] = v
	}
	r.Details = details
	return r
}

func appendNote(msg, note string) string {
	if msg == "" {
		return note
	}
	return msg + "; " + note
}
