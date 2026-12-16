package harness

import "strings"

// FailureOutcome is what a harness does with the tool call when opskit's PreToolUse hook fails.
type FailureOutcome string

const (
	// FailureBlocks: the tool call is blocked.
	FailureBlocks FailureOutcome = "blocks"
	// FailureContinues: the tool call goes ahead as if the hook had not run (the policy floor is off for it).
	FailureContinues FailureOutcome = "continues"
	// FailureUnknown: the harness's documentation does not say and nothing was measured.
	FailureUnknown FailureOutcome = "unknown"
)

// Evidence labels for a HookFloor's failure outcomes. Nothing is measured unless a run against the
// real harness on that operating system produced it.
const (
	EvidenceDocumented = "documented"
	EvidenceMeasured   = "measured"
)

// AnyOtherTool is the HookFloor tool name that stands for every tool not listed by name.
const AnyOtherTool = "*"

// ToolFloor says whether the harness runs opskit's PreToolUse hook for one tool.
type ToolFloor struct {
	Tool   string
	Hooked bool
}

// HookFloor is the single description of how a harness's policy floor is wired: which tools reach
// opskit's PreToolUse hook and what the harness does when that hook fails. Each hook-capable
// adapter declares one, builds its projected matcher from it, and `opskit doctor` reports it, so
// the projection and the report cannot drift apart.
type HookFloor struct {
	Tools []ToolFloor
	// OnCrash is the outcome when the hook cannot start (missing binary), crashes, or exits with an
	// unexpected code. OnTimeout is the outcome when the hook outlives the harness's timeout.
	OnCrash   FailureOutcome
	OnTimeout FailureOutcome
	// Note qualifies the documented outcomes in one sentence (where the documentation is thin).
	Note string
	// MeasuredOn lists the GOOS values on which OnCrash and OnTimeout were measured against the real
	// harness; MeasuredNote says what was run. Everywhere else they are documented, not measured.
	MeasuredOn   []string
	MeasuredNote string
	// FailClosedKey and FailClosedValue name the setting the projection writes on opskit's own
	// PreToolUse hook to make a failure block. Empty when the harness has no such setting.
	FailClosedKey   string
	FailClosedValue string
}

// HookFloorProvider is implemented by the adapters whose harness runs opskit's PreToolUse hook.
type HookFloorProvider interface {
	HookFloor() HookFloor
}

// EvidenceOn labels the failure outcomes for the operating system doctor runs on.
func (f HookFloor) EvidenceOn(goos string) string {
	for _, g := range f.MeasuredOn {
		if g == goos {
			return EvidenceMeasured
		}
	}
	return EvidenceDocumented
}

// Matcher is the PreToolUse matcher the projection writes: "*" when every tool is hooked, else the
// hooked tool names joined with "|".
func (f HookFloor) Matcher() string {
	var names []string
	for _, t := range f.Tools {
		if !t.Hooked {
			continue
		}
		if t.Tool == AnyOtherTool {
			return AnyOtherTool
		}
		names = append(names, t.Tool)
	}
	return strings.Join(names, "|")
}

// Coverage splits the table: the tools named as hooked, the tools named as not hooked, and whether
// every tool not named is hooked (the AnyOtherTool row, which every floor declares).
func (f HookFloor) Coverage() (hooked, unhooked []string, everyOtherHooked bool) {
	for _, t := range f.Tools {
		switch {
		case t.Tool == AnyOtherTool:
			everyOtherHooked = t.Hooked
		case t.Hooked:
			hooked = append(hooked, t.Tool)
		default:
			unhooked = append(unhooked, t.Tool)
		}
	}
	return hooked, unhooked, everyOtherHooked
}

// FailsClosed reports whether a failed hook blocks the call in every failure mode.
func (f HookFloor) FailsClosed() bool {
	return f.OnCrash == FailureBlocks && f.OnTimeout == FailureBlocks
}

// MarkFailClosed sets the fail-closed setting on one projected hook object. It is a no-op for a
// harness without one.
func (f HookFloor) MarkFailClosed(hook map[string]any) {
	if f.FailClosedKey != "" {
		hook[f.FailClosedKey] = f.FailClosedValue
	}
}
