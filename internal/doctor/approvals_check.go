package doctor

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/harness"
)

// NewApprovalsCheck builds the one "approvals" check: the honest state of phone approval on this machine (absent,
// present-inert with its reason, armed, live) and, per harness, whether it can take part at all. A harness with no
// policy hook, or where opskit's PreToolUse hook is not installed, has no floor, so nothing it runs is ever refused
// or offered: it is named absent for approvals, not left out.
func NewApprovalsCheck(adapters []harness.HarnessAdapter, target harness.Target, dataDir string) Check {
	return CheckFunc{CheckID: "approvals", Fn: func(ctx context.Context) CheckResult {
		return runApprovalsCheck(ctx, adapters, target, dataDir)
	}}
}

func runApprovalsCheck(ctx context.Context, adapters []harness.HarnessAdapter, target harness.Target, dataDir string) CheckResult {
	res := CheckResult{ID: "approvals", Name: "Phone Approval"}
	t, err := approvals.LoadTrust(dataDir)
	state, why := approvals.StateOf(t, err)
	var noHook, notInstalled []string
	perHarness := map[string]string{}
	for _, a := range adapters {
		perHarness[a.Name()] = string(approvals.StateAbsent)
		if _, ok := a.(harness.HookFloorProvider); !ok {
			noHook = append(noHook, a.Name())
			continue
		}
		if !a.Detect(ctx, target).Installed {
			continue
		}
		if _, st := findProjectedPreToolHook(a, target); st != floorProjected {
			notInstalled = append(notInstalled, a.Name())
			continue
		}
		perHarness[a.Name()] = string(state)
	}
	sort.Strings(noHook)
	sort.Strings(notInstalled)
	res.Mechanism = MechanismState(state)
	res.Status = StatusPass
	res.Details = map[string]any{
		"state":      string(state),
		"trust_file": approvals.TrustPath(dataDir),
		"harnesses":  perHarness,
	}
	if why != "" {
		res.Details["reason"] = why
	}
	msg := "phone approval is " + string(state)
	if state == approvals.StateAbsent {
		msg += ": not set up on this machine (nothing can be approved by phone)"
	} else if why != "" {
		msg += ": " + why
	}
	if len(notInstalled) > 0 {
		msg += fmt.Sprintf("; absent for %s (opskit's PreToolUse hook is not installed)", strings.Join(notInstalled, ", "))
	}
	if len(noHook) > 0 {
		msg += fmt.Sprintf("; absent for %s (no policy hook)", strings.Join(noHook, ", "))
	}
	res.Message = msg
	if err != nil {
		res.Status = StatusWarn
		res.Hint = "fix or remove " + approvals.TrustPath(dataDir) + "; while it cannot be read, nothing is offered for phone approval"
	}
	return res
}
