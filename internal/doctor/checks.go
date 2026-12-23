package doctor

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// NewHarnessChecks builds one diagnostic check ("harness.<name>") per adapter reporting
// host detection status, honest Capabilities metadata, and computed MechanismState.
func NewHarnessChecks(adapters []harness.HarnessAdapter, target harness.Target) []Check {
	sorted := make([]harness.HarnessAdapter, 0, len(adapters))
	for _, a := range adapters {
		if a != nil {
			sorted = append(sorted, a)
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name() < sorted[j].Name()
	})

	checks := make([]Check, 0, len(sorted))
	for _, adapter := range sorted {
		a := adapter
		checkID := "harness." + a.Name()
		checks = append(checks, CheckFunc{
			CheckID: checkID,
			Fn: func(ctx context.Context) CheckResult {
				det := a.Detect(ctx, target)
				caps := a.Capabilities()
				readOnly := caps.ReadOnly
				if readOnly == "" {
					readOnly = harness.ReadOnlyProseOnly
				}

				details := map[string]any{
					"target":       a.Name(),
					"installed":    det.Installed,
					"binary_path":  det.BinaryPath,
					"config_path":  det.ConfigPath,
					"capabilities": caps,
					"rules":        caps.Rules,
					"skills":       caps.Skills,
					"agents":       caps.Agents,
					"mcp":          caps.MCP,
					"hooks":        caps.Hooks,
					"read_only":    string(readOnly),
				}
				if det.Reason != "" {
					details["reason"] = det.Reason
				}

				if !det.Installed {
					msg := "not installed"
					if det.Reason != "" {
						msg = fmt.Sprintf("not installed (%s)", det.Reason)
					}
					return CheckResult{
						ID:        checkID,
						Name:      fmt.Sprintf("Harness: %s", a.Name()),
						Status:    StatusPass,
						Mechanism: MechAbsent,
						Message:   msg,
						Details:   details,
					}
				}

				mech := MechArmed
				if det.ConfigPath != "" {
					if _, err := os.Stat(det.ConfigPath); err == nil {
						mech = MechLive
					}
				}
				msg := fmt.Sprintf("installed (rules=%t skills=%t agents=%t mcp=%t hooks=%t read_only=%s)",
					caps.Rules, caps.Skills, caps.Agents, caps.MCP, caps.Hooks, readOnly)
				return CheckResult{
					ID:        checkID,
					Name:      fmt.Sprintf("Harness: %s", a.Name()),
					Status:    StatusPass,
					Mechanism: mech,
					Message:   msg,
					Details:   details,
				}
			},
		})
	}
	return checks
}

// NewSyncDriftCheck builds the read-only sync drift check ("sync.drift") that plans
// a sync pass in check mode and reports whether disk state matches kit.lock and IR.
func NewSyncDriftCheck(engine syncer.Engine, opts syncer.Options) Check {
	return CheckFunc{
		CheckID: "sync.drift",
		Fn: func(ctx context.Context) CheckResult {
			if engine == nil {
				return CheckResult{
					ID:        "sync.drift",
					Name:      "Sync Drift",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   "sync engine is not configured",
				}
			}

			checkOpts := opts
			checkOpts.Check = true
			checkOpts.DryRun = true

			plan, err := engine.Plan(ctx, checkOpts)
			if err != nil {
				return CheckResult{
					ID:        "sync.drift",
					Name:      "Sync Drift",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("sync plan failed: %v", err),
				}
			}

			var creates, heals, prunes, unchanged int
			var refusedKeys []string
			for _, item := range plan.Items {
				switch item.Action {
				case syncer.ActionRefusePrivate:
					refusedKeys = append(refusedKeys, item.LockKey)
				case syncer.ActionCreate:
					creates++
				case syncer.ActionHeal:
					heals++
				case syncer.ActionPrune:
					prunes++
				case syncer.ActionSkipUnchanged:
					unchanged++
				}
			}

			details := map[string]any{
				"needs_apply": plan.NeedsApply,
				"protected":   plan.Protected,
				"create":      creates,
				"heal":        heals,
				"prune":       prunes,
				"unchanged":   unchanged,
				"total_items": len(plan.Items),
			}

			if len(refusedKeys) > 0 {
				details["refused"] = refusedKeys
				return CheckResult{
					ID:        "sync.drift",
					Name:      "Sync Drift",
					Status:    StatusFail,
					Mechanism: MechLive,
					Message: fmt.Sprintf("refused %d target(s): private text would go into a file git would publish in this public repository (%s); sync writes nothing there",
						len(refusedKeys), strings.Join(refusedKeys, ", ")),
					Hint:    syncer.RefusalFix(plan.Items),
					Details: details,
				}
			}

			if !plan.NeedsApply && plan.Protected == 0 {
				return CheckResult{
					ID:        "sync.drift",
					Name:      "Sync Drift",
					Status:    StatusPass,
					Mechanism: MechLive,
					Message:   fmt.Sprintf("in sync (%d tracked target(s), 0 pending, 0 protected)", len(plan.Items)),
					Details:   details,
				}
			}

			hint := "run `opskit sync` to apply pending updates"
			if plan.Protected > 0 && plan.NeedsApply {
				hint = "run `opskit sync` for safe updates, or `opskit sync --force` to overwrite protected local edits with backup"
			} else if plan.Protected > 0 {
				hint = "local edits differ from kit.lock; review or run `opskit sync --force` to overwrite with backup"
			}

			return CheckResult{
				ID:        "sync.drift",
				Name:      "Sync Drift",
				Status:    StatusWarn,
				Mechanism: MechArmed,
				Message:   fmt.Sprintf("drift detected (create=%d heal=%d prune=%d protected=%d)", creates, heals, prunes, plan.Protected),
				Hint:      hint,
				Details:   details,
			}
		},
	}
}
