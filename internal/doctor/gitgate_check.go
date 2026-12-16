package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// NewGitGateHooksCheck inspects whether an enrolled repository has core.hooksPath=.githooks
// and executable .githooks/{pre-commit,commit-msg,pre-push} shims installed.
func NewGitGateHooksCheck(repoRoot string, hasRepo bool) Check {
	dataDir, _ := paths.Default().DataDir()
	return NewGitGateHooksCheckWithOptions(repoRoot, hasRepo, dataDir)
}

// NewGitGateHooksCheckWithOptions inspects git-gate hook wiring and per-phase command trust
// using an explicit machine trust ledger directory.
func NewGitGateHooksCheckWithOptions(repoRoot string, hasRepo bool, dataDir string) Check {
	return CheckFunc{
		CheckID: "gitgate.hooks",
		Fn: func(_ context.Context) (r CheckResult) {
			// An unapproved git_gate: false leaves the gate on: the hooks below are checked as usual and the
			// result says the repository asks for more than is approved.
			gateOffNote := ""
			defer func() {
				if gateOffNote != "" {
					r.Message = appendNote(r.Message, gateOffNote)
					if r.Status == StatusPass {
						r.Status = StatusWarn
					}
				}
			}()
			if !hasRepo || strings.TrimSpace(repoRoot) == "" {
				return CheckResult{
					ID:        "gitgate.hooks",
					Name:      "Git-Gate Local Hooks",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not inside a repository",
				}
			}

			opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
			if err := paths.RejectSymlinks(repoRoot, opskitPath); err != nil {
				return CheckResult{
					ID:        "gitgate.hooks",
					Name:      "Git-Gate Local Hooks",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf(".opskit.yaml symlink rejected: %v", err),
				}
			}
			raw, err := os.ReadFile(opskitPath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusPass,
						Mechanism: MechAbsent,
						Message:   "repository not enrolled (.opskit.yaml absent)",
					}
				}
				return CheckResult{
					ID:        "gitgate.hooks",
					Name:      "Git-Gate Local Hooks",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   err.Error(),
				}
			}

			cfg, err := formats.LoadOpskitYAML(raw)
			if err != nil {
				return CheckResult{
					ID:        "gitgate.hooks",
					Name:      "Git-Gate Local Hooks",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("parse .opskit.yaml: %v", err),
				}
			}
			if cfg.Policy != nil && cfg.Policy.GitGate != nil && !*cfg.Policy.GitGate {
				pol, approval := gitgate.ApplyPolicyApproval(dataDir, repoRoot, *cfg.Policy)
				if pol.GitGate != nil && !*pol.GitGate {
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusPass,
						Mechanism: MechAbsent,
						Message:   "git_gate disabled by repository policy (approved on this machine)",
					}
				}
				gateOffNote = policy.WeakeningNote([]string{policy.WeakenGitGateOff}, approval.Root, approval.Err)
			}

			out, err := exec.Command("git", "-C", repoRoot, "config", "--get", "core.hooksPath").Output()
			hooksPath := strings.TrimSpace(string(out))
			if err != nil || !gitgate.IsCanonicalHooksPath(repoRoot, hooksPath) {
				return CheckResult{
					ID:        "gitgate.hooks",
					Name:      "Git-Gate Local Hooks",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   fmt.Sprintf("git core.hooksPath=%q (expected .githooks)", hooksPath),
					Hint:      "run `opskit git-gate install` to arm local git hooks",
				}
			}

			for _, h := range gitgate.ManagedHooks {
				p := filepath.Join(repoRoot, ".githooks", h)
				if err := paths.RejectSymlinks(repoRoot, p); err != nil {
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf(".githooks/%s symlink rejected: %v", h, err),
						Hint:      "replace symlinked hook with `opskit git-gate install --force`",
					}
				}
				info, err := os.Stat(p)
				if err != nil || info.IsDir() {
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf("missing .githooks/%s", h),
						Hint:      "run `opskit git-gate install` to restore git-gate shims",
					}
				}
				if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf(".githooks/%s is not executable", h),
						Hint:      "run `opskit git-gate install` to fix hook permissions",
					}
				}
				rawHook, readErr := os.ReadFile(p)
				if readErr != nil || !hookInvokesGitGate(rawHook, h) {
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf(".githooks/%s does not invoke `opskit git-gate %s`", h, h),
						Hint:      "run `opskit adopt --scope repo` to chain custom hooks into .opskit.yaml, then `opskit git-gate install`",
					}
				}
			}

			if cfg.Policy != nil && (len(cfg.Policy.PreCommitCommands) > 0 || len(cfg.Policy.PrePushCommands) > 0) {
				var parts []string
				var impact []string
				var verifyErr error
				if len(cfg.Policy.PreCommitCommands) > 0 {
					ok, _, err := gitgate.VerifyTrustedHookPhase(dataDir, repoRoot, gitgate.PhasePreCommit, cfg.Policy.PreCommitCommands, cfg.Policy.PrePushCommands)
					if err != nil {
						verifyErr = err
					} else if !ok {
						parts = append(parts, fmt.Sprintf("%d policy.pre_commit_command(s)", len(cfg.Policy.PreCommitCommands)))
						impact = append(impact, "commits")
					}
				}
				if verifyErr == nil && len(cfg.Policy.PrePushCommands) > 0 {
					ok, _, err := gitgate.VerifyTrustedHookPhase(dataDir, repoRoot, gitgate.PhasePrePush, cfg.Policy.PrePushCommands, cfg.Policy.PreCommitCommands)
					if err != nil {
						verifyErr = err
					} else if !ok {
						parts = append(parts, fmt.Sprintf("%d policy.pre_push_command(s)", len(cfg.Policy.PrePushCommands)))
						impact = append(impact, "pushes")
					}
				}
				if verifyErr != nil || len(parts) > 0 {
					msg := fmt.Sprintf("%s in .opskit.yaml are untrusted (%s will block)", strings.Join(parts, " and "), strings.Join(impact, "/"))
					if verifyErr != nil {
						msg = fmt.Sprintf("verify trusted hooks: %v", verifyErr)
					}
					return CheckResult{
						ID:        "gitgate.hooks",
						Name:      "Git-Gate Local Hooks",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   msg,
						Hint:      "inspect .opskit.yaml and run `opskit git-gate trust` from an interactive terminal",
					}
				}
			}

			return CheckResult{
				ID:        "gitgate.hooks",
				Name:      "Git-Gate Local Hooks",
				Status:    StatusPass,
				Mechanism: MechLive,
				Message:   "core.hooksPath=.githooks and pre-commit/commit-msg/pre-push shims active",
			}
		},
	}
}

func hookInvokesGitGate(raw []byte, hookName string) bool {
	needle := "git-gate " + hookName
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, needle) {
			return true
		}
	}
	return false
}
