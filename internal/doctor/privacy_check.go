package doctor

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// NewPrivateTermsCheck reports the honest state of the private-terms gate for a repository:
// absent (no list configured: only the universal scrubs run), present-inert (configured
// but unusable, or usable with no hooks to run it), or armed (list loads and the hooks
// are installed). It never prints a term, only a count.
func NewPrivateTermsCheck(repoRoot string, hasRepo bool, resolver paths.Resolver) Check {
	const id, name = "privacy.terms", "Private Terms Gate"
	return CheckFunc{
		CheckID: id,
		Fn: func(_ context.Context) CheckResult {
			res := func(st Status, m MechanismState, msg, hint string) CheckResult {
				return CheckResult{ID: id, Name: name, Status: st, Mechanism: m, Message: msg, Hint: hint}
			}
			if !hasRepo || strings.TrimSpace(repoRoot) == "" {
				return res(StatusPass, MechAbsent, "not inside a repository", "")
			}
			cfg, err := gitgate.LoadRepoConfig(repoRoot)
			if err != nil {
				return res(StatusFail, MechPresentInert, fmt.Sprintf("load .opskit.yaml: %v", err), "")
			}
			_, status, err := gitgate.ResolveTerms(resolver, repoRoot, cfg.PublicRepo)
			if err != nil {
				return res(StatusFail, MechPresentInert, fmt.Sprintf("private terms list is configured but unusable, so git-gate refuses: %v", err),
					"fix or unset private_terms_file in profile.yaml (or OPSKIT_DENYLIST_LITERALS)")
			}
			if !status.Configured() {
				if !cfg.PublicRepo {
					return res(StatusPass, MechAbsent, "not a public_repo repository; no private terms apply", "")
				}
				return res(StatusWarn, MechAbsent,
					"public_repo with no private terms list configured: only the universal scrubs run (files, commit metadata, messages, paths, ref names)",
					"set private_terms_file in profile.yaml to an absolute path outside every repository, one term per line")
			}
			out, _ := exec.Command("git", "-C", repoRoot, "config", "--get", "core.hooksPath").Output()
			if !gitgate.IsCanonicalHooksPath(repoRoot, strings.TrimSpace(string(out))) {
				return res(StatusWarn, MechPresentInert,
					fmt.Sprintf("%d private term(s) loaded from %s but git-gate hooks are not installed here, so only CI enforces them", status.Count, status.Source),
					"run `opskit git-gate install` to arm the local hooks")
			}
			return res(StatusPass, MechArmed,
				fmt.Sprintf("%d private term(s) from %s enforced at pre-commit, commit-msg and pre-push (whole-word match: list plurals and joined forms as their own lines)", status.Count, status.Source), "")
		},
	}
}
