package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/doclint"
	"github.com/hive-controls/ops-kit/internal/formats"
)

// NewDocsLintCheck builds the optional "docs.lint" doctor check. It stays
// pass [absent] unless the repository opts in via .opskit.yaml's docs: block.
func NewDocsLintCheck(repoRoot string, hasRepo bool) Check {
	return CheckFunc{
		CheckID: "docs.lint",
		Fn: func(_ context.Context) CheckResult {
			if !hasRepo || strings.TrimSpace(repoRoot) == "" {
				return CheckResult{
					ID:        "docs.lint",
					Name:      "Repository Docs Lint & Index",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not inside a repository",
				}
			}

			opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
			raw, err := os.ReadFile(opskitPath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return CheckResult{
						ID:        "docs.lint",
						Name:      "Repository Docs Lint & Index",
						Status:    StatusPass,
						Mechanism: MechAbsent,
						Message:   "repository not enrolled (.opskit.yaml absent)",
					}
				}
				return CheckResult{
					ID:        "docs.lint",
					Name:      "Repository Docs Lint & Index",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   err.Error(),
				}
			}

			cfg, err := formats.LoadOpskitYAML(raw)
			if err != nil {
				return CheckResult{
					ID:        "docs.lint",
					Name:      "Repository Docs Lint & Index",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("parse .opskit.yaml: %v", err),
				}
			}
			if cfg.Docs == nil {
				return CheckResult{
					ID:        "docs.lint",
					Name:      "Repository Docs Lint & Index",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "docs.lint disabled (no docs block in .opskit.yaml)",
				}
			}

			wantLint := cfg.Docs.WikiLint == nil || *cfg.Docs.WikiLint
			wantLLMs := cfg.Docs.LLMsTxt != nil && *cfg.Docs.LLMsTxt
			if !wantLint && !wantLLMs {
				return CheckResult{
					ID:        "docs.lint",
					Name:      "Repository Docs Lint & Index",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "docs.lint disabled by .opskit.yaml",
				}
			}

			var scanned, canonical, deadCount int
			if wantLint {
				rep, lerr := doclint.Lint(repoRoot, doclint.LintOptions{
					Roots:        cfg.Docs.Roots,
					BaselineFile: cfg.Docs.BaselineFile,
				})
				if lerr != nil {
					return CheckResult{
						ID:        "docs.lint",
						Name:      "Repository Docs Lint & Index",
						Status:    StatusFail,
						Mechanism: MechPresentInert,
						Message:   lerr.Error(),
					}
				}
				scanned = rep.ScannedFiles
				canonical = rep.CanonicalDocs
				deadCount = len(rep.DeadLinks)
				if !rep.Passed {
					return CheckResult{
						ID:        "docs.lint",
						Name:      "Repository Docs Lint & Index",
						Status:    StatusFail,
						Mechanism: MechArmed,
						Message: fmt.Sprintf("docs lint failed (contracts=%d duplicates=%d dead_links=%d)",
							len(rep.ContractErrors), len(rep.DuplicateNames), len(rep.DeadLinks)),
						Hint: "run `opskit docs lint` for details",
					}
				}
			}

			if wantLLMs {
				res, gerr := doclint.GenerateLLMsTxt(repoRoot, doclint.LLMsOptions{
					Roots: cfg.Docs.Roots,
					Check: true,
				})
				if gerr != nil {
					return CheckResult{
						ID:        "docs.lint",
						Name:      "Repository Docs Lint & Index",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf("llms.txt check failed: %v", gerr),
						Hint:      "run `opskit docs llms` to update llms.txt",
					}
				}
				if res.Changed {
					return CheckResult{
						ID:        "docs.lint",
						Name:      "Repository Docs Lint & Index",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf("llms.txt missing or stale (%d canonical doc(s))", res.CanonicalCount),
						Hint:      "run `opskit docs llms` to regenerate llms.txt",
					}
				}
				canonical = res.CanonicalCount
			}

			return CheckResult{
				ID:        "docs.lint",
				Name:      "Repository Docs Lint & Index",
				Status:    StatusPass,
				Mechanism: MechLive,
				Message:   fmt.Sprintf("scanned=%d canonical=%d dead_links=%d", scanned, canonical, deadCount),
			}
		},
	}
}
