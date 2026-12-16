package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const strayPromoteHint = "run 'opskit adopt --scope repo' to promote into .opskit/local-*, use 'opskit local add', or list the path under preserve_paths in .opskit.yaml"

// NewStrayHarnessFilesCheck detects unmanaged repo rules, skills, and agents on harness
// surfaces via adopt.Scan so operators can promote them into .opskit/local-*.
func NewStrayHarnessFilesCheck(adapters []harness.HarnessAdapter, repoRoot string, resolver paths.Resolver) Check {
	return CheckFunc{
		CheckID: "stray.harness_files",
		Fn: func(ctx context.Context) CheckResult {
			trimmedRoot := strings.TrimSpace(repoRoot)
			if trimmedRoot == "" {
				return CheckResult{
					ID:        "stray.harness_files",
					Name:      "Stray Harness Files",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "stray harness check skipped outside repo",
				}
			}

			plan, err := adopt.Scan(ctx, adopt.ScanOptions{
				RepoRoot: trimmedRoot,
				Scope:    adopt.ScopeRepo,
				Resolver: resolver,
				Adapters: adapters,
			})
			if err != nil {
				return CheckResult{
					ID:        "stray.harness_files",
					Name:      "Stray Harness Files",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("stray harness scan failed: %v", err),
				}
			}

			baseRoot := plan.RepoRoot
			if strings.TrimSpace(baseRoot) == "" {
				baseRoot = trimmedRoot
			}

			var strayPaths []string
			var needsFrontmatter int
			var needsSkillFrontmatter int
			var needsAgentFrontmatter int
			type fmItem struct {
				Path   string `json:"path"`
				Reason string `json:"reason"`
			}
			var fmItems []fmItem
			for _, it := range plan.Items {
				if (it.Category != "rule" && it.Category != "skill" && it.Category != "agent") || it.IsCoreCollision {
					continue
				}
				display := filepath.ToSlash(it.Target)
				if rel, rerr := filepath.Rel(baseRoot, it.Target); rerr == nil && rel != "" && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					display = filepath.ToSlash(rel)
				}
				if (it.Category == "skill" || it.Category == "agent") && !slices.Contains(it.AllowedActions, "migrate_local") {
					needsFrontmatter++
					if it.Category == "skill" {
						needsSkillFrontmatter++
					} else {
						needsAgentFrontmatter++
					}
					fmItems = append(fmItems, fmItem{
						Path:   display,
						Reason: it.ReplacementHint,
					})
				}
				strayPaths = append(strayPaths, display)
			}

			if len(strayPaths) == 0 {
				return CheckResult{
					ID:        "stray.harness_files",
					Name:      "Stray Harness Files",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "no stray unmanaged harness rules, skills, or agents detected",
				}
			}

			sort.Strings(strayPaths)
			sort.Slice(fmItems, func(i, j int) bool { return fmItems[i].Path < fmItems[j].Path })
			preview := strayPaths
			suffix := ""
			if len(preview) > 5 {
				suffix = fmt.Sprintf(" (+%d more)", len(preview)-5)
				preview = preview[:5]
			}
			hint := strayPromoteHint
			if needsFrontmatter > 0 {
				fmLimit := len(fmItems)
				if fmLimit > 5 {
					fmLimit = 5
				}
				fmParts := make([]string, 0, fmLimit)
				for i := 0; i < fmLimit; i++ {
					fmParts = append(fmParts, fmt.Sprintf("%s (%s)", fmItems[i].Path, fmItems[i].Reason))
				}
				fmMore := ""
				if len(fmItems) > 5 {
					fmMore = fmt.Sprintf("; +%d more", len(fmItems)-5)
				}
				switch {
				case needsSkillFrontmatter > 0 && needsAgentFrontmatter > 0:
					hint += fmt.Sprintf(" (%d skill(s) require valid uppercase SKILL.md frontmatter and %d agent(s) require valid agent frontmatter before migrate_local: %s%s)",
						needsSkillFrontmatter, needsAgentFrontmatter, strings.Join(fmParts, "; "), fmMore)
				case needsAgentFrontmatter > 0:
					hint += fmt.Sprintf(" (%d agent(s) require valid agent frontmatter before migrate_local: %s%s)",
						needsAgentFrontmatter, strings.Join(fmParts, "; "), fmMore)
				default:
					hint += fmt.Sprintf(" (%d skill(s) require valid uppercase SKILL.md frontmatter before migrate_local: %s%s)",
						needsSkillFrontmatter, strings.Join(fmParts, "; "), fmMore)
				}
			}
			details := map[string]any{
				"count":             len(strayPaths),
				"paths":             strayPaths,
				"needs_frontmatter": needsFrontmatter,
			}
			if len(fmItems) > 0 {
				details["needs_frontmatter_items"] = fmItems
			}
			return CheckResult{
				ID:        "stray.harness_files",
				Name:      "Stray Harness Files",
				Status:    StatusWarn,
				Mechanism: MechArmed,
				Message:   fmt.Sprintf("%d stray unmanaged harness file(s): %s%s", len(strayPaths), strings.Join(preview, ", "), suffix),
				Hint:      hint,
				Details:   details,
			}
		},
	}
}
