// Package provenance dynamically computes structured change provenance for
// ops-kit binary upgrades, fleet overlay updates, and harness sync plans without
// storing prose history inside kit.lock ledgers.
package provenance

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/internal/syncer"
)

const (
	// ReportVersion is the schema version of provenance.Report.
	ReportVersion = 1

	maxSummaryRunes = 160
)

// Report summarizes tangible changes across ops-kit releases, fleet overlays,
// and concrete harness targets.
type Report struct {
	Version        int            `json:"version"`
	OpskitRelease  *ReleaseDelta  `json:"opskit_release,omitempty"`
	OverlayChanges []OverlayDelta `json:"overlay_changes,omitempty"`
	Targets        []TargetDelta  `json:"targets,omitempty"`
}

// ReleaseDelta describes an ops-kit binary release transition.
type ReleaseDelta struct {
	FromVersion string `json:"from_version,omitempty"`
	ToVersion   string `json:"to_version"`
	Prerelease  bool   `json:"prerelease,omitempty"`
	Summary     string `json:"summary,omitempty"`
}

// OverlayDelta describes incoming or applied commits and changed files in a fleet overlay.
type OverlayDelta struct {
	Name         string   `json:"name"`
	CommitCount  int      `json:"commit_count"`
	Commits      []string `json:"commits,omitempty"`
	ChangedFiles []string `json:"changed_files,omitempty"`
}

// TargetDelta describes a non-skipped harness sync target action.
type TargetDelta struct {
	Scope   string `json:"scope"`
	LockKey string `json:"lock_key"`
	Action  string `json:"action"`
	Adapter string `json:"adapter,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// FromSyncPlan converts a syncer.PlanResult into deterministic, actionable TargetDelta
// entries, filtering out skip_unchanged items and sorting by Scope, LockKey, Adapter.
func FromSyncPlan(plan syncer.PlanResult) []TargetDelta {
	return FromPlanItems(plan.Items)
}

// FromApplyResult converts a syncer.ApplyResult into deterministic, actionable TargetDelta
// entries, filtering out skip_unchanged items and sorting by Scope, LockKey, Adapter.
func FromApplyResult(res syncer.ApplyResult) []TargetDelta {
	return FromPlanItems(res.Items)
}

// FromPlanItems filters syncer PlanItem entries to actionable non-skip_unchanged
// targets sorted deterministically by Scope, LockKey, and Adapter.
func FromPlanItems(items []syncer.PlanItem) []TargetDelta {
	var deltas []TargetDelta
	for _, it := range items {
		if it.Action == syncer.ActionSkipUnchanged {
			continue
		}
		deltas = append(deltas, TargetDelta{
			Scope:   strings.TrimSpace(string(it.Scope)),
			LockKey: strings.TrimSpace(it.LockKey),
			Action:  strings.TrimSpace(string(it.Action)),
			Adapter: strings.TrimSpace(it.Change.Adapter),
			Reason:  strings.TrimSpace(it.Reason),
		})
	}
	SortTargets(deltas)
	return deltas
}

// SortTargets sorts TargetDelta entries deterministically by Scope, LockKey, Adapter,
// Action, and Reason.
func SortTargets(targets []TargetDelta) {
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Scope != targets[j].Scope {
			return targets[i].Scope < targets[j].Scope
		}
		if targets[i].LockKey != targets[j].LockKey {
			return targets[i].LockKey < targets[j].LockKey
		}
		if targets[i].Adapter != targets[j].Adapter {
			return targets[i].Adapter < targets[j].Adapter
		}
		if targets[i].Action != targets[j].Action {
			return targets[i].Action < targets[j].Action
		}
		return targets[i].Reason < targets[j].Reason
	})
}

// Build constructs a versioned provenance Report from an optional release delta,
// optional overlay deltas, and an optional syncer.PlanResult.
func Build(rel *ReleaseDelta, overlays []OverlayDelta, syncPlan *syncer.PlanResult) Report {
	var targets []TargetDelta
	if syncPlan != nil {
		targets = FromSyncPlan(*syncPlan)
	}
	return BuildFromTargets(rel, overlays, targets)
}

// BuildFromApply constructs a versioned provenance Report from an optional release delta,
// optional overlay deltas, and an optional syncer.ApplyResult.
func BuildFromApply(rel *ReleaseDelta, overlays []OverlayDelta, syncApply *syncer.ApplyResult) Report {
	var targets []TargetDelta
	if syncApply != nil {
		targets = FromApplyResult(*syncApply)
	}
	return BuildFromTargets(rel, overlays, targets)
}

// BuildFromTargets constructs a versioned provenance Report from pre-extracted TargetDelta entries.
func BuildFromTargets(rel *ReleaseDelta, overlays []OverlayDelta, targets []TargetDelta) Report {
	rep := Report{
		Version: ReportVersion,
	}
	if rel != nil {
		cp := *rel
		rep.OpskitRelease = &cp
	}
	if len(overlays) > 0 {
		rep.OverlayChanges = make([]OverlayDelta, 0, len(overlays))
		for _, ov := range overlays {
			cp := OverlayDelta{
				Name:        ov.Name,
				CommitCount: ov.CommitCount,
			}
			if len(ov.Commits) > 0 {
				cp.Commits = append([]string(nil), ov.Commits...)
			}
			if len(ov.ChangedFiles) > 0 {
				cp.ChangedFiles = append([]string(nil), ov.ChangedFiles...)
			}
			rep.OverlayChanges = append(rep.OverlayChanges, cp)
		}
	}
	if len(targets) > 0 {
		cp := append([]TargetDelta(nil), targets...)
		SortTargets(cp)
		rep.Targets = cp
	}
	return rep
}

// HasChanges reports whether r carries any release, overlay, or target delta.
func HasChanges(r Report) bool {
	return r.OpskitRelease != nil || len(r.OverlayChanges) > 0 || len(r.Targets) > 0
}

// SummarizeChangelog extracts a concise single-line summary from release notes markdown.
func SummarizeChangelog(changelog string) string {
	normalized := strings.ReplaceAll(changelog, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var firstNonEmpty string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if firstNonEmpty == "" {
			firstNonEmpty = line
		}
		if strings.HasPrefix(line, "#") || isMarkdownRule(line) {
			continue
		}
		line = trimBulletPrefix(line)
		if line != "" {
			return truncateRunes(line, maxSummaryRunes)
		}
	}
	if firstNonEmpty == "" {
		return ""
	}
	firstNonEmpty = strings.TrimSpace(strings.TrimLeft(firstNonEmpty, "#"))
	firstNonEmpty = trimBulletPrefix(firstNonEmpty)
	return truncateRunes(firstNonEmpty, maxSummaryRunes)
}

func isMarkdownRule(line string) bool {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < 3 {
		return false
	}
	ch := trimmed[0]
	if ch != '-' && ch != '*' && ch != '_' {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != ch {
			return false
		}
	}
	return true
}

func trimBulletPrefix(line string) string {
	for _, prefix := range []string{"- ", "* ", "+ "} {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return line
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	if max <= 3 {
		return string([]rune(s)[:max])
	}
	runes := []rune(s)
	return string(runes[:max-3]) + "..."
}

// FormatSummary renders a concise, deterministic human-readable summary of r.
func FormatSummary(r Report) string {
	if !HasChanges(r) {
		return "no changes"
	}
	var lines []string
	if rel := r.OpskitRelease; rel != nil {
		verSpan := rel.ToVersion
		if rel.FromVersion != "" {
			verSpan = rel.FromVersion + " -> " + rel.ToVersion
		}
		if rel.Prerelease {
			verSpan += " (prerelease)"
		}
		if rel.Summary != "" {
			lines = append(lines, fmt.Sprintf("opskit: %s: %s", verSpan, rel.Summary))
		} else {
			lines = append(lines, fmt.Sprintf("opskit: %s", verSpan))
		}
	}
	for _, ov := range r.OverlayChanges {
		entry := fmt.Sprintf("overlay %s: %d commit(s), %d file(s)", ov.Name, ov.CommitCount, len(ov.ChangedFiles))
		if len(ov.ChangedFiles) > 0 {
			preview := ov.ChangedFiles
			suffix := ""
			if len(preview) > 3 {
				suffix = fmt.Sprintf(", +%d more", len(preview)-3)
				preview = preview[:3]
			}
			entry += fmt.Sprintf(" [%s%s]", strings.Join(preview, ", "), suffix)
		}
		lines = append(lines, entry)
	}
	if len(r.Targets) > 0 {
		lines = append(lines, fmt.Sprintf("targets (%d):", len(r.Targets)))
		for _, t := range r.Targets {
			detail := fmt.Sprintf("  - [%s] %s %s", t.Scope, t.Action, t.LockKey)
			if t.Adapter != "" {
				detail += fmt.Sprintf(" (%s)", t.Adapter)
			}
			if t.Reason != "" {
				detail += fmt.Sprintf(": %s", t.Reason)
			}
			lines = append(lines, detail)
		}
	}
	return strings.Join(lines, "\n")
}
