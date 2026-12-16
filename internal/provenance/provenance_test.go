package provenance

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

func TestFromSyncPlanFiltersSkippedAndSortsDeterministically(t *testing.T) {
	plan := syncer.PlanResult{
		NeedsApply: true,
		Items: []syncer.PlanItem{
			{
				Action:  syncer.ActionSkipUnchanged,
				Scope:   harness.ScopeRepo,
				LockKey: "AGENTS.md",
				Reason:  "unchanged",
				Change:  harness.PlannedChange{Adapter: "codex"},
			},
			{
				Action:  syncer.ActionHeal,
				Scope:   harness.ScopeRepo,
				LockKey: "CLAUDE.local.md",
				Reason:  "content drift",
				Change:  harness.PlannedChange{Adapter: "claude"},
			},
			{
				Action:  syncer.ActionCreate,
				Scope:   harness.ScopeMachine,
				LockKey: "codex/config.toml",
				Reason:  "missing",
				Change:  harness.PlannedChange{Adapter: "codex"},
			},
			{
				Action:  syncer.ActionProtectModified,
				Scope:   harness.ScopeMachine,
				LockKey: "claude/settings.json",
				Reason:  "user modified",
				Change:  harness.PlannedChange{Adapter: "claude"},
			},
			{
				Action:  syncer.ActionPrune,
				Scope:   harness.ScopeMachine,
				LockKey: "claude/settings.json",
				Reason:  "disabled server",
				Change:  harness.PlannedChange{Adapter: "antigravity"},
			},
		},
	}

	got := FromSyncPlan(plan)
	if len(got) != 4 {
		t.Fatalf("expected 4 actionable targets (filtering skip_unchanged), got %d: %+v", len(got), got)
	}

	// Expected order by Scope (machine < repo), LockKey, Adapter:
	// 1. machine | claude/settings.json | antigravity (prune)
	// 2. machine | claude/settings.json | claude (protect_modified)
	// 3. machine | codex/config.toml    | codex (create)
	// 4. repo    | CLAUDE.local.md      | claude (heal)
	want := []struct {
		scope   string
		lockKey string
		adapter string
		action  string
	}{
		{"machine", "claude/settings.json", "antigravity", "prune"},
		{"machine", "claude/settings.json", "claude", "protect_modified"},
		{"machine", "codex/config.toml", "codex", "create"},
		{"repo", "CLAUDE.local.md", "claude", "heal"},
	}
	for i, w := range want {
		if got[i].Scope != w.scope || got[i].LockKey != w.lockKey || got[i].Adapter != w.adapter || got[i].Action != w.action {
			t.Fatalf("target[%d] = %+v, want %+v", i, got[i], w)
		}
	}

	// Verify FromApplyResult uses the exact same filtering/sorting.
	applyGot := FromApplyResult(syncer.ApplyResult{Items: plan.Items})
	if len(applyGot) != len(got) {
		t.Fatalf("FromApplyResult len = %d, want %d", len(applyGot), len(got))
	}
	for i := range got {
		if applyGot[i] != got[i] {
			t.Fatalf("applyGot[%d] = %+v, want %+v", i, applyGot[i], got[i])
		}
	}
}

func TestBuildJSONContractAndNoAliasing(t *testing.T) {
	rel := &ReleaseDelta{
		FromVersion: "v0.1.0",
		ToVersion:   "v0.2.0-rc1",
		Prerelease:  true,
		Summary:     "Hardened updater",
	}
	overlays := []OverlayDelta{
		{
			Name:         "my-fleet",
			CommitCount:  2,
			Commits:      []string{"abc1234 feat: add rule", "def5678 fix: mcp ref"},
			ChangedFiles: []string{"rules/a.md", "fleet.yaml"},
		},
	}
	plan := &syncer.PlanResult{
		NeedsApply: true,
		Items: []syncer.PlanItem{
			{
				Action:  syncer.ActionSkipUnchanged,
				Scope:   harness.ScopeMachine,
				LockKey: "gemini/GEMINI.md",
				Change:  harness.PlannedChange{Adapter: "gemini"},
			},
			{
				Action:  syncer.ActionCreate,
				Scope:   harness.ScopeRepo,
				LockKey: ".agents/rules/opskit.md",
				Reason:  "missing",
				Change:  harness.PlannedChange{Adapter: "antigravity"},
			},
		},
	}

	rep := Build(rel, overlays, plan)
	if rep.Version != 1 {
		t.Fatalf("Version = %d, want 1", rep.Version)
	}
	if !HasChanges(rep) {
		t.Fatal("expected HasChanges(rep) == true")
	}

	// Mutating inputs after Build must not mutate Report.
	rel.ToVersion = "mutated"
	overlays[0].Commits[0] = "mutated"
	overlays[0].ChangedFiles[0] = "mutated"
	if rep.OpskitRelease.ToVersion != "v0.2.0-rc1" {
		t.Fatalf("Report aliased ReleaseDelta: %+v", rep.OpskitRelease)
	}
	if rep.OverlayChanges[0].Commits[0] != "abc1234 feat: add rule" || rep.OverlayChanges[0].ChangedFiles[0] != "rules/a.md" {
		t.Fatalf("Report aliased OverlayDelta: %+v", rep.OverlayChanges[0])
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal(rep): %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for _, key := range []string{"version", "opskit_release", "overlay_changes", "targets"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("missing JSON key %q in %s", key, string(raw))
		}
	}

	summary := FormatSummary(rep)
	for _, want := range []string{
		"opskit: v0.1.0 -> v0.2.0-rc1 (prerelease): Hardened updater",
		"overlay my-fleet: 2 commit(s), 2 file(s) [rules/a.md, fleet.yaml]",
		"targets (1):",
		"[repo] create .agents/rules/opskit.md (antigravity): missing",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("FormatSummary missing %q in:\n%s", want, summary)
		}
	}
}

func TestEmptyReportAndChangelogSummary(t *testing.T) {
	empty := Build(nil, nil, &syncer.PlanResult{
		Items: []syncer.PlanItem{
			{Action: syncer.ActionSkipUnchanged, Scope: harness.ScopeRepo, LockKey: "AGENTS.md"},
		},
	})
	if empty.Version != 1 || HasChanges(empty) || len(empty.Targets) != 0 {
		t.Fatalf("expected empty provenance report, got %+v", empty)
	}
	if got := FormatSummary(empty); got != "no changes" {
		t.Fatalf("FormatSummary(empty) = %q, want 'no changes'", got)
	}

	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"## Changes\n- Hardened updater\n- Other", "Hardened updater"},
		{"## v0.2.0\r\n---\r\n* Added fleet provenance", "Added fleet provenance"},
		{"### Release v0.3.0", "Release v0.3.0"},
		{strings.Repeat("a", 200), strings.Repeat("a", 157) + "..."},
	}
	for _, tc := range cases {
		if got := SummarizeChangelog(tc.in); got != tc.want {
			t.Errorf("SummarizeChangelog(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
