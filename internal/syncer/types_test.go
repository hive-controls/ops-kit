package syncer

import (
	"encoding/json"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

func TestPlanResultSerialization(t *testing.T) {
	res := PlanResult{
		NeedsApply: true,
		Protected:  1,
		Items: []PlanItem{
			{
				Action:  ActionHeal,
				Scope:   harness.ScopeRepo,
				LockKey: "AGENTS.md",
				Path:    "/tmp/repo/AGENTS.md",
			},
			{
				Action:  ActionProtectModified,
				Scope:   harness.ScopeMachine,
				LockKey: "~/.claude.json",
				Path:    "/tmp/home/.claude.json",
				Reason:  "local edits differ from kit.lock baseline",
			},
		},
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal PlanResult: %v", err)
	}
	var decoded PlanResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal PlanResult: %v", err)
	}
	if len(decoded.Items) != 2 || decoded.Protected != 1 || !decoded.NeedsApply {
		t.Fatalf("unexpected round-trip PlanResult: %+v", decoded)
	}
}
