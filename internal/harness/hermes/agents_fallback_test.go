package hermes_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
)

func TestFallbackAgentSkillCollisionRefusedOnHermesAndGrok(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	target := harness.Target{
		HomeDir:     home,
		Paths:       isolatedResolver(home),
		ScopeFilter: harness.ScopeMachine,
	}
	bundle := harness.IRBundle{
		Skills: []harness.SkillDoc{
			{
				Name:        "agent-auditor",
				Description: "Existing skill with colliding name.",
				Content:     "---\nname: agent-auditor\ndescription: Existing skill.\n---\n# Collide\n",
			},
		},
		Agents: []harness.AgentDoc{
			{
				Name:        "auditor",
				Description: "Agent whose fallback name collides with existing skill.",
				ReadOnly:    true,
				Body:        "# Auditor\n",
			},
		},
	}

	for _, ad := range []harness.HarnessAdapter{hermes.New(), grok.New()} {
		if _, err := ad.Plan(ctx, bundle, target); err == nil || !strings.Contains(err.Error(), "collides") {
			t.Fatalf("%s: expected fallback agent skill collision error, got %v", ad.Name(), err)
		}
	}
}
