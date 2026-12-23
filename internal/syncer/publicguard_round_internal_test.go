package syncer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
)

// guardAt is a public-repository guard over a new repository folder (a bare .git) below parent, for
// rows of no known adapter (every one private), with a git that keeps every path out.
func guardAt(t *testing.T, parent string) (*publicGuard, string) {
	t.Helper()
	root := filepath.Join(parent, "repo")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	b := harness.IRBundle{Opskit: formats.OpskitConfig{PublicRepo: true, Projection: "local"}}
	return newPublicGuard(context.Background(), b, harness.Target{RepoRoot: root}, nil, ignoringGit{}), root
}

// TestPublicGuardWalkCountsParts: a row whose lock key has more parts than its path (an adapter that
// writes one file under the name of another) is refused: every part git is asked about must be a
// part on disk. Relies on no file system behavior.
func TestPublicGuardWalkCountsParts(t *testing.T) {
	g, root := guardAt(t, t.TempDir())
	ch := harness.PlannedChange{Scope: harness.ScopeRepo, Adapter: "unknown", LockKey: "a/SKILL.md/x", Path: filepath.Join(root, "a", "SKILL.md")}
	it, ok := g.judge([]harness.PlannedChange{ch}, false)[scopeKey{scope: ch.Scope, lockKey: ch.LockKey}]
	if !ok || it.refusal == nil || it.refusal.kind != kindNameForm {
		t.Fatalf("want a refusal for the name form, got %+v", it)
	}
}

// TestPublicGuardLinkedRowsGroupApart: a machine file refused as a link into the repository and
// one refused for the same cause without a link are two refusals: their fixes differ. Relies on no
// file system behavior.
func TestPublicGuardLinkedRowsGroupApart(t *testing.T) {
	row := func(key string, linked bool) PlanItem {
		p := pendingTarget{ch: harness.PlannedChange{Scope: harness.ScopeMachine, LockKey: key}, lockKey: key, name: strings.TrimPrefix(key, "~/"), machine: true, linked: linked, sources: []string{"profile"}}
		return refusalItem(p, kindNotIgnored, "", nil)
	}
	gs := refusalGroups([]PlanItem{row("~/a.toml", true), row("~/b.toml", false)})
	if len(gs) != 2 || gs[0].fix == gs[1].fix {
		t.Fatalf("want two refusals with their own fixes, got %d: %+v", len(gs), gs)
	}
}

// TestPublicGuardFixedTargetPathRefused: when the path check refuses the repository's own path (a $
// in it reads as an unexpanded variable), a fixed target such as AGENTS.md is refused with a fix
// about that path, never "rename the skill". Relies on no file system behavior.
func TestPublicGuardFixedTargetPathRefused(t *testing.T) {
	g, root := guardAt(t, filepath.Join(t.TempDir(), "a$b"))
	ch := harness.PlannedChange{Scope: harness.ScopeRepo, Adapter: "unknown", LockKey: "AGENTS.md", Path: filepath.Join(root, "AGENTS.md")}
	it, ok := g.judge([]harness.PlannedChange{ch}, false)[scopeKey{scope: ch.Scope, lockKey: ch.LockKey}]
	if !ok {
		t.Fatal("AGENTS.md not refused")
	}
	if strings.Contains(it.Fix, "rename the skill") || !strings.Contains(it.Fix, "$") {
		t.Fatalf("the fix is not about the folder's path: %s", it.Fix)
	}
}
