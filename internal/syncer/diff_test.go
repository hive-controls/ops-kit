package syncer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

func TestRenderUnifiedDiffAndPlanDiff(t *testing.T) {
	t.Parallel()

	oldBytes := []byte("line 1\nline 2\nline 3\nline 4\nline 5\n")
	newBytes := []byte("line 1\nline two\nline 3\nline 4\nline 5\nline 6\n")
	diff := RenderUnifiedDiff("AGENTS.md", oldBytes, newBytes)
	for _, want := range []string{
		"--- a/AGENTS.md",
		"+++ b/AGENTS.md",
		"-line 2",
		"+line two",
		"+line 6",
	} {
		if !strings.Contains(diff, want) {
			t.Fatalf("expected %q in unified diff:\n%s", want, diff)
		}
	}

	createDiff := RenderUnifiedDiff("NEW.md", nil, []byte("hello\nworld\n"))
	if !strings.Contains(createDiff, "--- /dev/null") || !strings.Contains(createDiff, "+hello") {
		t.Fatalf("unexpected create diff:\n%s", createDiff)
	}

	deleteDiff := RenderUnifiedDiff("OLD.md", []byte("bye\n"), nil)
	if !strings.Contains(deleteDiff, "+++ /dev/null") || !strings.Contains(deleteDiff, "-bye") {
		t.Fatalf("unexpected delete diff:\n%s", deleteDiff)
	}

	if same := RenderUnifiedDiff("SAME.md", oldBytes, oldBytes); same != "" {
		t.Fatalf("expected empty diff for identical content, got:\n%s", same)
	}

	tmp := t.TempDir()
	target := filepath.Join(tmp, "AGENTS.md")
	if err := os.WriteFile(target, oldBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	planDiff := RenderPlanDiff([]PlanItem{
		{
			Action:  ActionHeal,
			Scope:   harness.ScopeRepo,
			LockKey: "repo:AGENTS.md",
			Path:    target,
			Change:  harness.PlannedChange{NewContent: newBytes},
		},
		{
			Action: ActionSkipUnchanged,
			Path:   target,
		},
	})
	if !strings.Contains(planDiff, "+++ b/repo:AGENTS.md") || !strings.Contains(planDiff, "+line two") {
		t.Fatalf("unexpected RenderPlanDiff output:\n%s", planDiff)
	}
}

func TestRenderPlanDiffWithOptionsStatNameOnlyAndCreateCap(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	healPath := filepath.Join(tmp, "AGENTS.md")
	prunePath := filepath.Join(tmp, "OBSOLETE.md")
	createPath := filepath.Join(tmp, "NEW_SKILL.md")

	if err := os.WriteFile(healPath, []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prunePath, []byte("old1\nold2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var createLines []string
	for i := 1; i <= 10; i++ {
		createLines = append(createLines, "created-line-"+strings.Repeat("x", i))
	}
	createBody := []byte(strings.Join(createLines, "\n") + "\n")

	items := []PlanItem{
		{
			Action:  ActionCreate,
			Scope:   harness.ScopeRepo,
			LockKey: ".claude/skills/demo/SKILL.md",
			Path:    createPath,
			Change:  harness.PlannedChange{NewContent: createBody},
		},
		{
			Action:  ActionHeal,
			Scope:   harness.ScopeRepo,
			LockKey: "AGENTS.md",
			Path:    healPath,
			Change:  harness.PlannedChange{NewContent: []byte("a\nB\nc\nd\n")},
		},
		{
			Action:  ActionPrune,
			Scope:   harness.ScopeRepo,
			LockKey: "OBSOLETE.md",
			Path:    prunePath,
			Change:  harness.PlannedChange{Delete: true},
		},
		{
			Action:  ActionSkipUnchanged,
			Scope:   harness.ScopeRepo,
			LockKey: "UNCHANGED.md",
			Path:    healPath,
		},
	}

	// 1. --stat mode: A/M/D +ins -del summary.
	statOut := RenderPlanDiffWithOptions(items, DiffOptions{StatOnly: true})
	for _, want := range []string{
		"A", "+10 -0", ".claude/skills/demo/SKILL.md",
		"M", "+2 -1", "AGENTS.md",
		"D", "+0 -2", "OBSOLETE.md",
		"3 file(s) changed, +12 -3",
	} {
		if !strings.Contains(statOut, want) {
			t.Fatalf("expected %q in stat output:\n%s", want, statOut)
		}
	}
	if strings.Contains(statOut, "UNCHANGED.md") {
		t.Fatalf("did not expect unchanged file in stat output:\n%s", statOut)
	}

	// 2. --name-only mode: changed file paths only.
	nameOut := RenderPlanDiffWithOptions(items, DiffOptions{NameOnly: true})
	wantNames := ".claude/skills/demo/SKILL.md\nAGENTS.md\nOBSOLETE.md\n"
	if nameOut != wantNames {
		t.Fatalf("name-only output = %q, want %q", nameOut, wantNames)
	}

	// 3. Capped create diff truncates ActionCreate body with clear footer while keeping ActionHeal/ActionPrune intact.
	cappedOut := RenderPlanDiffWithOptions(items, DiffOptions{MaxCreateLines: 3})
	for _, want := range []string{
		"--- /dev/null",
		"+++ b/.claude/skills/demo/SKILL.md",
		"@@ -0,0 +1,10 @@",
		"+created-line-x\n",
		"+created-line-xxx\n",
		"... (+7 more lines; pass --diff-full for full new-file bodies)",
		"+++ b/AGENTS.md",
		"+B",
		"+++ /dev/null",
		"-old1",
	} {
		if !strings.Contains(cappedOut, want) {
			t.Fatalf("expected %q in capped diff output:\n%s", want, cappedOut)
		}
	}
	if strings.Contains(cappedOut, "+created-line-xxxx\n") {
		t.Fatalf("expected line 4 to be truncated in capped create diff:\n%s", cappedOut)
	}

	// 4. Uncapped (--diff-full / MaxCreateLines=0) renders all create lines without footer.
	fullOut := RenderPlanDiffWithOptions(items, DiffOptions{MaxCreateLines: 0})
	if !strings.Contains(fullOut, "+created-line-xxxxxxxxxx") {
		t.Fatalf("expected full create body when MaxCreateLines=0:\n%s", fullOut)
	}
	if strings.Contains(fullOut, "pass --diff-full") {
		t.Fatalf("did not expect truncation footer in uncapped diff:\n%s", fullOut)
	}
}
