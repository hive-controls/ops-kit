package doclint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doclint"
)

func TestLintFrontmatterContractsWikilinksAndRatchetBaseline(t *testing.T) {
	repo := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		p := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("docs/architecture.md", `---
name: architecture
title: Architecture
purpose: System map
status: canonical
canonical: true
---

# Architecture

See [[adr-0001#decision|ADR 1]] and [[docs/guide.md]].

Inline `+"`[[ignored-inline]]`"+` must not trigger dead-link checks.

`+"```markdown\n[[ignored-fenced]]\n```"+`

~~~text
[[ignored-tilde-fence]]
~~~

Real broken link: [[nonexistent-doc]].
`)
	mustWrite("docs/adr/0001-core.md", `---
name: adr-0001
title: Core ADR
purpose: Foundation decision
status: accepted
---

# Core ADR
`)
	mustWrite("docs/guide.md", "# Plain Guide without frontmatter\n")

	// 1. Default lint fails cleanly on 1 dead link with no baseline.
	rep, err := doclint.Lint(repo, doclint.LintOptions{})
	if err != nil {
		t.Fatalf("Lint: %v", err)
	}
	if rep.Passed {
		t.Fatalf("expected Lint to fail with 1 dead link and no baseline: %+v", rep)
	}
	if len(rep.DeadLinks) != 1 || rep.DeadLinks[0].Target != "nonexistent-doc" {
		t.Fatalf("expected only [[nonexistent-doc]] dead link, got %+v", rep.DeadLinks)
	}
	if len(rep.MissingFrontmatter) != 1 || rep.MissingFrontmatter[0] != "docs/guide.md" {
		t.Fatalf("unexpected MissingFrontmatter: %+v", rep.MissingFrontmatter)
	}
	if rep.CanonicalDocs != 1 {
		t.Fatalf("CanonicalDocs = %d, want 1", rep.CanonicalDocs)
	}

	// 2. --update-baseline ratchets dead_links=1 and passes.
	repBase, err := doclint.Lint(repo, doclint.LintOptions{UpdateBaseline: true})
	if err != nil {
		t.Fatalf("Lint UpdateBaseline: %v", err)
	}
	if !repBase.Passed || !repBase.BaselineUpdated || repBase.Baseline == nil || *repBase.Baseline != 1 {
		t.Fatalf("unexpected UpdateBaseline report: %+v", repBase)
	}

	// 3. Subsequent Lint passes while dead_links <= baseline, fails in Strict mode.
	repPass, err := doclint.Lint(repo, doclint.LintOptions{})
	if err != nil || !repPass.Passed {
		t.Fatalf("expected baseline ratchet pass, got rep=%+v err=%v", repPass, err)
	}
	repStrict, err := doclint.Lint(repo, doclint.LintOptions{Strict: true})
	if err != nil || repStrict.Passed {
		t.Fatalf("expected Strict mode to fail on baseline dead links + missing frontmatter, got %+v", repStrict)
	}

	// 4. Adding a second dead link exceeds baseline and fails.
	mustWrite("docs/second.md", "---\nname: second\ntitle: Second\npurpose: Extra\n---\n\nSee [[another-missing]].\n")
	repRegress, err := doclint.Lint(repo, doclint.LintOptions{})
	if err != nil || repRegress.Passed || len(repRegress.DeadLinks) != 2 {
		t.Fatalf("expected ratchet regression fail with 2 dead links, got %+v err=%v", repRegress, err)
	}

	// 5. Canonical contradiction + duplicate name detection.
	mustWrite("docs/contradict.md", "---\nname: second\ntitle: Dup & Contradict\npurpose: Bad\nstatus: draft\ncanonical: true\n---\n")
	repHard, err := doclint.Lint(repo, doclint.LintOptions{UpdateBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	if repHard.Passed || len(repHard.ContractErrors) == 0 || len(repHard.DuplicateNames) == 0 || repHard.BaselineUpdated {
		t.Fatalf("expected hard contract & duplicate errors to block pass and baseline update, got %+v", repHard)
	}
}

func TestLLMsTxtIdempotentDeadManSwitchAndScaffoldCatchup(t *testing.T) {
	repo := t.TempDir()

	// 1. Scaffold creates standard layout idempotently without overwriting edits.
	scDry, err := doclint.Scaffold(repo, doclint.ScaffoldOptions{Layout: "standard", DryRun: true})
	if err != nil || len(scDry.Created) != 4 {
		t.Fatalf("Scaffold dry-run: res=%+v err=%v", scDry, err)
	}
	if _, err := os.Stat(filepath.Join(repo, "docs/architecture.md")); !os.IsNotExist(err) {
		t.Fatal("dry-run must not write files")
	}

	sc, err := doclint.Scaffold(repo, doclint.ScaffoldOptions{Layout: "standard"})
	if err != nil || len(sc.Created) != 4 {
		t.Fatalf("Scaffold apply: res=%+v err=%v", sc, err)
	}
	// Custom edit to architecture.md must survive subsequent Scaffold.
	archPath := filepath.Join(repo, "docs/architecture.md")
	rawArch, _ := os.ReadFile(archPath)
	customArch := string(rawArch) + "\nCustom note preserved.\n"
	if err := os.WriteFile(archPath, []byte(customArch), 0o644); err != nil {
		t.Fatal(err)
	}
	sc2, err := doclint.Scaffold(repo, doclint.ScaffoldOptions{Layout: "standard"})
	if err != nil || len(sc2.Created) != 0 || len(sc2.Skipped) != 4 {
		t.Fatalf("expected idempotent Scaffold skip on 2nd run, got %+v err=%v", sc2, err)
	}
	if gotArch, _ := os.ReadFile(archPath); string(gotArch) != customArch {
		t.Fatal("Scaffold overwrote existing file")
	}

	// 2. Check llms.txt detects missing/changed before write, then idempotent write-skip after write.
	chk, err := doclint.GenerateLLMsTxt(repo, doclint.LLMsOptions{Check: true})
	if err != nil || !chk.Changed || chk.Written || chk.CanonicalCount != 1 {
		t.Fatalf("unexpected llms --check before generate: res=%+v err=%v", chk, err)
	}
	gen, err := doclint.GenerateLLMsTxt(repo, doclint.LLMsOptions{})
	if err != nil || !gen.Changed || !gen.Written || gen.CanonicalCount != 1 {
		t.Fatalf("unexpected llms generate: res=%+v err=%v", gen, err)
	}
	gen2, err := doclint.GenerateLLMsTxt(repo, doclint.LLMsOptions{})
	if err != nil || gen2.Changed || gen2.Written {
		t.Fatalf("expected idempotent llms write-skip on 2nd run, got %+v err=%v", gen2, err)
	}

	// 3. Dead-man's-switch refuses clobbering non-empty llms.txt when canonical count drops to 0.
	if err := os.WriteFile(archPath, []byte("# Non-canonical\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := doclint.GenerateLLMsTxt(repo, doclint.LLMsOptions{}); err == nil || !strings.Contains(err.Error(), "clobber") {
		t.Fatalf("expected dead-man's-switch error refusing to clobber llms.txt, got %v", err)
	}

	// 4. CatchupAudit surfaces missing frontmatter and stale llms.txt.
	catchup, err := doclint.CatchupAudit(repo, doclint.LintOptions{})
	if err != nil {
		t.Fatalf("CatchupAudit: %v", err)
	}
	if len(catchup.MissingFrontmatter) != 1 || catchup.LLMsTxtStatus != "stale" {
		t.Fatalf("unexpected CatchupAudit report: %+v", catchup)
	}
}
