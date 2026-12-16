package doclint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doclint"
)

func TestBuildGraphAndScoreDeterministicPageRank(t *testing.T) {
	t.Parallel()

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

	mustWrite("docs/architecture.md", "---\r\n"+
		"name: architecture\r\n"+
		"title: Architecture\r\n"+
		"purpose: Canonical system design\r\n"+
		"status: canonical\r\n"+
		"canonical: true\r\n"+
		"scope: kit-baseline\r\n"+
		"archetype: synthesis\r\n"+
		"---\r\n\r\n"+
		"# Architecture\r\n\r\n"+
		"See [[docs/adr/0001-core.md]] and [Guide](guide.md#intro).\r\n"+
		"Self-link [[architecture]] and fenced links must be ignored:\r\n\r\n"+
		"```md\r\n[[fenced-dead]] [Fake](old-spec.md)\r\n```\r\n\r\n"+
		"Inline `[[inline-dead]]` is ignored too.\r\n"+
		"External [Web](https://example.com/doc.md), custom [Custom](custom://host/doc.md), and untracked [Unmarked](unmarked.md) and [[unmarked]] are skipped.\r\n"+
		"Dead reference: [[missing-target]].\r\n\r\n"+
		"## Related\r\n- [[old-spec]]\r\n")

	mustWrite("docs/adr/0001-core.md", `---
name: adr-0001
title: Core ADR
purpose: Foundation decision
status: active
supersedes: old-spec
---

# Core ADR

## Related
- [[guide]]

## Details
Built on [Architecture](../architecture.md) and [[guide]].
`)

	mustWrite("docs/guide.md", `---
name: guide
title: Guide
purpose: Operator guide
status: draft
---

# Guide

Points back to [[architecture]] twice: [[architecture]].
`)

	mustWrite("docs/old-spec.md", `---
name: old-spec
title: Old Spec
purpose: Retired spec
status: superseded
superseded_by: adr-0001
---

# Old Spec
`)

	mustWrite("docs/unmarked.md", "# No frontmatter here\n")

	// 1. Lint & BuildGraph agree on path wikilink [[docs/adr/0001-core.md]] and unmarked [[unmarked]].
	lintRep, err := doclint.Lint(repo, doclint.LintOptions{})
	if err != nil {
		t.Fatalf("Lint: %v", err)
	}
	if len(lintRep.DeadLinks) != 1 || lintRep.DeadLinks[0].Target != "missing-target" {
		t.Fatalf("Lint DeadLinks = %+v, want only missing-target", lintRep.DeadLinks)
	}

	g, err := doclint.BuildGraph(repo, doclint.GraphOptions{})
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}
	if g.Written {
		t.Fatal("expected read-only BuildGraph not to write files")
	}
	if len(g.Nodes) != 4 {
		t.Fatalf("Nodes = %d, want 4: %+v", len(g.Nodes), g.Nodes)
	}
	if g.DeadEdges != 1 {
		t.Fatalf("DeadEdges = %d, want 1 (parity with Lint): %+v", g.DeadEdges, g.Edges)
	}
	if g.SkippedMDTargets != 1 {
		t.Fatalf("SkippedMDTargets = %d, want 1 (only unmarked.md; custom:// skipped)", g.SkippedMDTargets)
	}
	if g.SupersessionCount != 2 {
		t.Fatalf("SupersessionCount = %d, want 2: %+v", g.SupersessionCount, g.Edges)
	}

	var foundRefs, foundUpgradedProse, foundMD, foundPathWiki, foundDead bool
	guideToArch := 0
	for _, e := range g.Edges {
		if e.Source == e.Target {
			t.Fatalf("self-edge must be skipped: %+v", e)
		}
		if e.Source == "architecture" && e.Target == "adr-0001" && e.Kind == "wikilink" && e.Resolved {
			foundPathWiki = true
		}
		if e.Source == "architecture" && e.Target == "old-spec" && e.Kind == "wikilink" {
			if e.Context != "refs" {
				t.Fatalf("expected refs context under ## Related list item, got %+v", e)
			}
			foundRefs = true
		}
		// adr-0001 cites [[guide]] in ## Related first, then in prose under ## Details -> upgraded to prose.
		if e.Source == "adr-0001" && e.Target == "guide" && e.Kind == "wikilink" {
			if e.Context != "prose" {
				t.Fatalf("expected refs -> prose upgrade for adr-0001 -> guide, got %+v", e)
			}
			foundUpgradedProse = true
		}
		if e.Source == "adr-0001" && e.Target == "architecture" && e.Kind == "mdlink" && e.Resolved {
			foundMD = true
		}
		if e.Source == "architecture" && e.Target == "missing-target" && !e.Resolved {
			foundDead = true
		}
		if e.Source == "guide" && e.Target == "architecture" && e.Kind == "wikilink" {
			guideToArch++
		}
	}
	if !foundRefs || !foundUpgradedProse || !foundMD || !foundPathWiki || !foundDead || guideToArch != 1 {
		t.Fatalf("edge checks failed: foundRefs=%t foundUpgradedProse=%t foundMD=%t foundPathWiki=%t foundDead=%t guideToArch=%d edges=%+v",
			foundRefs, foundUpgradedProse, foundMD, foundPathWiki, foundDead, guideToArch, g.Edges)
	}

	// 2. ScoreRepo with --write atomically emits nodes.tsv, edges.tsv, scores.tsv and ranks architecture #1.
	sc1, err := doclint.ScoreRepo(repo, doclint.ScoreOptions{Write: true})
	if err != nil {
		t.Fatalf("ScoreRepo: %v", err)
	}
	if !sc1.Written || sc1.NodesScored != 4 {
		t.Fatalf("unexpected ScoreRepo result: %+v", sc1)
	}
	if sc1.TopSlug != "architecture" {
		t.Fatalf("expected canonical heavily-cited architecture to rank #1, got %q (%+v)", sc1.TopSlug, sc1.Entries)
	}
	bySlug := make(map[string]doclint.ScoreEntry, len(sc1.Entries))
	for _, e := range sc1.Entries {
		bySlug[e.Slug] = e
	}
	if bySlug["old-spec"].Prior != 0.4 {
		t.Fatalf("old-spec prior = %.4f, want 0.4000", bySlug["old-spec"].Prior)
	}
	if bySlug["adr-0001"].Score <= bySlug["old-spec"].Score {
		t.Fatalf("expected replacement adr-0001 (%.4f) to outrank superseded old-spec (%.4f)", bySlug["adr-0001"].Score, bySlug["old-spec"].Score)
	}

	// 3. Byte-identical determinism across repeated runs.
	scoresPath := filepath.Join(repo, filepath.FromSlash(doclint.DefaultGraphRelDir), "scores.tsv")
	raw1, err := os.ReadFile(scoresPath)
	if err != nil {
		t.Fatalf("read scores.tsv: %v", err)
	}
	if !strings.HasPrefix(string(raw1), "architecture\t") {
		t.Fatalf("unexpected scores.tsv content:\n%s", string(raw1))
	}
	sc2, err := doclint.ScoreRepo(repo, doclint.ScoreOptions{Write: true})
	if err != nil {
		t.Fatalf("ScoreRepo 2nd run: %v", err)
	}
	raw2, err := os.ReadFile(scoresPath)
	if err != nil {
		t.Fatalf("read scores.tsv 2nd run: %v", err)
	}
	if string(raw1) != string(raw2) || sc1.TopScore != sc2.TopScore {
		t.Fatalf("non-deterministic scores.tsv across runs:\nrun1:\n%s\nrun2:\n%s", string(raw1), string(raw2))
	}

	// 4. Lexical traversal outside repo root is rejected.
	if _, err := doclint.BuildGraph(repo, doclint.GraphOptions{OutDir: "../escape"}); err == nil {
		t.Fatal("expected out-dir traversal outside repo root to fail")
	}
}

func TestDoclintSymlinkNegativeControls(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	outsideDir := t.TempDir()
	probe := filepath.Join(repo, "probe-link")
	if err := os.Symlink(outsideDir, probe); err != nil {
		t.Skipf("symlinks unavailable in this environment: %v", err)
	}
	_ = os.Remove(probe)

	docsDir := filepath.Join(repo, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "a.md"), []byte("---\nname: alpha\ntitle: A\npurpose: P\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// External symlinked --out-dir rejected.
	if err := os.MkdirAll(filepath.Join(repo, ".opskit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(repo, ".opskit", "sym-out")); err != nil {
		t.Fatal(err)
	}
	if _, err := doclint.BuildGraph(repo, doclint.GraphOptions{OutDir: ".opskit/sym-out"}); err == nil {
		t.Fatal("expected external symlinked --out-dir to be rejected")
	}

	// Symlinked nodes.tsv target rejected without overwriting outside file.
	outsideFile := filepath.Join(outsideDir, "victim.tsv")
	if err := os.WriteFile(outsideFile, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	realOut := filepath.Join(repo, ".opskit", "real-out")
	if err := os.MkdirAll(realOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(realOut, "nodes.tsv")); err != nil {
		t.Fatal(err)
	}
	if _, err := doclint.BuildGraph(repo, doclint.GraphOptions{OutDir: ".opskit/real-out"}); err == nil {
		t.Fatal("expected symlinked nodes.tsv target to be rejected")
	}
	if got, _ := os.ReadFile(outsideFile); string(got) != "untouched" {
		t.Fatalf("symlinked nodes.tsv target was overwritten: %q", string(got))
	}

	// Intra-repo symlinked out-dir rejected.
	if err := os.Symlink(docsDir, filepath.Join(repo, ".opskit", "sym-in")); err != nil {
		t.Fatal(err)
	}
	if _, err := doclint.BuildGraph(repo, doclint.GraphOptions{OutDir: ".opskit/sym-in"}); err == nil {
		t.Fatal("expected intra-repo symlinked --out-dir to be rejected")
	}

	// Symlinked parent dir above repoRoot (simulating macOS /var -> /private/var) succeeds cleanly.
	parentTmp := t.TempDir()
	parentLink := filepath.Join(parentTmp, "var-link")
	if err := os.Symlink(filepath.Dir(repo), parentLink); err != nil {
		t.Fatal(err)
	}
	repoViaParentLink := filepath.Join(parentLink, filepath.Base(repo))
	if scLink, err := doclint.ScoreRepo(repoViaParentLink, doclint.ScoreOptions{OutDir: ".opskit/via-parent-link"}); err != nil || !scLink.Written || scLink.NodesScored != 1 {
		t.Fatalf("expected ScoreRepo via symlinked parent dir to succeed, got res=%+v err=%v", scLink, err)
	}
}

func TestScoreGraphEdgeCasesAndFailClosedContracts(t *testing.T) {
	t.Parallel()

	// 0-node repo succeeds cleanly and writes empty TSVs when --write is set.
	emptyRepo := t.TempDir()
	sc0, err := doclint.ScoreRepo(emptyRepo, doclint.ScoreOptions{Write: true})
	if err != nil {
		t.Fatalf("ScoreRepo empty: %v", err)
	}
	if sc0.NodesScored != 0 || !sc0.Written || len(sc0.Entries) != 0 {
		t.Fatalf("unexpected empty ScoreRepo result: %+v", sc0)
	}

	// 1-node dangling graph scores 1.0000.
	sc1, err := doclint.ScoreGraph(doclint.GraphReport{
		Nodes: []doclint.GraphNode{{Slug: "solo", RelPath: "docs/solo.md"}},
	})
	if err != nil || sc1.NodesScored != 1 || sc1.TopSlug != "solo" || sc1.TopScore != 1.0 {
		t.Fatalf("unexpected 1-node score: %+v err=%v", sc1, err)
	}

	// Equal-score 0-edge (all-dangling) graph breaks ties alphabetically by slug.
	scTie, err := doclint.ScoreGraph(doclint.GraphReport{
		Nodes: []doclint.GraphNode{
			{Slug: "zeta", RelPath: "docs/zeta.md"},
			{Slug: "alpha", RelPath: "docs/alpha.md"},
			{Slug: "mid", RelPath: "docs/mid.md"},
		},
	})
	if err != nil || scTie.NodesScored != 3 {
		t.Fatalf("ScoreGraph tie: %+v err=%v", scTie, err)
	}
	wantOrder := []string{"alpha", "mid", "zeta"}
	for i, w := range wantOrder {
		if scTie.Entries[i].Slug != w || scTie.Entries[i].Rank != i+1 || scTie.Entries[i].Score != 1.0 {
			t.Fatalf("entry[%d] = %+v, want slug=%s rank=%d score=1.0", i, scTie.Entries[i], w, i+1)
		}
	}

	// Supersedes directionality: `new` declaring `supersedes: old` boosts `new`, NOT `old`.
	scSup, err := doclint.ScoreGraph(doclint.GraphReport{
		Nodes: []doclint.GraphNode{
			{Slug: "new-adr", RelPath: "docs/new.md", Status: "active"},
			{Slug: "old-adr", RelPath: "docs/old.md", Status: "superseded"},
		},
		Edges: []doclint.GraphEdge{
			{Source: "new-adr", Target: "old-adr", Kind: "supersedes", Context: "fm", Resolved: true},
		},
	})
	if err != nil || scSup.TopSlug != "new-adr" {
		t.Fatalf("expected new-adr to rank above old-adr on supersedes edge, got %+v err=%v", scSup, err)
	}
	if scSup.Entries[0].InboundWeighted <= 0 || scSup.Entries[1].InboundWeighted != 0 {
		t.Fatalf("expected endorsement inbound only on new-adr, got %+v", scSup.Entries)
	}

	// Duplicate slugs fail closed in BuildGraph.
	dupRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dupRepo, "docs"), 0o755)
	_ = os.WriteFile(filepath.Join(dupRepo, "docs", "a.md"), []byte("---\nname: dup\ntitle: A\npurpose: P\n---\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dupRepo, "docs", "b.md"), []byte("---\nname: dup\ntitle: B\npurpose: P\n---\n"), 0o644)
	if _, err := doclint.BuildGraph(dupRepo, doclint.GraphOptions{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate slug error in BuildGraph, got %v", err)
	}

	// Invalid frontmatter slug fails closed in BuildGraph.
	badSlugRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(badSlugRepo, "docs"), 0o755)
	_ = os.WriteFile(filepath.Join(badSlugRepo, "docs", "bad.md"), []byte("---\nname: \"Bad\\tSlug\"\ntitle: B\npurpose: P\n---\n"), 0o644)
	if _, err := doclint.BuildGraph(badSlugRepo, doclint.GraphOptions{}); err == nil || !strings.Contains(err.Error(), "invalid frontmatter slug") {
		t.Fatalf("expected invalid frontmatter slug error in BuildGraph, got %v", err)
	}

	// CatchupAudit recognizes markdown links so docs linked via [Target](target.md) are not falsely marked as orphans.
	mdOnlyRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(mdOnlyRepo, "docs"), 0o755)
	_ = os.WriteFile(filepath.Join(mdOnlyRepo, "docs", "index.md"), []byte("---\nname: idx\ntitle: Index\npurpose: Entry\n---\n\nSee [Guide](guide.md).\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mdOnlyRepo, "docs", "guide.md"), []byte("---\nname: guide\ntitle: Guide\npurpose: Details\n---\n\nBody.\n"), 0o644)
	catchup, err := doclint.CatchupAudit(mdOnlyRepo, doclint.LintOptions{})
	if err != nil {
		t.Fatalf("CatchupAudit: %v", err)
	}
	for _, orphan := range catchup.OrphanDocs {
		if orphan == "docs/guide.md" {
			t.Fatalf("expected docs/guide.md linked via markdown link not to be reported as orphan: %+v", catchup.OrphanDocs)
		}
	}
}
