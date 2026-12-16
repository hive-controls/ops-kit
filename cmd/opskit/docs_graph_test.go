package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/doclint"
)

func TestCLIDocsGraphAndScore(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	docsDir := filepath.Join(repo, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "hub.md"), []byte(`---
name: hub
title: Hub
purpose: Central synthesis
status: canonical
canonical: true
---

# Hub

Links to [[spoke]].
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "spoke.md"), []byte(`---
name: spoke
title: Spoke
purpose: Supporting note
status: active
---

# Spoke

Back to [Hub](hub.md).
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"docs", "graph", "--repo", repo, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs graph --json failed: code=%d stderr=%s", code, errBuf.String())
	}
	var gRep doclint.GraphReport
	if err := unmarshalEnvelopeData(out.Bytes(), &gRep); err != nil {
		t.Fatalf("decode graph JSON: %v\n%s", err, out.String())
	}
	if len(gRep.Nodes) != 2 || len(gRep.Edges) != 2 || gRep.WikilinkCount != 1 || gRep.MDLinkCount != 1 {
		t.Fatalf("unexpected graph report: %+v", gRep)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "score", "--repo", repo, "--write", "--top", "5"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs score --write failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "docs score: 2 nodes scored, top: hub") {
		t.Fatalf("unexpected docs score output:\n%s", out.String())
	}
	for _, fn := range []string{"nodes.tsv", "edges.tsv", "scores.tsv"} {
		if _, err := os.Stat(filepath.Join(repo, ".opskit", "doc-link-graph", fn)); err != nil {
			t.Fatalf("expected written %s: %v", fn, err)
		}
	}

	// --out-dir implies --write without passing --write.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "graph", "--repo", repo, "--out-dir", ".opskit/custom-graph"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs graph --out-dir failed: code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(repo, ".opskit", "custom-graph", "nodes.tsv")); err != nil {
		t.Fatalf("expected --out-dir to write nodes.tsv: %v", err)
	}

	// Traversal --out-dir exits 1; absolute --out-dir exits 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "graph", "--repo", repo, "--out-dir", "../escape"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on traversal --out-dir, got %d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "score", "--repo", repo, "--out-dir", repo}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on absolute --out-dir, got %d stderr=%s", code, errBuf.String())
	}

	// Negative --top exits 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "score", "--repo", repo, "--top", "-1"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on negative --top, got %d stderr=%s", code, errBuf.String())
	}

	// 0-node repo prints written path cleanly.
	emptyRepo := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "score", "--repo", emptyRepo, "--write"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs score empty repo failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "docs score: 0 nodes scored -> ") {
		t.Fatalf("expected 0-node written output path, got:\n%s", out.String())
	}

	// Malformed .opskit.yaml fails honestly with exit 1.
	badCfgRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(badCfgRepo, ".opskit.yaml"), []byte("profile: [invalid\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "graph", "--repo", badCfgRepo}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on malformed .opskit.yaml, got %d stderr=%s", code, errBuf.String())
	}

	// Custom docs.roots declared in .opskit.yaml is respected by docs graph & score.
	customRepo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(customRepo, "kb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customRepo, ".opskit.yaml"), []byte("profile: standard\nversion: 1\ndocs:\n  roots:\n    - kb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customRepo, "kb", "index.md"), []byte("---\nname: kb-index\ntitle: KB\npurpose: Knowledge base\nstatus: canonical\n---\n\n# KB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"docs", "score", "--repo", customRepo, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("docs score custom roots failed: code=%d stderr=%s", code, errBuf.String())
	}
	var customScore doclint.ScoreReport
	if err := unmarshalEnvelopeData(out.Bytes(), &customScore); err != nil {
		t.Fatalf("decode custom score JSON: %v", err)
	}
	if customScore.NodesScored != 1 || customScore.TopSlug != "kb-index" {
		t.Fatalf("expected kb-index from custom docs.roots, got %+v", customScore)
	}
}
