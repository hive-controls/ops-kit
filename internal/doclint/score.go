package doclint

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"
)

const (
	scoreDamping              = 0.85
	scoreIterations           = 25
	scoreCanonBonus           = 2.0
	scoreScopeBonusHive       = 1.5
	scoreScopeBonusKitBase    = 1.0
	scoreScopeBonusColonyClus = 0.75
	scoreStatusMultDraft      = 0.8
	scoreStatusMultDampened   = 0.4
	scoreEdgeWeightSupersedes = 1.5
	scoreEdgeWeightProse      = 1.0
	scoreEdgeWeightRefs       = 0.5
)

// ScoreRepo builds a fresh doc-link graph from repoRoot and computes deterministic
// personalized PageRank link-value scores across all tracked doc nodes.
// When writing artifacts, nodes.tsv, edges.tsv, and scores.tsv are written together
// only after scoring succeeds cleanly.
func ScoreRepo(repoRoot string, opts ScoreOptions) (ScoreReport, error) {
	graph, err := BuildGraph(repoRoot, GraphOptions{
		Roots: opts.Roots,
	})
	if err != nil {
		return ScoreReport{}, err
	}
	rep, err := ScoreGraph(graph)
	if err != nil {
		return ScoreReport{}, err
	}
	if opts.Write || strings.TrimSpace(opts.OutDir) != "" {
		outDir, rerr := resolveRepoPath(graph.RepoRoot, nonEmptyStr(opts.OutDir, DefaultGraphRelDir))
		if rerr != nil {
			return ScoreReport{}, fmt.Errorf("invalid score out_dir: %w", rerr)
		}
		if err := writeGraphTSVs(graph.RepoRoot, outDir, graph); err != nil {
			return ScoreReport{}, err
		}
		if err := writeScoresTSV(graph.RepoRoot, outDir, rep); err != nil {
			return ScoreReport{}, err
		}
		rep.Written = true
		rep.OutDir = outDir
	}
	return rep, nil
}

// ScoreGraph computes deterministic personalized PageRank link-value scores over g.
// Nodes and edges are processed strictly by deterministic slice order (never map
// iteration order) so output is byte-identical across runs and operating systems.
func ScoreGraph(g GraphReport) (ScoreReport, error) {
	rep := ScoreReport{
		RepoRoot: g.RepoRoot,
		Roots:    g.Roots,
		Entries:  []ScoreEntry{},
	}
	n := len(g.Nodes)
	if n == 0 {
		return rep, nil
	}

	nodes := make([]GraphNode, n)
	copy(nodes, g.Nodes)
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].Slug < nodes[j].Slug
	})

	idxBySlug := make(map[string]int, n)
	priors := make([]float64, n)
	sumPrior := 0.0
	for i, node := range nodes {
		idxBySlug[strings.ToLower(node.Slug)] = i
		p := computeNodePrior(node)
		priors[i] = p
		sumPrior += p
	}

	type weightedEdge struct {
		src int
		tgt int
		w   float64
	}
	type pairKey struct {
		src int
		tgt int
	}
	seenSupersession := make(map[pairKey]bool)
	outSum := make([]float64, n)
	var edges []weightedEdge
	for _, e := range g.Edges {
		if !e.Resolved {
			continue
		}
		si, sOK := idxBySlug[strings.ToLower(e.Source)]
		ti, tOK := idxBySlug[strings.ToLower(e.Target)]
		if !sOK || !tOK || si == ti {
			continue
		}
		pSrc, pTgt := si, ti
		if e.Kind == "supersedes" {
			// A newer doc declaring `supersedes: old` transfers endorsement from old -> newer replacement,
			// never boosting the deprecated target.
			pSrc, pTgt = ti, si
		}
		if e.Kind == "supersedes" || e.Kind == "superseded_by" {
			pk := pairKey{src: pSrc, tgt: pTgt}
			if seenSupersession[pk] {
				continue
			}
			seenSupersession[pk] = true
		}
		w := computeEdgeWeight(e)
		edges = append(edges, weightedEdge{src: pSrc, tgt: pTgt, w: w})
		outSum[pSrc] += w
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].src != edges[j].src {
			return edges[i].src < edges[j].src
		}
		if edges[i].tgt != edges[j].tgt {
			return edges[i].tgt < edges[j].tgt
		}
		return edges[i].w < edges[j].w
	})

	teleport := make([]float64, n)
	score := make([]float64, n)
	nextScore := make([]float64, n)
	for i := range n {
		teleport[i] = priors[i] / sumPrior
		score[i] = teleport[i]
	}

	for range scoreIterations {
		danglingMass := 0.0
		for i := range n {
			if outSum[i] == 0 {
				danglingMass += score[i]
			}
		}
		baseFactor := (1.0 - scoreDamping) + scoreDamping*danglingMass
		for i := range n {
			nextScore[i] = teleport[i] * baseFactor
		}
		for _, e := range edges {
			nextScore[e.tgt] += scoreDamping * score[e.src] * (e.w / outSum[e.src])
		}
		copy(score, nextScore)
	}

	total := 0.0
	for i := range n {
		total += score[i]
	}
	mean := total / float64(n)

	inbound := make([]float64, n)
	for _, e := range edges {
		inbound[e.tgt] += e.w * (score[e.src] / mean)
	}

	entries := make([]ScoreEntry, n)
	for i, node := range nodes {
		entries[i] = ScoreEntry{
			Slug:            node.Slug,
			Prior:           round4(priors[i]),
			Score:           round4(score[i] / mean),
			InboundWeighted: round4(inbound[i]),
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Score != entries[j].Score {
			return entries[i].Score > entries[j].Score
		}
		return entries[i].Slug < entries[j].Slug
	})
	for i := range entries {
		entries[i].Rank = i + 1
	}

	rep.NodesScored = len(entries)
	rep.Entries = entries
	if len(entries) > 0 {
		rep.TopSlug = entries[0].Slug
		rep.TopScore = entries[0].Score
	}
	return rep, nil
}

func computeNodePrior(n GraphNode) float64 {
	cb := 0.0
	if n.Canonical {
		cb = scoreCanonBonus
	}
	sb := 0.0
	switch strings.ToLower(strings.TrimSpace(n.Scope)) {
	case "hive":
		sb = scoreScopeBonusHive
	case "kit-baseline":
		sb = scoreScopeBonusKitBase
	case "colony-cluster":
		sb = scoreScopeBonusColonyClus
	}
	sm := 1.0
	switch strings.ToLower(strings.TrimSpace(n.Status)) {
	case "draft":
		sm = scoreStatusMultDraft
	case "superseded", "archived", "deprecated":
		sm = scoreStatusMultDampened
	}
	return (1.0 + cb + sb) * sm
}

func computeEdgeWeight(e GraphEdge) float64 {
	if e.Kind == "supersedes" || e.Kind == "superseded_by" {
		return scoreEdgeWeightSupersedes
	}
	if e.Context == "refs" {
		return scoreEdgeWeightRefs
	}
	return scoreEdgeWeightProse
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

func writeScoresTSV(absRoot, outDir string, rep ScoreReport) error {
	var buf strings.Builder
	for _, e := range rep.Entries {
		fmt.Fprintf(&buf, "%s\t%.4f\t%.4f\t%.4f\t%d\n",
			sanitizeTSV(e.Slug),
			e.Prior,
			e.Score,
			e.InboundWeighted,
			e.Rank,
		)
	}
	if err := writeRepoFileNoSymlink(absRoot, filepath.Join(outDir, "scores.tsv"), []byte(buf.String()), 0o644); err != nil {
		return fmt.Errorf("write scores.tsv: %w", err)
	}
	return nil
}
