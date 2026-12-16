package doclint

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// BuildGraph constructs the derived doc-link graph (nodes + deduplicated edges)
// from repository docs carrying `name:` frontmatter, reusing ScanDocs and
// buildDocIndex as the single source of truth shared with Lint and CatchupAudit.
func BuildGraph(repoRoot string, opts GraphOptions) (GraphReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return GraphReport{}, fmt.Errorf("resolve repo root %q: %w", repoRoot, err)
	}
	docs, roots, err := ScanDocs(absRoot, opts.Roots)
	if err != nil {
		return GraphReport{}, err
	}

	rep := GraphReport{
		RepoRoot: absRoot,
		Roots:    roots,
		Nodes:    []GraphNode{},
		Edges:    []GraphEdge{},
	}

	idx := buildDocIndex(docs)
	if len(idx.duplicateErrors) > 0 {
		return GraphReport{}, fmt.Errorf("cannot build doc-link graph with duplicate slugs: %s", strings.Join(idx.duplicateErrors, "; "))
	}
	seenNode := make(map[string]bool, len(docs))

	for _, d := range docs {
		slug := strings.TrimSpace(d.Frontmatter.Name)
		if slug == "" {
			continue
		}
		if !reValidSlug.MatchString(slug) {
			return GraphReport{}, fmt.Errorf("%s: invalid frontmatter slug %q (must match ^[a-z0-9][a-z0-9._-]*$)", d.RelPath, slug)
		}
		lowerSlug := strings.ToLower(slug)
		if !seenNode[lowerSlug] {
			seenNode[lowerSlug] = true
			rep.Nodes = append(rep.Nodes, GraphNode{
				Slug:      slug,
				RelPath:   d.RelPath,
				Canonical: d.Frontmatter.IsCanonical(),
				Scope:     d.Frontmatter.Scope,
				Status:    d.Frontmatter.Status,
				Archetype: d.Frontmatter.Archetype,
			})
		}
	}

	sort.Slice(rep.Nodes, func(i, j int) bool {
		return rep.Nodes[i].Slug < rep.Nodes[j].Slug
	})

	type edgeKey struct {
		source string
		target string
		kind   string
	}
	seenEdgeIdx := make(map[edgeKey]int)
	addEdge := func(src, tgt, kind, ctx string, line int, resolved bool) {
		if src == "" || tgt == "" || strings.EqualFold(src, tgt) {
			return
		}
		k := edgeKey{
			source: strings.ToLower(src),
			target: strings.ToLower(tgt),
			kind:   kind,
		}
		if existingIdx, exists := seenEdgeIdx[k]; exists {
			// Upgrade refs -> prose if the same target is cited in prose elsewhere in the doc.
			if rep.Edges[existingIdx].Context == "refs" && ctx == "prose" {
				rep.Edges[existingIdx].Context = "prose"
				rep.Edges[existingIdx].Line = line
			}
			return
		}
		seenEdgeIdx[k] = len(rep.Edges)
		rep.Edges = append(rep.Edges, GraphEdge{
			Source:   src,
			Target:   tgt,
			Kind:     kind,
			Context:  ctx,
			Line:     line,
			Resolved: resolved,
		})
		switch kind {
		case "wikilink":
			rep.WikilinkCount++
		case "mdlink":
			rep.MDLinkCount++
		case "supersedes", "superseded_by":
			rep.SupersessionCount++
		}
		if !resolved {
			rep.DeadEdges++
		}
	}

	for _, d := range docs {
		src := strings.TrimSpace(d.Frontmatter.Name)
		if src == "" {
			continue
		}
		srcDir := path.Dir(d.RelPath)

		for _, wl := range d.Wikilinks {
			tgtRaw := strings.TrimSpace(wl.Target)
			if tgtRaw == "" {
				continue
			}
			lowerTgt := strings.ToLower(tgtRaw)
			ctx := wl.Context
			if ctx == "" {
				ctx = "prose"
			}
			if canonicalSlug, ok := idx.aliasToSlug[lowerTgt]; ok {
				addEdge(src, canonicalSlug, "wikilink", ctx, wl.Line, true)
				continue
			}
			// Target resolves to a real unscoped/untracked markdown file (not a dead link in Lint,
			// but not a slugged graph node either).
			if idx.targets[lowerTgt] {
				continue
			}
			addEdge(src, tgtRaw, "wikilink", ctx, wl.Line, false)
		}

		for _, ml := range d.MarkdownLinks {
			tgtSlug, ok := resolveMDLinkTarget(srcDir, ml.Target, idx.pathToSlug)
			if !ok {
				rep.SkippedMDTargets++
				continue
			}
			ctx := ml.Context
			if ctx == "" {
				ctx = "prose"
			}
			addEdge(src, tgtSlug, "mdlink", ctx, ml.Line, true)
		}

		for _, sup := range []struct {
			kind string
			val  string
		}{
			{"supersedes", d.Frontmatter.Supersedes},
			{"superseded_by", d.Frontmatter.SupersededBy},
		} {
			val := strings.TrimSpace(sup.val)
			if val == "" {
				continue
			}
			tgtSlug := val
			resolved := false
			if canonicalSlug, ok := idx.aliasToSlug[strings.ToLower(val)]; ok {
				tgtSlug = canonicalSlug
				resolved = true
			}
			addEdge(src, tgtSlug, sup.kind, "fm", 0, resolved)
		}
	}

	sort.Slice(rep.Edges, func(i, j int) bool {
		if rep.Edges[i].Source != rep.Edges[j].Source {
			return rep.Edges[i].Source < rep.Edges[j].Source
		}
		if rep.Edges[i].Target != rep.Edges[j].Target {
			return rep.Edges[i].Target < rep.Edges[j].Target
		}
		if rep.Edges[i].Kind != rep.Edges[j].Kind {
			return rep.Edges[i].Kind < rep.Edges[j].Kind
		}
		return rep.Edges[i].Line < rep.Edges[j].Line
	})

	if opts.Write || strings.TrimSpace(opts.OutDir) != "" {
		outDir, err := resolveRepoPath(absRoot, nonEmptyStr(opts.OutDir, DefaultGraphRelDir))
		if err != nil {
			return GraphReport{}, fmt.Errorf("invalid graph out_dir: %w", err)
		}
		if err := writeGraphTSVs(absRoot, outDir, rep); err != nil {
			return GraphReport{}, err
		}
		rep.Written = true
		rep.OutDir = outDir
	}

	return rep, nil
}

func resolveMDLinkTarget(srcDir, rawTarget string, targetMap map[string]string) (string, bool) {
	cleaned := strings.TrimSpace(strings.ReplaceAll(rawTarget, `\`, "/"))
	if cleaned == "" {
		return "", false
	}

	tryCandidate := func(cand string) (string, bool) {
		norm := path.Clean(strings.TrimPrefix(cand, "/"))
		if norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
			return "", false
		}
		target, ok := targetMap[strings.ToLower(norm)]
		return target, ok
	}

	// Root-anchored `/docs/foo.md` resolves directly against repo root.
	if strings.HasPrefix(cleaned, "/") {
		return tryCandidate(cleaned)
	}
	// Source-relative first, then repo-root-relative.
	if srcDir != "" && srcDir != "." {
		if slug, ok := tryCandidate(path.Join(srcDir, cleaned)); ok {
			return slug, true
		}
	}
	return tryCandidate(cleaned)
}

func writeGraphTSVs(absRoot, outDir string, rep GraphReport) error {
	var nodesBuf strings.Builder
	for _, n := range rep.Nodes {
		canon := ""
		if n.Canonical {
			canon = "true"
		}
		fmt.Fprintf(&nodesBuf, "%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeTSV(n.Slug),
			sanitizeTSV(n.RelPath),
			canon,
			sanitizeTSV(n.Scope),
			sanitizeTSV(n.Status),
			sanitizeTSV(n.Archetype),
		)
	}

	var edgesBuf strings.Builder
	for _, e := range rep.Edges {
		resInt := 0
		if e.Resolved {
			resInt = 1
		}
		fmt.Fprintf(&edgesBuf, "%s\t%s\t%s\t%s\t%d\t%d\n",
			sanitizeTSV(e.Source),
			sanitizeTSV(e.Target),
			sanitizeTSV(e.Kind),
			sanitizeTSV(e.Context),
			e.Line,
			resInt,
		)
	}

	if err := writeRepoFileNoSymlink(absRoot, filepath.Join(outDir, "nodes.tsv"), []byte(nodesBuf.String()), 0o644); err != nil {
		return fmt.Errorf("write nodes.tsv: %w", err)
	}
	if err := writeRepoFileNoSymlink(absRoot, filepath.Join(outDir, "edges.tsv"), []byte(edgesBuf.String()), 0o644); err != nil {
		return fmt.Errorf("write edges.tsv: %w", err)
	}
	return nil
}

func sanitizeTSV(s string) string {
	r := strings.NewReplacer("\t", " ", "\r", "", "\n", " ")
	return r.Replace(s)
}
