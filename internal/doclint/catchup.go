package doclint

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var reSlugReplace = regexp.MustCompile(`[^a-z0-9._-]+`)

// CatchupAudit performs a read-only inspection surfacing docs missing frontmatter,
// incomplete frontmatter contracts, dead wikilinks, zero-inlink orphan docs, and llms.txt freshness.
func CatchupAudit(repoRoot string, opts LintOptions) (CatchupReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return CatchupReport{}, err
	}
	docs, roots, err := ScanDocs(absRoot, opts.Roots)
	if err != nil {
		return CatchupReport{}, err
	}

	rep := CatchupReport{
		RepoRoot:     absRoot,
		Roots:        roots,
		ScannedFiles: len(docs),
	}

	idx := buildDocIndex(docs)
	inlinks := make(map[string]int, len(docs))

	for _, d := range docs {
		if !d.HasFrontmatter {
			sugSlug := suggestSlug(d.RelPath)
			sugTitle := nonEmptyStr(d.HeadingTitle, strings.ReplaceAll(sugSlug, "-", " "))
			rep.MissingFrontmatter = append(rep.MissingFrontmatter, CatchupCandidate{
				RelPath:        d.RelPath,
				Status:         "missing_frontmatter",
				SuggestedName:  sugSlug,
				SuggestedTitle: sugTitle,
			})
		} else if len(d.ContractErrors) > 0 {
			sugSlug := nonEmptyStr(d.Frontmatter.Name, suggestSlug(d.RelPath))
			sugTitle := nonEmptyStr(d.Frontmatter.Title, nonEmptyStr(d.HeadingTitle, strings.ReplaceAll(sugSlug, "-", " ")))
			rep.IncompleteFrontmatter = append(rep.IncompleteFrontmatter, CatchupCandidate{
				RelPath:        d.RelPath,
				Status:         "incomplete_frontmatter",
				SuggestedName:  sugSlug,
				SuggestedTitle: sugTitle,
				Issues:         append([]string(nil), d.ContractErrors...),
			})
		} else if d.Frontmatter.IsCanonical() {
			rep.CanonicalCount++
		}

		for _, wl := range d.Wikilinks {
			if wl.Target == "" || !idx.targets[wl.Target] {
				rep.DeadLinks = append(rep.DeadLinks, wl)
				continue
			}
			if dstRel, ok := idx.aliasToRel[wl.Target]; ok && dstRel != d.RelPath {
				inlinks[dstRel]++
			}
		}

		srcDir := path.Dir(d.RelPath)
		for _, ml := range d.MarkdownLinks {
			if dstRel, ok := resolveMDLinkTarget(srcDir, ml.Target, idx.pathToRel); ok && dstRel != d.RelPath {
				inlinks[dstRel]++
			}
		}
		for _, sup := range []string{d.Frontmatter.Supersedes, d.Frontmatter.SupersededBy} {
			if s := strings.ToLower(strings.TrimSpace(sup)); s != "" {
				if dstRel, ok := idx.aliasToRel[s]; ok && dstRel != d.RelPath {
					inlinks[dstRel]++
				}
			}
		}
	}

	for _, d := range docs {
		if inlinks[d.RelPath] == 0 {
			rep.OrphanDocs = append(rep.OrphanDocs, d.RelPath)
		}
	}
	sort.Strings(rep.OrphanDocs)

	llmsPath := filepath.Join(absRoot, DefaultLLMsOutputRelPath)
	if _, statErr := os.Stat(llmsPath); os.IsNotExist(statErr) {
		rep.LLMsTxtStatus = "missing"
	} else {
		llmsRes, gerr := GenerateLLMsTxt(absRoot, LLMsOptions{
			Roots:      opts.Roots,
			Check:      true,
			AllowEmpty: true,
		})
		if gerr != nil || llmsRes.Changed {
			rep.LLMsTxtStatus = "stale"
		} else {
			rep.LLMsTxtStatus = "current"
		}
	}

	return rep, nil
}

func suggestSlug(relPath string) string {
	base := strings.TrimSuffix(path.Base(relPath), path.Ext(relPath))
	lower := strings.ToLower(strings.TrimSpace(base))
	slug := reSlugReplace.ReplaceAllString(lower, "-")
	slug = strings.Trim(slug, "._-")
	if slug == "readme" || slug == "index" {
		parent := path.Base(path.Dir(relPath))
		if parent != "." && parent != "/" && parent != "" {
			slug = strings.ToLower(parent) + "-" + slug
		}
	}
	if slug == "" || !reValidSlug.MatchString(slug) {
		return "doc-" + slug
	}
	return slug
}
