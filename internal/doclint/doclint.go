package doclint

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// DefaultRoots lists standard documentation directories scanned by opskit docs.
var DefaultRoots = []string{"docs", "design", "playbook"}

// DefaultBaselineRelPath is the default dead-link ratchet baseline path inside a repo.
const DefaultBaselineRelPath = ".opskit/wiki-lint-baseline.txt"

// DefaultGraphRelDir is the default harness-neutral directory for derived doc-link-graph TSV artifacts.
const DefaultGraphRelDir = ".opskit/doc-link-graph"

var (
	reValidSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	reWikilink  = regexp.MustCompile(`\[\[([^\[\]\n]+)\]\]`)
	reMDLink    = regexp.MustCompile(`\]\(([^)\n]+)\)`)
	reHeading   = regexp.MustCompile(`^[ \t]*#+[ \t]+(.+)$`)
	reListItem  = regexp.MustCompile(`^[ \t]*(?:[-*]|[0-9]+[.)])[ \t]+`)
	skipDirs    = map[string]bool{
		".git":         true,
		"node_modules": true,
		"vendor":       true,
		".opskit":      true,
		"archive":      true,
	}
)

// ScanDocs walks configured roots under repoRoot (skipping missing roots, symlinks,
// and excluded directories) and parses frontmatter + wikilinks without modifying disk.
func ScanDocs(repoRoot string, roots []string) ([]DocInfo, []string, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return nil, nil, fmt.Errorf("resolve repo root %q: %w", repoRoot, err)
	}
	useRoots := roots
	if len(useRoots) == 0 {
		useRoots = DefaultRoots
	}

	seenRel := make(map[string]bool)
	var cleanRoots []string
	for _, r := range useRoots {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			continue
		}
		if filepath.IsAbs(trimmed) {
			return nil, nil, fmt.Errorf("docs root %q must be repository-relative", r)
		}
		norm := filepath.ToSlash(filepath.Clean(trimmed))
		if norm == ".." || strings.HasPrefix(norm, "../") {
			return nil, nil, fmt.Errorf("docs root %q escapes repository root", r)
		}
		if !seenRel[norm] {
			seenRel[norm] = true
			cleanRoots = append(cleanRoots, norm)
		}
	}
	sort.Strings(cleanRoots)

	seenFiles := make(map[string]bool)
	var docs []DocInfo
	var existingRoots []string

	for _, r := range cleanRoots {
		rootAbs := filepath.Join(absRoot, filepath.FromSlash(r))
		if err := paths.RejectSymlinks(absRoot, rootAbs); err != nil {
			continue
		}
		info, err := os.Lstat(rootAbs)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		existingRoots = append(existingRoots, r)

		if err := filepath.WalkDir(rootAbs, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			linfo, lerr := os.Lstat(p)
			if lerr != nil {
				return lerr
			}
			if linfo.Mode()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if p != rootAbs && skipDirs[d.Name()] {
					return fs.SkipDir
				}
				return nil
			}
			if !strings.EqualFold(filepath.Ext(d.Name()), ".md") {
				return nil
			}
			relOS, rerr := filepath.Rel(absRoot, p)
			if rerr != nil {
				return rerr
			}
			relSlash := filepath.ToSlash(relOS)
			if seenFiles[relSlash] {
				return nil
			}
			seenFiles[relSlash] = true

			raw, rerr := os.ReadFile(p)
			if rerr != nil {
				return fmt.Errorf("read %s: %w", relSlash, rerr)
			}
			docs = append(docs, parseDoc(relSlash, p, string(raw)))
			return nil
		}); err != nil {
			return nil, nil, fmt.Errorf("walk docs root %s: %w", r, err)
		}
	}

	sort.Slice(docs, func(i, j int) bool {
		return docs[i].RelPath < docs[j].RelPath
	})
	return docs, existingRoots, nil
}

func parseDoc(relPath, absPath, raw string) DocInfo {
	info := DocInfo{
		RelPath: relPath,
		AbsPath: absPath,
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")

	fmBody, body, startLine, hasFM, fmErr := splitFrontmatter(norm)
	info.HasFrontmatter = hasFM
	if fmErr != "" {
		info.ParseError = fmErr
		info.ContractErrors = append(info.ContractErrors, fmt.Sprintf("%s: %s", relPath, fmErr))
	} else if hasFM {
		var fm Frontmatter
		if err := yaml.Unmarshal([]byte(fmBody), &fm); err != nil {
			info.ParseError = err.Error()
			info.ContractErrors = append(info.ContractErrors, fmt.Sprintf("%s: parse YAML frontmatter: %v", relPath, err))
		} else {
			fm.Name = strings.TrimSpace(fm.Name)
			fm.Title = strings.TrimSpace(fm.Title)
			fm.Purpose = strings.TrimSpace(fm.Purpose)
			fm.Status = strings.TrimSpace(fm.Status)
			fm.Kind = strings.TrimSpace(fm.Kind)
			fm.Scope = strings.TrimSpace(fm.Scope)
			fm.Archetype = strings.TrimSpace(fm.Archetype)
			fm.Supersedes = strings.TrimSpace(fm.Supersedes)
			fm.SupersededBy = strings.TrimSpace(fm.SupersededBy)
			info.Frontmatter = fm
			info.ContractErrors = append(info.ContractErrors, validateContract(relPath, fm)...)
		}
	}

	info.HeadingTitle = extractFirstHeading(body)
	wlinks, mdlinks := extractBodyLinks(relPath, body, startLine)
	info.Wikilinks = wlinks
	info.MarkdownLinks = mdlinks
	return info
}

func splitFrontmatter(norm string) (fmBody, body string, bodyStartLine int, hasFM bool, parseErr string) {
	if !strings.HasPrefix(norm, "---\n") {
		return "", norm, 1, false, ""
	}
	rest := norm[4:]
	if idx := strings.Index(rest, "\n---\n"); idx >= 0 {
		fmBody = rest[:idx]
		body = rest[idx+5:]
		// Line 1 is opening ---, fmBody lines + closing --- follow.
		bodyStartLine = 1 + strings.Count(fmBody, "\n") + 2
		return fmBody, body, bodyStartLine, true, ""
	}
	if strings.HasSuffix(rest, "\n---") {
		fmBody = strings.TrimSuffix(rest, "\n---")
		return fmBody, "", 1 + strings.Count(fmBody, "\n") + 2, true, ""
	}
	return "", norm, 1, true, "missing closing --- on YAML frontmatter"
}

func validateContract(relPath string, fm Frontmatter) []string {
	var errs []string
	if fm.Name == "" {
		errs = append(errs, fmt.Sprintf("%s: frontmatter missing required 'name'", relPath))
	} else if !reValidSlug.MatchString(fm.Name) {
		errs = append(errs, fmt.Sprintf("%s: frontmatter name %q must match ^[a-z0-9][a-z0-9._-]*$", relPath, fm.Name))
	}
	if fm.Title == "" {
		errs = append(errs, fmt.Sprintf("%s: frontmatter missing required 'title'", relPath))
	}
	if fm.Purpose == "" {
		errs = append(errs, fmt.Sprintf("%s: frontmatter missing required 'purpose'", relPath))
	}
	if fm.Canonical != nil && *fm.Canonical && fm.Status != "" && !strings.EqualFold(fm.Status, "canonical") {
		errs = append(errs, fmt.Sprintf("%s: canonical: true conflicts with status: %q", relPath, fm.Status))
	}
	if strings.EqualFold(fm.Status, "canonical") && fm.Canonical != nil && !*fm.Canonical {
		errs = append(errs, fmt.Sprintf("%s: status: canonical conflicts with canonical: false", relPath))
	}
	return errs
}

func extractFirstHeading(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
		}
	}
	return ""
}

// ForEachProseLine iterates over non-fenced lines in markdown body (starting at startLine),
// stripping inline backtick code spans before invoking fn.
func ForEachProseLine(body string, startLine int, fn func(lineNum int, strippedLine string)) {
	if strings.TrimSpace(body) == "" || fn == nil {
		return
	}
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	inFence := false
	var fenceChar byte
	fenceLen := 0

	for i, line := range lines {
		lineNum := startLine + i
		trimmed := strings.TrimLeft(line, " \t")
		if !inFence {
			if fc, fl, ok := parseFenceOpen(trimmed); ok {
				inFence = true
				fenceChar = fc
				fenceLen = fl
				continue
			}
		} else {
			if isFenceClose(trimmed, fenceChar, fenceLen) {
				inFence = false
			}
			continue
		}
		fn(lineNum, stripInlineCodeSpans(line))
	}
}

func extractBodyLinks(relPath, body string, startLine int) ([]WikilinkRef, []MarkdownLinkRef) {
	var wrefs []WikilinkRef
	var mrefs []MarkdownLinkRef
	var heading string

	ForEachProseLine(body, startLine, func(lineNum int, stripped string) {
		if hm := reHeading.FindStringSubmatch(stripped); len(hm) >= 2 {
			heading = strings.TrimSpace(hm[1])
		}
		ctx := "prose"
		if reListItem.MatchString(stripped) && isRefsHeading(heading) {
			ctx = "refs"
		}

		for _, m := range reWikilink.FindAllStringSubmatch(stripped, -1) {
			if len(m) < 2 {
				continue
			}
			wrefs = append(wrefs, WikilinkRef{
				File:    relPath,
				Line:    lineNum,
				Raw:     m[0],
				Target:  normalizeWikilinkTarget(m[1]),
				Context: ctx,
			})
		}

		for _, m := range reMDLink.FindAllStringSubmatch(stripped, -1) {
			if len(m) < 2 {
				continue
			}
			target := normalizeMDLinkTarget(m[1])
			if target == "" {
				continue
			}
			mrefs = append(mrefs, MarkdownLinkRef{
				File:    relPath,
				Line:    lineNum,
				Raw:     m[0],
				Target:  target,
				Context: ctx,
			})
		}
	})
	return wrefs, mrefs
}

func isRefsHeading(heading string) bool {
	lower := strings.ToLower(heading)
	return strings.Contains(lower, "reference") ||
		strings.Contains(lower, "related") ||
		strings.Contains(lower, "cross-ref") ||
		strings.Contains(lower, "see also")
}

func normalizeMDLinkTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip optional markdown title suffix `path.md "title"` and angle brackets `<path.md>`.
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end > 1 {
			s = strings.TrimSpace(s[1:end])
		}
	} else if sp := strings.IndexAny(s, " \t"); sp > 0 {
		s = strings.TrimSpace(s[:sp])
	}
	if before, _, hasFrag := strings.Cut(s, "#"); hasFrag {
		s = strings.TrimSpace(before)
	}
	lower := strings.ToLower(s)
	if s == "" || strings.Contains(s, "://") || strings.HasPrefix(lower, "mailto:") {
		return ""
	}
	if !strings.HasSuffix(lower, ".md") {
		return ""
	}
	return strings.ReplaceAll(s, `\`, "/")
}

func parseFenceOpen(trimmed string) (byte, int, bool) {
	if len(trimmed) < 3 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	if ch == '`' && strings.ContainsRune(trimmed[n:], '`') {
		// Inline code span starting with ``` on one line, not a fenced block.
		return 0, 0, false
	}
	return ch, n, true
}

func isFenceClose(trimmed string, fc byte, minLen int) bool {
	if len(trimmed) < minLen {
		return false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == fc {
		n++
	}
	if n < minLen {
		return false
	}
	return strings.TrimSpace(trimmed[n:]) == ""
}

func stripInlineCodeSpans(line string) string {
	var out strings.Builder
	out.Grow(len(line))
	i := 0
	for i < len(line) {
		if line[i] != '`' {
			out.WriteByte(line[i])
			i++
			continue
		}
		tickCount := 0
		for i+tickCount < len(line) && line[i+tickCount] == '`' {
			tickCount++
		}
		needle := strings.Repeat("`", tickCount)
		closeIdx := -1
		searchFrom := i + tickCount
		for searchFrom < len(line) {
			idx := strings.Index(line[searchFrom:], needle)
			if idx < 0 {
				break
			}
			cand := searchFrom + idx
			// Require exact tickCount run (not part of a longer run).
			after := cand + tickCount
			beforeOK := cand == searchFrom || line[cand-1] != '`'
			afterOK := after >= len(line) || line[after] != '`'
			if beforeOK && afterOK {
				closeIdx = cand
				break
			}
			searchFrom = cand + tickCount
		}
		if closeIdx >= 0 {
			out.WriteByte(' ')
			i = closeIdx + tickCount
			continue
		}
		out.WriteString(needle)
		i += tickCount
	}
	return out.String()
}

func normalizeWikilinkTarget(inner string) string {
	s := strings.TrimSpace(inner)
	if before, _, hasPipe := strings.Cut(s, "|"); hasPipe {
		s = before
	}
	if before, _, hasAnchor := strings.Cut(s, "#"); hasAnchor {
		s = before
	}
	s = strings.TrimSpace(strings.ReplaceAll(s, `\`, "/"))
	s = strings.TrimPrefix(s, "./")
	if strings.HasSuffix(strings.ToLower(s), ".md") {
		s = s[:len(s)-3]
	}
	s = path.Clean(s)
	if s == "." {
		return ""
	}
	return strings.ToLower(s)
}

type docIndex struct {
	targets         map[string]bool
	aliasToRel      map[string]string
	aliasToSlug     map[string]string
	pathToSlug      map[string]string
	pathToRel       map[string]string
	duplicateErrors []string
}

func buildDocIndex(docs []DocInfo) docIndex {
	idx := docIndex{
		targets:     make(map[string]bool, len(docs)*3),
		aliasToRel:  make(map[string]string, len(docs)*3),
		aliasToSlug: make(map[string]string, len(docs)*3),
		pathToSlug:  make(map[string]string, len(docs)),
		pathToRel:   make(map[string]string, len(docs)),
	}
	bySlug := make(map[string][]string)

	for _, d := range docs {
		noExt := strings.ToLower(strings.TrimSuffix(d.RelPath, filepath.Ext(d.RelPath)))
		stem := strings.ToLower(strings.TrimSuffix(path.Base(d.RelPath), path.Ext(d.RelPath)))
		idx.targets[noExt] = true
		idx.targets[stem] = true
		idx.aliasToRel[noExt] = d.RelPath
		idx.aliasToRel[stem] = d.RelPath
		idx.pathToRel[strings.ToLower(d.RelPath)] = d.RelPath
		if d.Frontmatter.Name != "" {
			slug := d.Frontmatter.Name
			lowerSlug := strings.ToLower(slug)
			idx.targets[lowerSlug] = true
			idx.aliasToRel[lowerSlug] = d.RelPath
			idx.aliasToSlug[lowerSlug] = slug
			idx.aliasToSlug[noExt] = slug
			if _, exists := idx.aliasToSlug[stem]; !exists {
				idx.aliasToSlug[stem] = slug
			}
			idx.pathToSlug[strings.ToLower(d.RelPath)] = slug
			bySlug[lowerSlug] = append(bySlug[lowerSlug], d.RelPath)
		}
	}

	var slugs []string
	for s, files := range bySlug {
		if len(files) > 1 {
			slugs = append(slugs, s)
		}
	}
	sort.Strings(slugs)
	for _, s := range slugs {
		idx.duplicateErrors = append(idx.duplicateErrors, fmt.Sprintf("duplicate doc slug %q declared in: %s", s, strings.Join(bySlug[s], ", ")))
	}
	return idx
}

// Lint runs contract, duplicate-slug, and [[wikilink]] validation across repoRoot.
func Lint(repoRoot string, opts LintOptions) (LintReport, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return LintReport{}, err
	}
	docs, roots, err := ScanDocs(absRoot, opts.Roots)
	if err != nil {
		return LintReport{}, err
	}

	rep := LintReport{
		RepoRoot:     absRoot,
		Roots:        roots,
		ScannedFiles: len(docs),
	}

	idx := buildDocIndex(docs)
	rep.DuplicateNames = idx.duplicateErrors

	for _, d := range docs {
		if !d.HasFrontmatter {
			rep.MissingFrontmatter = append(rep.MissingFrontmatter, d.RelPath)
		} else {
			rep.TrackedDocs++
			if d.Frontmatter.IsCanonical() && len(d.ContractErrors) == 0 {
				rep.CanonicalDocs++
			}
			rep.ContractErrors = append(rep.ContractErrors, d.ContractErrors...)
		}
		for _, wl := range d.Wikilinks {
			if wl.Target == "" || !idx.targets[wl.Target] {
				rep.DeadLinks = append(rep.DeadLinks, wl)
			}
		}
	}

	baselinePath, err := resolveRepoPath(absRoot, nonEmptyStr(opts.BaselineFile, DefaultBaselineRelPath))
	if err != nil {
		return LintReport{}, fmt.Errorf("invalid baseline_file: %w", err)
	}
	if b, hasBase, bErr := readBaselineCount(baselinePath); bErr != nil {
		return LintReport{}, bErr
	} else if hasBase {
		rep.Baseline = &b
	}

	hardErrs := len(rep.ContractErrors) > 0 || len(rep.DuplicateNames) > 0 ||
		((opts.Strict || opts.RequireFrontmatter) && len(rep.MissingFrontmatter) > 0)

	if opts.UpdateBaseline && !hardErrs {
		deadCount := len(rep.DeadLinks)
		payload := fmt.Sprintf("# opskit docs lint dead-link ratchet baseline\n%d\n", deadCount)
		if err := writeRepoFileNoSymlink(absRoot, baselinePath, []byte(payload), 0o644); err != nil {
			return LintReport{}, fmt.Errorf("write baseline %s: %w", baselinePath, err)
		}
		rep.Baseline = &deadCount
		rep.BaselineUpdated = true
		rep.Passed = true
		return rep, nil
	}

	if hardErrs {
		rep.Passed = false
		return rep, nil
	}
	if opts.Strict {
		rep.Passed = len(rep.DeadLinks) == 0
		return rep, nil
	}
	if rep.Baseline != nil {
		rep.Passed = len(rep.DeadLinks) <= *rep.Baseline
		return rep, nil
	}
	rep.Passed = len(rep.DeadLinks) == 0
	return rep, nil
}

func resolveRepoPath(absRoot, relOrPath string) (string, error) {
	cleaned := strings.TrimSpace(relOrPath)
	if cleaned == "" {
		return "", fmt.Errorf("empty path")
	}
	rawCandidate := filepath.FromSlash(cleaned)
	if _, err := paths.ContainPath(absRoot, rawCandidate); err != nil {
		return "", fmt.Errorf("path %q escapes repo root: %w", relOrPath, err)
	}
	candidate := rawCandidate
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(absRoot, candidate)
	}
	candidate = filepath.Clean(candidate)
	if err := paths.RejectSymlinks(absRoot, candidate); err != nil {
		return "", fmt.Errorf("path %q traverses symlink: %w", relOrPath, err)
	}
	return candidate, nil
}

func writeRepoFileNoSymlink(absRoot, targetPath string, data []byte, mode os.FileMode) error {
	candidate, err := resolveRepoPath(absRoot, targetPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(candidate), 0o755); err != nil {
		return fmt.Errorf("create parent dir: %w", err)
	}
	return atomicfile.WriteAtomic(candidate, data, mode, atomicfile.WriteOptions{})
}

func readBaselineCount(p string) (int, bool, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("read baseline %s: %w", p, err)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		val, perr := strconv.Atoi(trimmed)
		if perr != nil || val < 0 {
			return 0, false, fmt.Errorf("invalid baseline count %q in %s", trimmed, p)
		}
		return val, true, nil
	}
	return 0, false, nil
}

func nonEmptyStr(v, fallback string) string {
	if s := strings.TrimSpace(v); s != "" {
		return s
	}
	return fallback
}
