package syncer

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const (
	publicRepoBlockStart = "# ops-kit (public_repo)"
	publicRepoBlockEnd   = "# end ops-kit (public_repo)"
	repoKitLockEntry     = ".opskit/kit.lock"
	repoLocalRulesEntry  = ".opskit/local-rules/"
	repoLocalSkillsEntry = ".opskit/local-skills/"
	repoLocalAgentsEntry = ".opskit/local-agents/"
	// repoTempLine keeps every temporary file opskit writes (atomicfile's ".opskit-tmp-" prefix) out
	// of git, in any folder: one left by an interrupted write holds the text it was writing. It is
	// opskit's own prefix, so the line hides nothing of the person's. A pattern line, unlike the rest.
	repoTempLine = ".opskit-tmp-*"
)

// EnsurePublicRepoExcludes idempotently updates <git-dir>/info/exclude (never .gitignore)
// with a managed `# ops-kit (public_repo)` block listing `.opskit/kit.lock`,
// `.opskit/local-rules/`, `.opskit/local-skills/`, and any provided repo-local generated entries.
func EnsurePublicRepoExcludes(repoRoot string, entries []string, dryRun bool) (bool, error) {
	return EnsureRepoExcludes(repoRoot, entries, true, dryRun)
}

// EnsureRepoExcludes idempotently updates <git-dir>/info/exclude (never .gitignore)
// with a managed `# ops-kit (public_repo)` block listing `.opskit/kit.lock`, any
// provided repo-local generated entries, and (when excludeLocalAuthored is true)
// `.opskit/local-rules/` and `.opskit/local-skills/`.
func EnsureRepoExcludes(repoRoot string, entries []string, excludeLocalAuthored bool, dryRun bool) (bool, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return false, nil
	}
	gitDir, ok, err := resolveGitExcludeDir(repoRoot)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}

	excludePath := filepath.Join(gitDir, "info", "exclude")
	var existing []byte
	raw, err := os.ReadFile(excludePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("read %s: %w", excludePath, err)
		}
	} else {
		existing = raw
	}

	desired := normalizeExcludeEntries(entries, excludeLocalAuthored)
	rendered := renderPublicRepoExclude(existing, desired)

	if bytes.Equal(existing, rendered) {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	if err := atomicfile.WriteAtomic(excludePath, rendered, 0o644, atomicfile.WriteOptions{}); err != nil {
		return false, fmt.Errorf("write %s: %w", excludePath, err)
	}
	return true, nil
}

func resolveGitExcludeDir(repoRoot string) (string, bool, error) {
	return repos.ResolveGitCommonDir(repoRoot)
}

func normalizeExcludeEntries(entries []string, excludeLocalAuthored bool) []string {
	seen := map[string]struct{}{
		repoKitLockEntry: {},
	}
	if excludeLocalAuthored {
		seen[repoLocalRulesEntry] = struct{}{}
		seen[repoLocalSkillsEntry] = struct{}{}
		seen[repoLocalAgentsEntry] = struct{}{}
	}
	for _, raw := range entries {
		norm := paths.NormalizeLockKey(raw)
		if norm == "" || strings.HasPrefix(norm, "../") || norm == ".." {
			continue
		}
		seen[norm] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, len(keys), len(keys)+1)
	for i, k := range keys {
		out[i] = excludeLine(k)
	}
	return append(out, repoTempLine)
}

// excludeLine is key as an exclude line that matches exactly that path from the top of the
// repository and nothing else: anchored with a leading "/" (so a leading "#" or "!" is a name, not
// a comment or a negation), with every character git reads as a pattern (\ [ ] * ?) and every
// trailing space escaped.
func excludeLine(key string) string {
	var b strings.Builder
	b.WriteByte('/')
	trail := len(strings.TrimRight(key, " "))
	for i, r := range key {
		if strings.ContainsRune(`\[]*?`, r) || (r == ' ' && i >= trail) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func renderPublicRepoExclude(existing []byte, desired []string) []byte {
	norm := string(atomicfile.NormalizeLF(existing))
	var lines []string
	if norm != "" {
		lines = strings.Split(strings.TrimSuffix(norm, "\n"), "\n")
	}

	// Find existing managed block if present.
	startIdx := -1
	endIdx := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == publicRepoBlockStart {
			startIdx = i
			for j := i + 1; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if t == publicRepoBlockEnd {
					endIdx = j
					break
				}
				if t == "" || strings.HasPrefix(t, "#") {
					endIdx = j - 1
					break
				}
			}
			if endIdx < startIdx {
				endIdx = len(lines) - 1
			}
			break
		}
	}

	// Gather existing non-empty entries outside the managed block to avoid duplication.
	outsideSet := make(map[string]struct{})
	for i, line := range lines {
		if startIdx >= 0 && i >= startIdx && i <= endIdx {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		outsideSet[trimmed] = struct{}{}
	}

	var blockEntries []string
	for _, entry := range desired {
		if _, existsOutside := outsideSet[entry]; !existsOutside {
			blockEntries = append(blockEntries, entry)
		}
	}

	var block []string
	if len(blockEntries) > 0 {
		block = append(block, publicRepoBlockStart)
		block = append(block, blockEntries...)
		block = append(block, publicRepoBlockEnd)
	}

	var outLines []string
	if startIdx >= 0 {
		outLines = append(outLines, lines[:startIdx]...)
		outLines = append(outLines, block...)
		if endIdx+1 < len(lines) {
			outLines = append(outLines, lines[endIdx+1:]...)
		}
	} else {
		outLines = append(outLines, lines...)
		if len(block) > 0 {
			if len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) != "" {
				outLines = append(outLines, "")
			}
			outLines = append(outLines, block...)
		}
	}

	if len(outLines) == 0 {
		return nil
	}
	return []byte(strings.Join(outLines, "\n") + "\n")
}
