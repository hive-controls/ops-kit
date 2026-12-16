package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/doclint"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// NewRulesReachabilityCheck verifies that projected opskit rules and configured
// include_instructions are actually reachable by installed harnesses (for example,
// warning when CLAUDE.md is in preserve_paths without @AGENTS.md).
func NewRulesReachabilityCheck(adapters []harness.HarnessAdapter, target harness.Target, resolver paths.Resolver) Check {
	return CheckFunc{
		CheckID: "rules.reachability",
		Fn: func(ctx context.Context) CheckResult {
			repoRoot := strings.TrimSpace(target.RepoRoot)
			if repoRoot == "" {
				return CheckResult{
					ID:        "rules.reachability",
					Name:      "Rule & Instruction Reachability",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not inside a repository",
				}
			}

			opskitCfg, enrolled, err := loadEffectiveRepoConfig(ctx, repoRoot, resolver)
			if err != nil {
				return CheckResult{
					ID:        "rules.reachability",
					Name:      "Rule & Instruction Reachability",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   err.Error(),
				}
			}
			if !enrolled {
				return CheckResult{
					ID:        "rules.reachability",
					Name:      "Rule & Instruction Reachability",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "repository not enrolled (.opskit.yaml absent)",
				}
			}

			useOverride := harness.UsePublicOverrideRules(harness.IRBundle{Opskit: opskitCfg})
			var fails []string
			var warns []string

			for _, a := range adapters {
				if a == nil || a.Name() != "claude" {
					continue
				}
				det := a.Detect(ctx, target)
				if !det.Installed {
					continue
				}
				if !useOverride && harness.MatchesRepoPreservePath("CLAUDE.md", opskitCfg.PreservePaths) {
					claudePath := filepath.Join(repoRoot, "CLAUDE.md")
					if err := paths.RejectSymlinks(repoRoot, claudePath); err != nil {
						fails = append(fails, fmt.Sprintf("CLAUDE.md symlink rejected: %v", err))
						continue
					}
					raw, rerr := os.ReadFile(claudePath)
					if rerr != nil {
						if os.IsNotExist(rerr) {
							warns = append(warns, "CLAUDE.md is listed in preserve_paths but does not exist; Claude Code will not load opskit rules from AGENTS.md")
						} else {
							fails = append(fails, fmt.Sprintf("read CLAUDE.md: %v", rerr))
						}
						continue
					}
					if !containsClaudeAgentsImport(raw) && !strings.Contains(string(raw), "<!-- opskit:begin -->") {
						warns = append(warns, "CLAUDE.md is preserved without @AGENTS.md; Claude Code will not load opskit rules (add @AGENTS.md to CLAUDE.md, drop CLAUDE.md from preserve_paths, or set projection: local)")
					}
				}
			}

			if len(opskitCfg.IncludeInstructions) > 0 {
				var agentsBlock string
				var agentsChecked bool
				if !useOverride && harness.MatchesRepoPreservePath("AGENTS.md", opskitCfg.PreservePaths) {
					warns = append(warns, "AGENTS.md is in preserve_paths while projection is committed/default; include_instructions cannot be written into AGENTS.md")
				}
				for _, rawInc := range opskitCfg.IncludeInstructions {
					rel := paths.NormalizeLockKey(rawInc)
					if rel == "" {
						continue
					}
					incPath := filepath.Join(repoRoot, filepath.FromSlash(rel))
					if err := paths.RejectSymlinks(repoRoot, incPath); err != nil {
						fails = append(fails, fmt.Sprintf("include_instructions %q symlink rejected: %v", rel, err))
						continue
					}
					if info, serr := os.Stat(incPath); serr != nil || info.IsDir() {
						warns = append(warns, fmt.Sprintf("include_instructions target %q is missing on disk", rel))
						continue
					}
					if strings.EqualFold(rel, "AGENTS.md") {
						continue
					}
					if !useOverride {
						if !agentsChecked {
							agentsChecked = true
							agentsPath := filepath.Join(repoRoot, "AGENTS.md")
							if raw, rerr := os.ReadFile(agentsPath); rerr == nil {
								if blk, ok := harness.ExtractRuleBlock(raw); ok {
									agentsBlock = blk
								}
							}
						}
						if !strings.Contains(agentsBlock, "`"+rel+"`") && !strings.Contains(agentsBlock, rel) {
							warns = append(warns, fmt.Sprintf("include_instructions %q is not yet referenced in AGENTS.md (run `opskit sync`)", rel))
						}
					} else {
						if !anyOverrideFileIncludes(repoRoot, rel) {
							warns = append(warns, fmt.Sprintf("include_instructions %q is not yet inlined into an override file (run `opskit sync`)", rel))
						}
					}
				}
			}

			if len(fails) > 0 {
				return CheckResult{
					ID:        "rules.reachability",
					Name:      "Rule & Instruction Reachability",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fails[0],
					Details:   map[string]any{"errors": fails, "warnings": warns},
				}
			}
			if len(warns) > 0 {
				msg := warns[0]
				if len(warns) > 1 {
					msg += fmt.Sprintf(" (+%d more)", len(warns)-1)
				}
				return CheckResult{
					ID:        "rules.reachability",
					Name:      "Rule & Instruction Reachability",
					Status:    StatusWarn,
					Mechanism: MechPresentInert,
					Message:   msg,
					Hint:      "update CLAUDE.md with @AGENTS.md, adjust preserve_paths/projection, or run `opskit sync`",
					Details:   map[string]any{"warnings": warns},
				}
			}
			msg := "repository rules reachable for active harnesses"
			if len(opskitCfg.IncludeInstructions) > 0 {
				if useOverride {
					msg = fmt.Sprintf("repository rules reachable (%d include_instructions inlined in override mode)", len(opskitCfg.IncludeInstructions))
				} else {
					msg = fmt.Sprintf("repository rules reachable (%d include_instructions referenced in committed AGENTS.md)", len(opskitCfg.IncludeInstructions))
				}
			}
			return CheckResult{
				ID:        "rules.reachability",
				Name:      "Rule & Instruction Reachability",
				Status:    StatusPass,
				Mechanism: MechLive,
				Message:   msg,
			}
		},
	}
}

func loadEffectiveRepoConfig(ctx context.Context, repoRoot string, resolver paths.Resolver) (formats.OpskitConfig, bool, error) {
	var cfg formats.OpskitConfig
	enrolled := false

	opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
	if err := paths.RejectSymlinks(repoRoot, opskitPath); err != nil {
		return cfg, false, fmt.Errorf(".opskit.yaml symlink rejected: %w", err)
	}
	if raw, err := os.ReadFile(opskitPath); err == nil {
		parsed, perr := formats.LoadOpskitYAML(raw)
		if perr != nil {
			return cfg, false, fmt.Errorf("parse .opskit.yaml: %w", perr)
		}
		cfg = parsed
		enrolled = true
	} else if !os.IsNotExist(err) {
		return cfg, false, fmt.Errorf("read .opskit.yaml: %w", err)
	}

	if pPath, err := resolver.ProfilePath(); err == nil && strings.TrimSpace(pPath) != "" {
		if raw, rerr := os.ReadFile(pPath); rerr == nil {
			if prof, perr := formats.LoadProfileYAML(raw); perr == nil {
				if ovs, oerr := overlay.ResolveOverlays(resolver, prof); oerr == nil {
					slug, serr := repos.ResolveProjectSlug(ctx, repoRoot, "")
					if serr != nil {
						return cfg, false, fmt.Errorf("repository overlay config not evaluated: %w", serr)
					}
					if slug != "" {
						if ovRepo, rerr := overlay.LoadRepoOverride(ovs, slug); rerr == nil && ovRepo.Config != nil {
							cfg = overlay.MergeRepoOverrideIntoOpskit(cfg, *ovRepo.Config)
							enrolled = true
						}
					}
				}
			}
		}
	}
	return cfg, enrolled, nil
}

func containsClaudeAgentsImport(raw []byte) bool {
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		for _, tok := range strings.Fields(line) {
			if tok == "@AGENTS.md" {
				return true
			}
		}
	}
	return false
}

func anyOverrideFileIncludes(repoRoot, rel string) bool {
	marker := "<!-- opskit:include " + rel + " -->"
	for _, candidate := range []string{"AGENTS.override.md", "CLAUDE.local.md", ".agents/rules/opskit.md"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(candidate)))
		if err == nil && strings.Contains(string(raw), marker) {
			return true
		}
	}
	return false
}

// NewGitSymlinksCheck inspects the git index for committed or staged 120000 symlinks.
func NewGitSymlinksCheck(repoRoot string, hasRepo bool) Check {
	return CheckFunc{
		CheckID: "git.symlinks",
		Fn: func(_ context.Context) CheckResult {
			trimmedRoot := strings.TrimSpace(repoRoot)
			if !hasRepo || trimmedRoot == "" {
				return CheckResult{
					ID:        "git.symlinks",
					Name:      "Git Index Symlinks",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not inside a repository",
				}
			}
			if err := exec.Command("git", "-C", trimmedRoot, "rev-parse", "--is-inside-work-tree").Run(); err != nil {
				return CheckResult{
					ID:        "git.symlinks",
					Name:      "Git Index Symlinks",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not a git repository",
				}
			}
			out, err := exec.Command("git", "-C", trimmedRoot, "ls-files", "-s", "-z").Output()
			if err != nil {
				return CheckResult{
					ID:        "git.symlinks",
					Name:      "Git Index Symlinks",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("git ls-files -s failed: %v", err),
				}
			}
			var symlinks []string
			for _, rec := range bytes.Split(out, []byte{0}) {
				if len(rec) == 0 {
					continue
				}
				meta, filePath, ok := strings.Cut(string(rec), "\t")
				if !ok {
					continue
				}
				fields := strings.Fields(meta)
				if len(fields) >= 1 && fields[0] == "120000" {
					symlinks = append(symlinks, filepath.ToSlash(filePath))
				}
			}
			if len(symlinks) == 0 {
				return CheckResult{
					ID:        "git.symlinks",
					Name:      "Git Index Symlinks",
					Status:    StatusPass,
					Mechanism: MechLive,
					Message:   "0 git index symlinks",
				}
			}
			sort.Strings(symlinks)
			preview := symlinks
			suffix := ""
			if len(preview) > 5 {
				suffix = fmt.Sprintf(" (+%d more)", len(preview)-5)
				preview = preview[:5]
			}
			return CheckResult{
				ID:        "git.symlinks",
				Name:      "Git Index Symlinks",
				Status:    StatusFail,
				Mechanism: MechPresentInert,
				Message:   fmt.Sprintf("%d committed/indexed git symlink(s) found: %s%s", len(symlinks), strings.Join(preview, ", "), suffix),
				Hint:      "run `git rm <path>` (or replace symlink with a regular file) and commit",
				Details: map[string]any{
					"count": len(symlinks),
					"paths": symlinks,
				},
			}
		},
	}
}

const maxRepoInstructionDocBytes = 32 * 1024 // Universal repository instruction file size target (32 KiB)

// NewRulesSizeCheck warns when repository instruction files exceed the universal 32 KiB
// target regardless of which harnesses are installed on this machine.
func NewRulesSizeCheck(adapters []harness.HarnessAdapter, target harness.Target, resolver paths.Resolver) Check {
	return CheckFunc{
		CheckID: "rules.size",
		Fn: func(ctx context.Context) CheckResult {
			repoRoot := strings.TrimSpace(target.RepoRoot)
			if repoRoot == "" {
				return CheckResult{
					ID:        "rules.size",
					Name:      "Instruction File Size Cap",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not inside a repository",
				}
			}

			opskitCfg, _, err := loadEffectiveRepoConfig(ctx, repoRoot, resolver)
			if err != nil {
				return CheckResult{
					ID:        "rules.size",
					Name:      "Instruction File Size Cap",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   err.Error(),
				}
			}

			candidates := []string{
				"AGENTS.md",
				"AGENTS.override.md",
				"CLAUDE.md",
				"CLAUDE.local.md",
				".agents/rules/opskit.md",
			}
			surfTarget := target
			surfTarget.RepoRoot = repoRoot
			surfTarget.ScopeFilter = harness.ScopeRepo
			for _, a := range adapters {
				if a == nil {
					continue
				}
				for _, ins := range a.Surfaces(surfTarget).Instructions {
					if ins.Scope != harness.ScopeRepo {
						continue
					}
					if norm := paths.NormalizeLockKey(ins.LockKey); norm != "" &&
						!strings.HasPrefix(norm, "/") && !strings.HasPrefix(norm, "~") && !strings.HasPrefix(norm, "..") {
						candidates = append(candidates, norm)
					}
				}
			}
			for _, rawInc := range opskitCfg.IncludeInstructions {
				if norm := paths.NormalizeLockKey(rawInc); norm != "" &&
					!strings.HasPrefix(norm, "/") && !strings.HasPrefix(norm, "~") && !strings.HasPrefix(norm, "..") {
					candidates = append(candidates, norm)
				}
			}
			seen := map[string]bool{}
			type oversizedFile struct {
				Path  string `json:"path"`
				Bytes int64  `json:"bytes"`
				Cap   int    `json:"cap"`
			}
			var oversized []oversizedFile
			checkedDocs := 0
			for _, rel := range candidates {
				if seen[rel] {
					continue
				}
				seen[rel] = true
				full := filepath.Join(repoRoot, filepath.FromSlash(rel))
				if _, cerr := paths.ContainPath(repoRoot, full); cerr != nil {
					continue
				}
				if rerr := paths.RejectSymlinks(repoRoot, full); rerr != nil {
					continue
				}
				info, serr := os.Stat(full)
				if serr != nil || info.IsDir() {
					continue
				}
				checkedDocs++
				if info.Size() > maxRepoInstructionDocBytes {
					oversized = append(oversized, oversizedFile{
						Path:  rel,
						Bytes: info.Size(),
						Cap:   maxRepoInstructionDocBytes,
					})
				}
			}
			if checkedDocs == 0 {
				return CheckResult{
					ID:        "rules.size",
					Name:      "Instruction File Size Cap",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "no repository instruction files present",
				}
			}
			if len(oversized) == 0 {
				return CheckResult{
					ID:        "rules.size",
					Name:      "Instruction File Size Cap",
					Status:    StatusPass,
					Mechanism: MechLive,
					Message:   fmt.Sprintf("all %d repository instruction file(s) within %d byte universal cap", checkedDocs, maxRepoInstructionDocBytes),
					Details: map[string]any{
						"cap":     maxRepoInstructionDocBytes,
						"checked": checkedDocs,
					},
				}
			}
			sort.Slice(oversized, func(i, j int) bool { return oversized[i].Path < oversized[j].Path })
			parts := make([]string, 0, len(oversized))
			for _, ov := range oversized {
				parts = append(parts, fmt.Sprintf("%s (%d bytes)", ov.Path, ov.Bytes))
			}
			return CheckResult{
				ID:        "rules.size",
				Name:      "Instruction File Size Cap",
				Status:    StatusWarn,
				Mechanism: MechPresentInert,
				Message:   fmt.Sprintf("%d instruction file(s) exceed %d byte universal cap (truncation likely): %s", len(oversized), maxRepoInstructionDocBytes, strings.Join(parts, ", ")),
				Hint:      "trim verbose prose or move detailed sections into referenced docs/ so repository instruction files stay under 32 KiB",
				Details: map[string]any{
					"oversized_files": oversized,
					"cap":             maxRepoInstructionDocBytes,
					"checked":         checkedDocs,
				},
			}
		},
	}
}

var reMarkdownLink = regexp.MustCompile(`!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)

// NewRulesRefsCheck inspects root CLAUDE.md and AGENTS.md for dangling @path imports
// and broken repo-relative markdown links (skipping code blocks and URLs).
func NewRulesRefsCheck(repoRoot string, hasRepo bool) Check {
	return CheckFunc{
		CheckID: "rules.refs",
		Fn: func(_ context.Context) CheckResult {
			trimmedRoot := strings.TrimSpace(repoRoot)
			if !hasRepo || trimmedRoot == "" {
				return CheckResult{
					ID:        "rules.refs",
					Name:      "Instruction Document References",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "not inside a repository",
				}
			}
			type brokenRef struct {
				Source string `json:"source"`
				Line   int    `json:"line"`
				Target string `json:"target"`
			}
			var broken []brokenRef
			seenBroken := map[string]bool{}
			checkedDocs := 0
			for _, docName := range []string{"CLAUDE.md", "AGENTS.md"} {
				docPath := filepath.Join(trimmedRoot, docName)
				if err := paths.RejectSymlinks(trimmedRoot, docPath); err != nil {
					continue
				}
				raw, err := os.ReadFile(docPath)
				if err != nil {
					continue
				}
				checkedDocs++
				refs := extractDocFileRefs(string(raw))
				for _, ref := range refs {
					resolved, ok := resolveRepoRelativeDocRef(trimmedRoot, docPath, ref.target)
					if !ok {
						continue
					}
					if _, serr := os.Stat(resolved); serr != nil {
						key := fmt.Sprintf("%s:%d:%s", docName, ref.line, ref.target)
						if !seenBroken[key] {
							seenBroken[key] = true
							broken = append(broken, brokenRef{
								Source: docName,
								Line:   ref.line,
								Target: ref.target,
							})
						}
					}
				}
			}
			if checkedDocs == 0 {
				return CheckResult{
					ID:        "rules.refs",
					Name:      "Instruction Document References",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "no root CLAUDE.md or AGENTS.md present",
				}
			}
			if len(broken) == 0 {
				return CheckResult{
					ID:        "rules.refs",
					Name:      "Instruction Document References",
					Status:    StatusPass,
					Mechanism: MechLive,
					Message:   "all instruction document references resolve on disk",
				}
			}
			sort.Slice(broken, func(i, j int) bool {
				if broken[i].Source != broken[j].Source {
					return broken[i].Source < broken[j].Source
				}
				if broken[i].Line != broken[j].Line {
					return broken[i].Line < broken[j].Line
				}
				return broken[i].Target < broken[j].Target
			})
			limit := len(broken)
			if limit > 5 {
				limit = 5
			}
			preview := make([]string, 0, limit)
			for i := 0; i < limit; i++ {
				preview = append(preview, fmt.Sprintf("%s:%d -> %s", broken[i].Source, broken[i].Line, broken[i].Target))
			}
			suffix := ""
			if len(broken) > 5 {
				suffix = fmt.Sprintf(" (+%d more)", len(broken)-5)
			}
			return CheckResult{
				ID:        "rules.refs",
				Name:      "Instruction Document References",
				Status:    StatusWarn,
				Mechanism: MechPresentInert,
				Message:   fmt.Sprintf("%d broken reference(s) in instruction docs: %s%s", len(broken), strings.Join(preview, ", "), suffix),
				Hint:      "remove broken instruction links or restore missing target files in CLAUDE.md / AGENTS.md",
				Details:   map[string]any{"count": len(broken), "broken_refs": broken},
			}
		},
	}
}

type docFileRef struct {
	line   int
	target string
}

func extractDocFileRefs(body string) []docFileRef {
	var out []docFileRef
	doclint.ForEachProseLine(body, 1, func(lineNum int, stripped string) {
		for _, m := range reMarkdownLink.FindAllStringSubmatch(stripped, -1) {
			if len(m) >= 2 {
				out = append(out, docFileRef{line: lineNum, target: m[1]})
			}
		}
		for _, tok := range strings.Fields(stripped) {
			if !strings.HasPrefix(tok, "@") || len(tok) < 3 {
				continue
			}
			cand := strings.TrimRight(tok[1:], ",;:)(")
			cand = strings.TrimSuffix(cand, ".")
			if cand == "" || strings.HasPrefix(cand, "@") || strings.Contains(cand, "@") {
				continue
			}
			if strings.HasPrefix(cand, "./") || strings.HasPrefix(cand, "../") ||
				strings.HasPrefix(cand, ".claude/") || strings.HasPrefix(cand, "docs/") ||
				hasDocFileExtension(cand) {
				out = append(out, docFileRef{line: lineNum, target: cand})
			}
		}
	})
	return out
}

func hasDocFileExtension(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".md", ".txt", ".json", ".yaml", ".yml", ".mdc":
		return true
	default:
		return false
	}
}

func resolveRepoRelativeDocRef(repoRoot, sourceFile, rawTarget string) (string, bool) {
	t := strings.TrimSpace(rawTarget)
	if t == "" || strings.HasPrefix(t, "#") {
		return "", false
	}
	lower := strings.ToLower(t)
	for _, scheme := range []string{"http://", "https://", "mailto:", "file://", "data:", "conversation://"} {
		if strings.HasPrefix(lower, scheme) {
			return "", false
		}
	}
	if i := strings.IndexAny(t, "#?"); i >= 0 {
		t = t[:i]
	}
	t = strings.TrimSpace(t)
	if t == "" || strings.ContainsAny(t, "*?<>{}$") {
		return "", false
	}
	t = strings.ReplaceAll(t, `\`, "/")
	if strings.HasPrefix(t, "/") {
		return "", false
	}
	cand := filepath.Join(filepath.Dir(sourceFile), filepath.FromSlash(t))
	contained, err := paths.ContainPath(repoRoot, cand)
	if err != nil {
		return "", false
	}
	return contained, true
}
