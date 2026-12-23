package syncer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// publicGuard refuses every repo-scope write that would put text from a private source into a
// file git would publish, in a repository whose .opskit.yaml says public_repo: true. It is the one
// place this rule lives: it reads only the IR bundle, the adapters' declared surfaces and git's own
// answers, so every adapter is covered alike.
//
// Git decides what is ignored. A private target is written only when git answered, does not track
// it, it is reached through no link and lies in no other repository, and git reports it ignored by
// a positive rule with opskit's exclude block on disk (Apply writes the block first and asks then).
//
// Fail closed: an IR document whose Origin is not OriginKit is private (an empty Origin too), a
// target that matches no declared surface is treated as carrying private text, and every git error
// counts as published.
type publicGuard struct {
	ctx      context.Context
	bundle   harness.IRBundle
	target   harness.Target
	adapters map[string]harness.HarnessAdapter
	git      repos.Git

	// excludesManaged: this run writes git's exclude block (projection, and a .git at the root).
	excludesManaged bool

	surfaces map[string]harness.HarnessSurfaces

	loaded   bool
	tracked  map[string]bool // lower-cased slash paths in git's index
	hidden   map[string]bool // of those, the ones marked skip-worktree or assume-unchanged
	indexErr error

	// pending: private targets that passed every check but git's ignore rules, by the exact path
	// git sees (slash path relative to the root).
	pending map[string]pendingTarget
}

type pendingTarget struct {
	ch      harness.PlannedChange
	lockKey string
	sources []string
}

func newPublicGuard(ctx context.Context, bundle harness.IRBundle, target harness.Target, adapters map[string]harness.HarnessAdapter, git repos.Git) *publicGuard {
	if !bundle.Opskit.PublicRepo || strings.TrimSpace(target.RepoRoot) == "" {
		return nil
	}
	if git == nil {
		git = repos.DefaultGit()
	}
	g := &publicGuard{
		ctx:      ctx,
		bundle:   bundle,
		target:   target,
		adapters: adapters,
		git:      git,
		surfaces: make(map[string]harness.HarnessSurfaces),
		pending:  make(map[string]pendingTarget),
	}
	if shouldManageRepoExcludes(bundle.Opskit) {
		_, ok, err := repos.ResolveGitCommonDir(target.RepoRoot)
		g.excludesManaged = ok && err == nil
	}
	return g
}

// judge returns the refuse_private row of every repo-scope change in changes that may not be
// written, keyed by lock key. A private change that passes every other check waits for git's
// ignore rules: with predict (plan, --dry-run, doctor) git is asked now, with the block that is on
// disk, and only a deciding negation refuses; otherwise Apply asks through confirm once it has
// written the block.
func (g *publicGuard) judge(changes []harness.PlannedChange, predict bool) map[string]PlanItem {
	out := map[string]PlanItem{}
	if g == nil {
		return out
	}
	for _, ch := range changes {
		if ch.Scope != harness.ScopeRepo {
			continue
		}
		sources := g.privateSources(ch)
		if len(sources) == 0 {
			continue
		}
		key := paths.NormalizeLockKey(ch.LockKey)
		rel := g.gitPath(key, ch.Path)
		if kind := g.published(key, rel, ch.Path); kind != kindNone {
			out[key] = refusalItem(ch, sources, key, kind, "", false)
			continue
		}
		g.pending[rel] = pendingTarget{ch: ch, lockKey: key, sources: sources}
	}
	if predict {
		for k, it := range g.ask(true) {
			out[k] = it
		}
	}
	return out
}

// confirm asks git, with opskit's exclude block on disk, about every private target judge let
// through, and returns the refuse_private row of each one git does not report ignored by a
// positive rule: no rule, a negation, an error or a timeout.
func (g *publicGuard) confirm() map[string]PlanItem {
	if g == nil {
		return map[string]PlanItem{}
	}
	return g.ask(false)
}

// ask runs the one `git check-ignore` of this plan over the pending targets and kit.lock, which
// records every name opskit writes and so is judged like a target.
func (g *publicGuard) ask(predict bool) map[string]PlanItem {
	out := map[string]PlanItem{}
	if len(g.pending) == 0 {
		return out
	}
	lockKind := g.published(repoKitLockEntry, repoKitLockEntry, filepath.Join(g.target.RepoRoot, filepath.FromSlash(repoKitLockEntry)))
	lockRule, asked := "", false
	var answers map[string]repos.IgnoreMatch
	var err error
	if lockKind == kindNone {
		rels := []string{repoKitLockEntry}
		for k := range g.pending {
			rels = append(rels, k)
		}
		sort.Strings(rels)
		answers, err = g.git.CheckIgnore(g.ctx, g.target.RepoRoot, rels)
		asked = true
		lockKind, lockRule = ignoreKind(answers[repoKitLockEntry], err, predict)
	}
	for rel, p := range g.pending {
		kind, rule := kindNone, ""
		if asked {
			kind, rule = ignoreKind(answers[rel], err, predict)
		}
		if kind == kindNone && rel != p.lockKey {
			// opskit's block names the lock key; a file whose exact name differs from it (a trailing
			// space the key drops) is not the one the block keeps out.
			kind = kindNotIgnored
		}
		switch {
		case kind != kindNone:
			out[p.lockKey] = refusalItem(p.ch, p.sources, p.lockKey, kind, rule, false)
		case lockKind != kindNone:
			out[p.lockKey] = refusalItem(p.ch, p.sources, p.lockKey, lockKind, lockRule, true)
		}
	}
	return out
}

// ignoreKind reads git's answer for one path. Predicting, before opskit's block is written, only a
// negation publishes the path: the block will cover the rest. With the block on disk, only a
// positive rule keeps it out.
func ignoreKind(m repos.IgnoreMatch, err error, predict bool) (refusalKind, string) {
	switch {
	case err != nil:
		return kindIgnoreSilent, ""
	case m.Negated():
		return kindNegated, ruleLocation(m)
	case predict || m.Ignored():
		return kindNone, ""
	default:
		return kindNotIgnored, ""
	}
}

// ruleLocation names the rule git reported, without an absolute path: a file of the repository by
// its path and line, any other file as the global ignore file.
func ruleLocation(m repos.IgnoreMatch) string {
	src := filepath.ToSlash(m.Source)
	if src == "" || filepath.IsAbs(m.Source) || strings.HasPrefix(src, "/") || src == ".." || strings.HasPrefix(src, "../") {
		return "your global git ignore file"
	}
	return fmt.Sprintf("line %d of %s", m.Line, src)
}

func refusalItem(ch harness.PlannedChange, sources []string, key string, kind refusalKind, rule string, viaLock bool) PlanItem {
	why, fix := explain(kind, key, rule, false)
	if viaLock {
		why, fix = explain(kind, repoKitLockEntry, rule, true)
		why += ", and opskit would record " + key + " there, so its name would be published"
	}
	return PlanItem{
		Action:  ActionRefusePrivate,
		Scope:   ch.Scope,
		LockKey: ch.LockKey,
		Path:    ch.Path,
		Reason: fmt.Sprintf("refused: %s. The content would include text from %s; writing it would publish that text, so nothing was written. Fix: %s",
			why, strings.Join(sources, ", "), fix),
		Fix:    fix,
		Change: ch,
	}
}

// RefusalLines formats each refuse_private row of items as "lock_key: reason", in plan order:
// the one way every command that syncs reports a refusal.
func RefusalLines(items []PlanItem) []string {
	var out []string
	for _, it := range items {
		if it.Action == ActionRefusePrivate {
			out = append(out, it.LockKey+": "+it.Reason)
		}
	}
	return out
}

// RefusalFix is the fix named by the first refuse_private row of items, or "".
func RefusalFix(items []PlanItem) string {
	for _, it := range items {
		if it.Action == ActionRefusePrivate {
			return it.Fix
		}
	}
	return ""
}

// refusalKind is why a file counts as published.
type refusalKind int

const (
	kindNone         refusalKind = iota
	kindNoRepo                   // no .git at or above the folder yet
	kindGitRefused               // git exited non-zero listing the index
	kindGitSilent                // git did not answer listing the index
	kindTracked                  // git's index holds the file
	kindLink                     // a link or redirect between the root and the file
	kindOtherRepo                // a submodule or nested repository holds the file
	kindCommitted                // projection: committed: opskit keeps nothing out of git
	kindNotTop                   // the folder is not the top of its repository
	kindNegated                  // a negation decides: git would not ignore the file
	kindNotIgnored               // with the block on disk, git reports no rule keeping it out
	kindIgnoreSilent             // git did not answer about the ignore rules
)

const publicRepoNote = "in this public repository (public_repo: true)"

// refusalText says, for one kind, why the file counts as published and how to fix it. Each takes
// the file's lock key and, for a negation, where the deciding rule is. lockFix, when set, is the
// fix when the file is .opskit/kit.lock.
type refusalText struct {
	why     func(key, rule string) string
	fix     func(key, rule string) string
	lockFix string
}

var gitSilentFix = "check that git is installed and works in this folder, then run `opskit sync` again."

// refusalTexts is the one table from kind to reason and fix.
var refusalTexts = map[refusalKind]refusalText{
	kindNoRepo: {
		why: func(k, _ string) string {
			return "this folder is marked public (public_repo: true) but is not a git repository yet, so opskit cannot keep " + k + " out of git once it starts"
		},
		fix: func(string, string) string { return "start the repository with `git init`, then run `opskit sync`." },
	},
	kindGitRefused: {
		why: func(k, _ string) string {
			return "git refused this folder, so it cannot say whether " + k + " is tracked " + publicRepoNote + "; it counts as tracked"
		},
		fix: func(string, string) string {
			return "run `git status` in this folder. If git calls the folder unsafe, run `git config --global --add safe.directory <this folder>`; then run `opskit sync` again."
		},
	},
	kindGitSilent: {
		why: func(k, _ string) string {
			return "git did not answer, so it cannot say whether " + k + " is tracked " + publicRepoNote + "; it counts as tracked"
		},
		fix: func(string, string) string { return gitSilentFix },
	},
	kindTracked: {
		why:     func(k, _ string) string { return "git tracks " + k + " " + publicRepoNote },
		fix:     func(k, _ string) string { return trackedFix(k) },
		lockFix: "stop tracking it: run `git rm --cached " + repoKitLockEntry + "`, then `opskit sync`; opskit then keeps it out of git.",
	},
	kindLink: {
		why: func(k, _ string) string {
			return k + " " + publicRepoNote + " is reached through a link or a redirect (a symbolic link or a junction), so git could publish the file it leads to"
		},
		fix: func(k, _ string) string {
			return "make each folder on the way to " + k + " a plain folder instead of a link, or add " + k + " to preserve_paths in .opskit.yaml; then run `opskit sync`."
		},
		lockFix: "make .opskit a plain folder instead of a link, then run `opskit sync`.",
	},
	kindOtherRepo: {
		why: func(k, _ string) string {
			return k + " " + publicRepoNote + " lies inside another git repository (a submodule or a nested repository), whose ignore rules opskit does not manage"
		},
		fix: func(k, _ string) string {
			return "add " + k + " to preserve_paths in .opskit.yaml; opskit then leaves that file alone. To manage that repository, enroll it on its own."
		},
	},
	kindCommitted: {
		why: func(k, _ string) string {
			return k + " is " + publicRepoNote + ", and projection: committed tells opskit not to keep its files out of git"
		},
		fix: func(k, _ string) string {
			return "set projection: local in .opskit.yaml for this repository, or add " + k + " to preserve_paths there; opskit then keeps its files out of git."
		},
	},
	kindNotTop: {
		why: func(k, _ string) string {
			return k + " is " + publicRepoNote + ", whose folder is not the top of its git repository, so opskit cannot keep the file out of git"
		},
		fix: func(k, _ string) string {
			return "enroll the top folder of the repository (the one that holds .git) instead of this subfolder, or add " + k + " to preserve_paths in .opskit.yaml."
		},
	},
	kindNegated: {
		why: func(k, rule string) string {
			return "a rule at " + rule + " tells git not to ignore " + k + " " + publicRepoNote + ", and it wins over opskit's entry in .git/info/exclude"
		},
		fix: func(k, rule string) string {
			return "remove or narrow that rule (" + rule + "), or add " + k + " to preserve_paths in .opskit.yaml; then run `opskit sync`."
		},
		lockFix: "remove or narrow that rule, then run `opskit sync`.",
	},
	kindNotIgnored: {
		why: func(k, _ string) string {
			return "git does not report " + k + " as ignored " + publicRepoNote + ", even with opskit's entry in .git/info/exclude, so it counts as published"
		},
		fix: func(k, _ string) string {
			return "add " + k + " to preserve_paths in .opskit.yaml; opskit then leaves that file alone."
		},
		lockFix: "run `git check-ignore -v " + repoKitLockEntry + "` to see which rule git applies, then run `opskit sync`.",
	},
	kindIgnoreSilent: {
		why: func(k, _ string) string {
			return "git did not answer whether it ignores " + k + " " + publicRepoNote + ", so it counts as published"
		},
		fix: func(string, string) string { return gitSilentFix },
	},
}

func explain(kind refusalKind, key, rule string, lock bool) (why, fix string) {
	t := refusalTexts[kind]
	why, fix = t.why(key, rule), t.fix(key, rule)
	if lock && t.lockFix != "" {
		fix = t.lockFix
	}
	return why, fix
}

// trackedFix is the one-step way past a refusal of a file git tracks: keep opskit's text out of
// it. For AGENTS.md the rules then go to each harness's untracked local file.
func trackedFix(key string) string {
	if strings.EqualFold(key, "AGENTS.md") {
		return "add AGENTS.md to preserve_paths in .opskit.yaml, or set projection: local for this repository; opskit then writes the rules to untracked local files instead."
	}
	return fmt.Sprintf("add %s to preserve_paths in .opskit.yaml; opskit then leaves that file alone.", key)
}

// gitPath is the exact slash path, relative to the root, that git sees for the file at abs, or key
// when abs is not below the root (the link check then refuses it).
func (g *publicGuard) gitPath(key, abs string) string {
	rel, err := filepath.Rel(g.target.RepoRoot, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return key
	}
	return filepath.ToSlash(rel)
}

// published says why git could publish the file opskit writes at abs (lock key key, rel as git
// sees it), before git's ignore rules are asked, or kindNone. The root is used as given, never
// resolved: git runs in that same folder.
func (g *publicGuard) published(key, rel, abs string) refusalKind {
	g.loadIndex()
	switch {
	case errors.Is(g.indexErr, repos.ErrNoRepository):
		return kindNoRepo
	case errors.Is(g.indexErr, repos.ErrGitRefused):
		return kindGitRefused
	case g.indexErr != nil:
		return kindGitSilent
	case g.isTracked(key) || g.isTracked(rel):
		return kindTracked
	case paths.RejectSymlinks(g.target.RepoRoot, abs) != nil:
		return kindLink
	case g.inOtherRepository(rel):
		return kindOtherRepo
	case !g.excludesManaged && harness.EffectiveProjection(g.bundle.Opskit) == "committed":
		return kindCommitted
	case !g.excludesManaged:
		return kindNotTop
	}
	return kindNone
}

// inOtherRepository reports whether a folder strictly between the root and rel is a submodule (a
// folder in git's index is a gitlink) or holds a .git entry of its own. git check-ignore fails
// inside a submodule, and the exclude block of this repository does not reach a nested one.
func (g *publicGuard) inOtherRepository(rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		dir := strings.Join(parts[:i], "/")
		if g.isTracked(dir) {
			return true
		}
		_, err := os.Lstat(filepath.Join(g.target.RepoRoot, filepath.FromSlash(dir), ".git"))
		if err == nil || !(errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)) {
			return true
		}
	}
	return false
}

func (g *publicGuard) loadIndex() {
	if g.loaded {
		return
	}
	g.loaded = true
	entries, err := g.git.Index(g.ctx, g.target.RepoRoot)
	if err != nil {
		g.indexErr = err
		return
	}
	g.tracked = make(map[string]bool, len(entries))
	g.hidden = make(map[string]bool)
	for _, e := range entries {
		k := strings.ToLower(paths.NormalizeLockKey(e.Path))
		g.tracked[k] = true
		if e.Hidden {
			g.hidden[k] = true
		}
	}
}

// isTracked reports whether git's index holds rel. Case-insensitive on purpose: on Windows and
// macOS AGENTS.md and agents.md are one file. For a target, treating a case twin as tracked can
// only refuse more. For a source (sourcePublic) it is not safe: an untracked file whose name
// differs from a tracked one only in letter case counts as tracked, so as public. That is a known
// gap, listed in SECURITY.md. Callers check indexErr first.
func (g *publicGuard) isTracked(rel string) bool {
	g.loadIndex()
	return g.tracked[strings.ToLower(paths.NormalizeLockKey(rel))]
}

// sourcePublic reports whether a repository file opskit reads from (an include, .opskit.yaml, a
// local rule, skill folder or agent) is public: git answered and has it in its index, not marked
// skip-worktree or assume-unchanged (git then does not compare the file on disk with what it
// publishes); a folder only when that holds for every file in it. Untracked but not ignored is
// still private.
func (g *publicGuard) sourcePublic(rel string) bool {
	rel = paths.NormalizeLockKey(rel)
	if g.loadIndex(); g.indexErr != nil || rel == "" {
		return false
	}
	public := func(r string) bool {
		return g.isTracked(r) && !g.hidden[strings.ToLower(paths.NormalizeLockKey(r))]
	}
	dir := filepath.Join(g.target.RepoRoot, filepath.FromSlash(rel))
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return public(rel)
	}
	all, any := true, false
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		sub, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		any = true
		if !public(rel + "/" + filepath.ToSlash(sub)) {
			all = false
			return fs.SkipAll
		}
		return nil
	})
	return err == nil && any && all
}

func (g *publicGuard) surfacesFor(adapter string) (harness.HarnessSurfaces, bool) {
	if s, ok := g.surfaces[adapter]; ok {
		return s, true
	}
	a, ok := g.adapters[adapter]
	if !ok {
		return harness.HarnessSurfaces{}, false
	}
	s := a.Surfaces(g.target)
	g.surfaces[adapter] = s
	return s, true
}

// privateSources names the private sources whose text ch would carry, sorted and unique.
func (g *publicGuard) privateSources(ch harness.PlannedChange) []string {
	key := paths.NormalizeLockKey(ch.LockKey)
	found := map[string]bool{}
	surf, ok := g.surfacesFor(ch.Adapter)
	if !ok {
		return []string{originLabel("")}
	}
	// MCP before hook: a file that is both (.gemini/settings.json) is judged by what it carries.
	switch {
	case hasInstruction(surf, key):
		g.instructionSources(ch, key, found)
	case hasMCP(surf, key):
		for name := range harness.ActiveMCPs(g.bundle.RepoMCPs) {
			origin := g.bundle.RepoMCPOrigins[name]
			if origin == harness.OriginRepoConfig {
				if !g.sourcePublic(".opskit.yaml") {
					found["MCP servers from an untracked .opskit.yaml"] = true
				}
				continue
			}
			g.addDoc(found, origin, "")
		}
	case hasHook(surf, key):
		// Hook configs hold only opskit's own fixed hook commands.
	default:
		if doc, ok := skillForKey(surf, key, g.bundle.RepoSkills); ok {
			g.addDoc(found, doc.Origin, doc.SourcePath)
		} else if docs, ok := agentsForKey(surf, key, g.bundle.RepoAgents); ok {
			for _, d := range docs {
				g.addDoc(found, d.Origin, d.SourcePath)
			}
		} else {
			found[originLabel("")] = true
		}
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// addDoc records origin unless the document is public: shipped in the binary, or a repository's
// own file that git tracks.
func (g *publicGuard) addDoc(found map[string]bool, origin, sourcePath string) {
	if origin == harness.OriginKit || (origin == harness.OriginLocal && sourcePath != "" && g.sourcePublic(sourcePath)) {
		return
	}
	found[originLabel(origin)] = true
}

// instructionSources decides a rules file by structure, not by searching its text: every repo
// rules target is rendered by harness.PlanRepoRules from all of bundle.Rules plus the include
// files, so it is private exactly when one of those is. The one exception is Claude's CLAUDE.md
// pointer, pinned by its exact content.
func (g *publicGuard) instructionSources(ch harness.PlannedChange, key string, found map[string]bool) {
	if key == "CLAUDE.md" {
		raw := ch.NewContent
		if raw == nil {
			var err error
			if raw, err = os.ReadFile(ch.Path); err != nil {
				found["a file opskit could not read back"] = true
				return
			}
		}
		if string(raw) == harness.ClaudeMDPointer {
			return
		}
	}
	for _, r := range g.bundle.Rules {
		g.addDoc(found, r.Origin, r.SourcePath)
	}
	for _, inc := range g.bundle.IncludeInstructions {
		if !g.sourcePublic(inc.RelPath) {
			found["an untracked include_instructions file"] = true
		}
	}
}

func originLabel(origin string) string {
	switch origin {
	case harness.OriginKit:
		return "opskit's own content"
	case harness.OriginOverlay:
		return "the overlay"
	case harness.OriginConfigPack:
		return "a pack in the config folder"
	case harness.OriginLocal:
		return "the repository's .opskit/local-* files"
	case harness.OriginExternal:
		return "an external skill"
	case harness.OriginRepoConfig:
		return "an untracked .opskit.yaml"
	default:
		return "a source whose origin is unknown"
	}
}

func hasInstruction(s harness.HarnessSurfaces, key string) bool {
	for _, ins := range s.Instructions {
		if ins.Scope == harness.ScopeRepo && paths.NormalizeLockKey(ins.LockKey) == key {
			return true
		}
	}
	return false
}

func hasMCP(s harness.HarnessSurfaces, key string) bool {
	for _, m := range s.MCPs {
		if m.Scope == harness.ScopeRepo && !m.InspectOnly && paths.NormalizeLockKey(m.LockKey) == key {
			return true
		}
	}
	return false
}

func hasHook(s harness.HarnessSurfaces, key string) bool {
	for _, h := range s.Hooks {
		if h.Scope == harness.ScopeRepo && !h.InspectOnly && paths.NormalizeLockKey(h.LockKey) == key {
			return true
		}
	}
	return false
}

// skillForKey returns the repo skill whose file key is, when key is under one of the adapter's
// repo skill folders and names a known skill.
func skillForKey(s harness.HarnessSurfaces, key string, skills []harness.SkillDoc) (harness.SkillDoc, bool) {
	for _, sk := range s.Skills {
		if sk.Scope != harness.ScopeRepo || sk.InspectOnly {
			continue
		}
		prefix := paths.NormalizeLockKey(sk.LockPrefix)
		if prefix == "" {
			continue
		}
		name, _, ok := harness.SkillPathFromLockKey(key, strings.TrimSuffix(prefix, "/")+"/")
		if !ok {
			continue
		}
		for _, doc := range skills {
			if doc.Name == name {
				return doc, true
			}
		}
	}
	return harness.SkillDoc{}, false
}

// agentsForKey returns the agents an agent file (one agent) or an agent manifest (every repo agent)
// carries, when key is one of the adapter's repo agent targets naming known agents.
func agentsForKey(s harness.HarnessSurfaces, key string, agents []harness.AgentDoc) ([]harness.AgentDoc, bool) {
	for _, ag := range s.Agents {
		if ag.Scope != harness.ScopeRepo || ag.InspectOnly {
			continue
		}
		if ag.ManifestLockKey != "" && paths.NormalizeLockKey(ag.ManifestLockKey) == key {
			return agents, true
		}
		prefix := paths.NormalizeLockKey(ag.LockPrefix)
		if prefix == "" {
			continue
		}
		name, ok := harness.AgentNameFromLockKey(key, strings.TrimSuffix(prefix, "/")+"/", ag.Ext)
		if !ok {
			continue
		}
		for _, doc := range agents {
			if doc.Name == name {
				return []harness.AgentDoc{doc}, true
			}
		}
	}
	return nil, false
}
