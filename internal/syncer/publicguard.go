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

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// publicGuard refuses every write that would put text from a private source into a file git would
// publish, in a repository whose .opskit.yaml says public_repo: true: every repo-scope target, and
// every machine-scope target that lies inside that repository (a home folder that is the
// repository). It is the one place this rule lives: it reads only the IR bundle, the adapters'
// declared surfaces, the file system's listings and git's own answers, so every adapter is covered
// alike.
//
// Git decides what is ignored, about the file the file system really holds. A private target is
// written only when git answered, does not track it, it is reached through no link and lies in no
// other repository, every part of its path is stored on disk under exactly the name git is asked
// about (see walk and place), and git reports it ignored by a positive rule: for a repo target with
// opskit's exclude block on disk (Apply writes the block first and asks then), for a machine target
// by the person's own rule (the block never lists machine files).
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
	tracked  map[string]bool // lower-cased slash paths in git's index, for targets
	exact    map[string]bool // the same paths in their exact letter case, for sources
	hidden   map[string]bool // of exact, the ones marked skip-worktree or assume-unchanged
	indexErr error

	// listings: the names each folder on the way to a target holds, read once per run (walk).
	listings map[string]map[string]bool

	// side: files below the root that record or copy what a private row writes (kit.lock, the data
	// folder's backups), judged with the rows they serve.
	side []sideFile

	// pending: private targets that passed every check but git's ignore rules.
	pending map[scopeKey]pendingTarget
}

type pendingTarget struct {
	ch      harness.PlannedChange
	lockKey string
	name    string // the slash path, relative to the root, that git is asked about
	machine bool   // a machine-scope target inside the repository
	sources []string
}

// sideFile is a file below the root whose content follows from the private rows: name is the path
// git is asked about, role says which rows it serves and how a refusal through it reads.
type sideFile struct {
	name, abs string
	role      refusalRole
}

// serves reports whether s records or copies what a row of that scope writes: the repository's
// kit.lock serves repo rows, the machine kit.lock machine rows, the backups both.
func (s sideFile) serves(machine bool) bool {
	switch s.role {
	case roleRepoLock:
		return !machine
	case roleMachineLock:
		return machine
	}
	return true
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
		listings: make(map[string]map[string]bool),
		pending:  make(map[scopeKey]pendingTarget),
	}
	if shouldManageRepoExcludes(bundle.Opskit) {
		_, ok, err := repos.ResolveGitCommonDir(target.RepoRoot)
		g.excludesManaged = ok && err == nil
	}
	g.side = []sideFile{{name: repoKitLockEntry, abs: filepath.Join(target.RepoRoot, filepath.FromSlash(repoKitLockEntry)), role: roleRepoLock}}
	if lock, err := target.Paths.MachineLockPath(); err == nil {
		if rel, ok := g.below(lock); ok {
			g.side = append(g.side, sideFile{name: rel, abs: lock, role: roleMachineLock})
		}
	}
	if dir, err := target.Paths.DataDir(); err == nil {
		// One name inside the backups folder stands for every backup: a rule that keeps the folder
		// out keeps it out, and git reads no file there to decide.
		probe := filepath.Join(dir, "backups", "opskit-backup")
		if rel, ok := g.below(probe); ok {
			g.side = append(g.side, sideFile{name: rel, abs: probe, role: roleBackups})
		}
	}
	return g
}

// below returns abs as a slash path relative to the root when it lies strictly below the root.
func (g *publicGuard) below(abs string) (string, bool) {
	rel, err := filepath.Rel(g.target.RepoRoot, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// judge returns the refuse_private row of every change in changes that may not be written, keyed by
// scope and lock key. A private change that passes every other check waits for git's ignore rules:
// with predict (plan, --dry-run, doctor) git is asked now, with the block that is on disk, and for
// a repo target only a deciding negation refuses; otherwise Apply asks through confirm once it has
// written the block.
func (g *publicGuard) judge(changes []harness.PlannedChange, predict bool) map[scopeKey]PlanItem {
	out := map[scopeKey]PlanItem{}
	if g == nil {
		return out
	}
	for _, ch := range changes {
		key := paths.NormalizeLockKey(ch.LockKey)
		name, machine := key, false
		switch ch.Scope {
		case harness.ScopeRepo:
		case harness.ScopeMachine:
			rel, ok := g.below(ch.Path)
			if !ok {
				continue
			}
			name, machine = rel, true
		default:
			continue
		}
		sources := g.privateSources(ch)
		if len(sources) == 0 {
			continue
		}
		sk := scopeKey{scope: ch.Scope, lockKey: key}
		p := pendingTarget{ch: ch, lockKey: key, name: name, machine: machine, sources: sources}
		if kind, rule := g.published(name, ch.Path, machine); kind != kindNone {
			out[sk] = refusalItem(p, kind, rule, nil)
			continue
		}
		g.pending[sk] = p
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
func (g *publicGuard) confirm() map[scopeKey]PlanItem {
	if g == nil {
		return map[scopeKey]PlanItem{}
	}
	return g.ask(false)
}

// isPending reports whether judge let the private row k through to git's ignore rules.
func (g *publicGuard) isPending(k scopeKey) bool {
	if g == nil {
		return false
	}
	_, ok := g.pending[k]
	return ok
}

// ask runs the one `git check-ignore` of this plan over the pending targets and the side files
// that serve them: a refusal through a side file says so.
func (g *publicGuard) ask(predict bool) map[scopeKey]PlanItem {
	out := map[scopeKey]PlanItem{}
	if len(g.pending) == 0 {
		return out
	}
	names := map[string]bool{}
	for _, p := range g.pending {
		names[p.name] = true
	}
	type sideState struct {
		used bool
		kind refusalKind
		rule string
	}
	sides := make([]sideState, len(g.side))
	for i, s := range g.side {
		for _, p := range g.pending {
			if s.serves(p.machine) {
				sides[i].used = true
				break
			}
		}
		if sides[i].used {
			if sides[i].kind, sides[i].rule = g.published(s.name, s.abs, s.role != roleRepoLock); sides[i].kind == kindNone {
				names[s.name] = true
			}
		}
	}
	rels := make([]string, 0, len(names))
	for n := range names {
		rels = append(rels, n)
	}
	sort.Strings(rels)
	answers, err := g.git.CheckIgnore(g.ctx, g.target.RepoRoot, rels)
	for i, s := range g.side {
		if sides[i].used && sides[i].kind == kindNone {
			sides[i].kind, sides[i].rule = ignoreKind(answers[s.name], err, predict && s.role == roleRepoLock)
		}
	}
	for k, p := range g.pending {
		if kind, rule := ignoreKind(answers[p.name], err, predict && !p.machine); kind != kindNone {
			out[k] = refusalItem(p, kind, rule, nil)
			continue
		}
		for i, s := range g.side {
			if sides[i].used && sides[i].kind != kindNone && s.serves(p.machine) {
				out[k] = refusalItem(p, sides[i].kind, sides[i].rule, &g.side[i])
				break
			}
		}
	}
	return out
}

// ignoreKind reads git's answer for one path. Predicting, before opskit's block is written, only a
// negation publishes a path the block will name (lenient): the block will cover the rest. With the
// block on disk, or for a path the block does not name, only a positive rule keeps it out.
func ignoreKind(m repos.IgnoreMatch, err error, lenient bool) (refusalKind, string) {
	switch {
	case err != nil:
		return kindGitSilent, ""
	case m.Negated():
		return kindNegated, ruleLocation(m)
	case lenient || m.Ignored():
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

// published says why git could publish the file opskit writes at abs (name as git is asked about
// it), before git's ignore rules are asked, or kindNone, with the detail the refusal names. The root
// is used as given, never resolved: git runs in that same folder. machine: a file opskit's block
// does not name (a machine target or a data file), so the block's absence decides nothing.
func (g *publicGuard) published(name, abs string, machine bool) (refusalKind, string) {
	g.loadIndex()
	switch {
	case errors.Is(g.indexErr, repos.ErrNoRepository):
		return kindNoRepo, ""
	case errors.Is(g.indexErr, repos.ErrGitRefused):
		return kindGitRefused, ""
	case g.indexErr != nil:
		return kindGitSilent, ""
	case g.isTracked(name):
		return kindTracked, ""
	case paths.RejectSymlinks(g.target.RepoRoot, abs) != nil:
		if linkOnTheWay(g.target.RepoRoot, abs) {
			return kindLink, ""
		}
		return kindPathRefused, ""
	}
	if kind, rule := g.walk(name, abs); kind != kindNone {
		return kind, rule
	}
	switch {
	case machine:
	case !g.excludesManaged && harness.EffectiveProjection(g.bundle.Opskit) == "committed":
		return kindCommitted, ""
	case !g.excludesManaged:
		return kindNotTop, ""
	}
	return kindNone, ""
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
	g.exact = make(map[string]bool, len(entries))
	g.hidden = make(map[string]bool)
	for _, e := range entries {
		k := paths.NormalizeLockKey(e.Path)
		g.tracked[strings.ToLower(k)] = true
		g.exact[k] = true
		if e.Hidden {
			g.hidden[k] = true
		}
	}
}

// isTracked reports whether git's index holds the target rel. Case-insensitive on purpose: on
// Windows and macOS AGENTS.md and agents.md are one file, and for a target treating a case twin
// as tracked can only refuse more. Never use it for a source: there "tracked" means public, so a
// case twin would publish more (sourcePublic uses the exact-case set). Callers check indexErr first.
func (g *publicGuard) isTracked(rel string) bool {
	g.loadIndex()
	return g.tracked[strings.ToLower(paths.NormalizeLockKey(rel))]
}

// sourcePublic reports whether a repository file opskit reads from (an include, .opskit.yaml, a
// local rule, skill folder or agent) is public: git answered and has it in its index, not marked
// skip-worktree or assume-unchanged (git then does not compare the file on disk with what it
// publishes); a folder only when that holds for every file in it. The index is searched in exact
// letter case: a file whose name differs from a tracked one only in case is not that file. Untracked
// but not ignored is still private.
func (g *publicGuard) sourcePublic(rel string) bool {
	rel = paths.NormalizeLockKey(rel)
	if g.loadIndex(); g.indexErr != nil || rel == "" {
		return false
	}
	public := func(r string) bool {
		k := paths.NormalizeLockKey(r)
		return g.exact[k] && !g.hidden[k]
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

// privateSources names the private sources whose text ch would carry, sorted and unique. A
// machine-scope change is judged by the adapter's machine surfaces and the bundle's machine
// documents.
func (g *publicGuard) privateSources(ch harness.PlannedChange) []string {
	key := paths.NormalizeLockKey(ch.LockKey)
	found := map[string]bool{}
	surf, ok := g.surfacesFor(ch.Adapter)
	if !ok {
		return []string{originLabel("")}
	}
	machine := ch.Scope == harness.ScopeMachine
	skills, agents := g.bundle.RepoSkills, g.bundle.RepoAgents
	if machine {
		skills, agents = g.bundle.Skills, g.bundle.Agents
	}
	// MCP before hook: a file that is both (.gemini/settings.json) is judged by what it carries.
	switch {
	case hasInstruction(surf, ch.Scope, key):
		if machine {
			for _, r := range g.bundle.MachineRules {
				g.addDoc(found, r.Origin, "")
			}
		} else {
			g.instructionSources(ch, key, found)
		}
	case hasMCP(surf, ch.Scope, key):
		if machine {
			// The machine's MCP servers carry no origin: they count as private.
			if len(harness.ActiveMCPs(g.bundle.UserMCPs)) > 0 {
				found["the MCP servers of this machine"] = true
			}
			break
		}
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
	case hasHook(surf, ch.Scope, key):
		// Hook configs hold only opskit's own fixed hook commands.
	default:
		if doc, ok := skillForKey(surf, ch.Scope, key, skills); ok {
			g.addDoc(found, doc.Origin, doc.SourcePath)
		} else if docs, ok := agentsForKey(surf, ch.Scope, key, agents); ok {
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

func hasInstruction(s harness.HarnessSurfaces, scope harness.Scope, key string) bool {
	for _, ins := range s.Instructions {
		if ins.Scope == scope && paths.NormalizeLockKey(ins.LockKey) == key {
			return true
		}
	}
	return false
}

func hasMCP(s harness.HarnessSurfaces, scope harness.Scope, key string) bool {
	for _, m := range s.MCPs {
		if m.Scope == scope && !m.InspectOnly && paths.NormalizeLockKey(m.LockKey) == key {
			return true
		}
	}
	return false
}

func hasHook(s harness.HarnessSurfaces, scope harness.Scope, key string) bool {
	for _, h := range s.Hooks {
		if h.Scope == scope && !h.InspectOnly && paths.NormalizeLockKey(h.LockKey) == key {
			return true
		}
	}
	return false
}

// skillForKey returns the skill whose file key is, when key is under one of the adapter's skill
// folders of that scope and names a known skill.
func skillForKey(s harness.HarnessSurfaces, scope harness.Scope, key string, skills []harness.SkillDoc) (harness.SkillDoc, bool) {
	for _, sk := range s.Skills {
		if sk.Scope != scope || sk.InspectOnly {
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

// agentsForKey returns the agents an agent file (one agent) or an agent manifest (every agent of
// that scope) carries, when key is one of the adapter's agent targets of that scope naming known
// agents.
func agentsForKey(s harness.HarnessSurfaces, scope harness.Scope, key string, agents []harness.AgentDoc) ([]harness.AgentDoc, bool) {
	for _, ag := range s.Agents {
		if ag.Scope != scope || ag.InspectOnly {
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
