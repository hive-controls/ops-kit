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

// publicGuard refuses, at the plan stage, every repo-scope write that would put text from a
// private source into a file git would publish, in a repository whose .opskit.yaml says
// public_repo: true. It is the one place this rule lives: it reads only the IR bundle, the
// adapters' declared surfaces, git's index and the exclude entries of this run, so every adapter
// is covered alike.
//
// Fail closed: an IR document whose Origin is not OriginKit is private (an empty Origin too), a
// target that matches no declared surface is treated as carrying private text, and a target counts
// as published unless git answered, does not track its real path, and this run keeps it out of git.
type publicGuard struct {
	ctx      context.Context
	bundle   harness.IRBundle
	target   harness.Target
	adapters map[string]harness.HarnessAdapter
	lister   func(ctx context.Context, dir string) ([]string, error)

	// excludesManaged: this run writes git's exclude block (projection, and a .git at the root).
	excludesManaged bool
	// excluded holds the lower-cased keys this run lists in that block.
	excluded map[string]bool

	surfaces map[string]harness.HarnessSurfaces

	loaded     bool
	tracked    map[string]bool // lower-cased slash paths
	trackedErr error
	rootDone   bool
	realRoot   string
	rootErr    error
}

func newPublicGuard(ctx context.Context, bundle harness.IRBundle, target harness.Target, adapters map[string]harness.HarnessAdapter, lister func(context.Context, string) ([]string, error), plannedRepoKeys []string) *publicGuard {
	if !bundle.Opskit.PublicRepo || strings.TrimSpace(target.RepoRoot) == "" {
		return nil
	}
	g := &publicGuard{
		ctx:      ctx,
		bundle:   bundle,
		target:   target,
		adapters: adapters,
		lister:   lister,
		excluded: map[string]bool{repoKitLockEntry: true},
		surfaces: make(map[string]harness.HarnessSurfaces),
	}
	if shouldManageRepoExcludes(bundle.Opskit) {
		_, ok, err := repos.ResolveGitCommonDir(target.RepoRoot)
		g.excludesManaged = ok && err == nil
	}
	for _, k := range plannedRepoKeys {
		g.excluded[strings.ToLower(paths.NormalizeLockKey(k))] = true
	}
	return g
}

// refusal returns the refuse_private plan item for ch, or false when ch may be written.
func (g *publicGuard) refusal(ch harness.PlannedChange) (PlanItem, bool) {
	if g == nil || ch.Scope != harness.ScopeRepo {
		return PlanItem{}, false
	}
	sources := g.privateSources(ch)
	if len(sources) == 0 {
		return PlanItem{}, false
	}
	key := paths.NormalizeLockKey(ch.LockKey)
	why, fix, published := g.published(key, ch.Path)
	if !published {
		// The file stays out of git, but kit.lock records its name: refuse when kit.lock is published.
		lockWhy, lockFix, lockPublished := g.published(repoKitLockEntry, filepath.Join(g.target.RepoRoot, filepath.FromSlash(repoKitLockEntry)))
		if !lockPublished {
			return PlanItem{}, false
		}
		why = lockWhy + ", and opskit would record " + key + " there, so its name would be published"
		fix = lockFix
		if strings.HasPrefix(lockWhy, "git tracks ") {
			fix = "stop tracking it: run `git rm --cached " + repoKitLockEntry + "`, then `opskit sync`; opskit then keeps it out of git."
		}
	}
	reason := fmt.Sprintf("refused: %s. The content would include text from %s; writing it would publish that text, so nothing was written. Fix: %s",
		why, strings.Join(sources, ", "), fix)
	return PlanItem{
		Action:  ActionRefusePrivate,
		Scope:   ch.Scope,
		LockKey: ch.LockKey,
		Path:    ch.Path,
		Reason:  reason,
		Fix:     fix,
		Change:  ch,
	}, true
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

// trackedFix is the one-step way past a refusal of a file git tracks: keep opskit's text out of
// it. For AGENTS.md the rules then go to each harness's untracked local file.
func trackedFix(key string) string {
	if strings.EqualFold(key, "AGENTS.md") {
		return "add AGENTS.md to preserve_paths in .opskit.yaml, or set projection: local for this repository; opskit then writes the rules to untracked local files instead."
	}
	return fmt.Sprintf("add %s to preserve_paths in .opskit.yaml; opskit then leaves that file alone.", key)
}

const publicRepoNote = "in this public repository (public_repo: true)"

// published decides whether git would publish the file opskit writes at abs (lock key key): the
// one helper every target goes through. It returns false only when git answered, has neither the
// key nor the real path (links resolved) in its index, and this run keeps that real path out of
// git. Otherwise it names why the file counts as published and the fix; no absolute path and no
// git output goes into either.
func (g *publicGuard) published(key, abs string) (why, fix string, published bool) {
	g.loadTracked()
	switch {
	case errors.Is(g.trackedErr, repos.ErrNoRepository):
		return "this folder is marked public (public_repo: true) but is not a git repository yet, so opskit cannot keep " + key + " out of git once it starts",
			"start the repository with `git init`, then run `opskit sync`.", true
	case errors.Is(g.trackedErr, repos.ErrGitRefused):
		return "git refused this folder, so it cannot say whether " + key + " is tracked " + publicRepoNote + "; it counts as tracked",
			"run `git status` in this folder. If git calls the folder unsafe, run `git config --global --add safe.directory <this folder>`; then run `opskit sync` again.", true
	case g.trackedErr != nil:
		return "git did not answer, so it cannot say whether " + key + " is tracked " + publicRepoNote + "; it counts as tracked",
			"check that git is installed and works in this folder, then run `opskit sync` again.", true
	}
	if g.isTracked(key) {
		return "git tracks " + key + " " + publicRepoNote, trackedFix(key), true
	}
	root, err := g.root()
	if err != nil {
		return "opskit could not resolve this repository's folder " + publicRepoNote + ", so " + key + " counts as published", trackedFix(key), true
	}
	real, err := realPath(abs)
	if err != nil {
		return "opskit could not resolve where " + key + " leads " + publicRepoNote + ", so it counts as published", trackedFix(key), true
	}
	rel, err := filepath.Rel(root, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return key + " " + publicRepoNote + " leads through a link to a place outside the repository", trackedFix(key), true
	}
	relKey := paths.NormalizeLockKey(filepath.ToSlash(rel))
	if g.isTracked(relKey) {
		return key + " " + publicRepoNote + " leads through a link to " + relKey + ", which git tracks", trackedFix(key), true
	}
	if !g.excludesManaged {
		if harness.EffectiveProjection(g.bundle.Opskit) == "committed" {
			return key + " is " + publicRepoNote + ", and projection: committed tells opskit not to keep its files out of git",
				"set projection: local in .opskit.yaml for this repository, or add " + key + " to preserve_paths there; opskit then keeps its files out of git.", true
		}
		return key + " is " + publicRepoNote + ", whose folder is not the top of a git repository, so opskit cannot keep the file out of git", trackedFix(key), true
	}
	if !g.excluded[strings.ToLower(relKey)] {
		return key + " " + publicRepoNote + " leads through a link to " + relKey + ", which opskit does not keep out of git", trackedFix(key), true
	}
	return "", "", false
}

func (g *publicGuard) loadTracked() {
	if g.loaded {
		return
	}
	g.loaded = true
	files, err := g.lister(g.ctx, g.target.RepoRoot)
	if err != nil {
		g.trackedErr = err
		return
	}
	g.tracked = make(map[string]bool, len(files))
	for _, f := range files {
		g.tracked[strings.ToLower(paths.NormalizeLockKey(f))] = true
	}
}

// isTracked reports whether git's index holds rel. Case-insensitive on purpose: on Windows and
// macOS AGENTS.md and agents.md are one file, and treating a case twin as tracked can only refuse
// more, never publish more. Callers check trackedErr first.
func (g *publicGuard) isTracked(rel string) bool {
	g.loadTracked()
	return g.tracked[strings.ToLower(paths.NormalizeLockKey(rel))]
}

// sourcePublic reports whether a repository file opskit reads from (an include, .opskit.yaml, a
// local rule, skill folder or agent) is public: git answered and has it in its index; a folder
// only when git has every file in it. Untracked but not ignored is still private.
func (g *publicGuard) sourcePublic(rel string) bool {
	rel = paths.NormalizeLockKey(rel)
	if g.loadTracked(); g.trackedErr != nil || rel == "" {
		return false
	}
	dir := filepath.Join(g.target.RepoRoot, filepath.FromSlash(rel))
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return g.isTracked(rel)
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
		if !g.isTracked(rel + "/" + filepath.ToSlash(sub)) {
			all = false
			return fs.SkipAll
		}
		return nil
	})
	return err == nil && any && all
}

func (g *publicGuard) root() (string, error) {
	if !g.rootDone {
		g.rootDone = true
		g.realRoot, g.rootErr = realPath(g.target.RepoRoot)
	}
	return g.realRoot, g.rootErr
}

// realPath resolves every link in p as far as p exists: a symbolic link, and on Windows a junction,
// which Go reports as ModeIrregular and filepath.EvalSymlinks cannot follow. The part of p that does
// not exist yet is kept as written.
func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	vol := filepath.VolumeName(abs)
	parts := splitPath(abs[len(vol):])
	cur := vol + string(filepath.Separator)
	for i, hops := 0, 0; i < len(parts); i++ {
		next := filepath.Join(cur, parts[i])
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return filepath.Join(append([]string{next}, parts[i+1:]...)...), nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			cur = next
			continue
		}
		if hops++; hops > 40 {
			return "", fmt.Errorf("too many links")
		}
		dest, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(cur, dest)
		}
		dest = filepath.Clean(dest)
		vol = filepath.VolumeName(dest)
		parts = append(splitPath(dest[len(vol):]), parts[i+1:]...)
		cur, i = vol+string(filepath.Separator), -1
	}
	return cur, nil
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator }) {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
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
