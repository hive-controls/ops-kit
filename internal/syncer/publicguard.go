package syncer

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// publicGuard refuses, at the plan stage, every repo-scope write that would put text from a
// private source into a file git tracks in a repository whose .opskit.yaml says public_repo: true.
// It is the one place this rule lives: it reads only the IR bundle, the adapters' declared
// surfaces and git's index, so every adapter is covered alike.
//
// Fail closed: an IR document whose Origin is not OriginKit is private (an empty Origin too), a
// target that matches no declared surface is treated as carrying private text, and a git that
// cannot answer in a repository makes every file count as tracked.
type publicGuard struct {
	ctx      context.Context
	bundle   harness.IRBundle
	target   harness.Target
	adapters map[string]harness.HarnessAdapter
	lister   func(ctx context.Context, dir string) ([]string, error)

	surfaces map[string]harness.HarnessSurfaces

	loaded     bool
	tracked    map[string]bool // lower-cased slash paths
	trackedErr error
}

func newPublicGuard(ctx context.Context, bundle harness.IRBundle, target harness.Target, adapters map[string]harness.HarnessAdapter, lister func(context.Context, string) ([]string, error)) *publicGuard {
	if !bundle.Opskit.PublicRepo || strings.TrimSpace(target.RepoRoot) == "" {
		return nil
	}
	return &publicGuard{
		ctx:      ctx,
		bundle:   bundle,
		target:   target,
		adapters: adapters,
		lister:   lister,
		surfaces: make(map[string]harness.HarnessSurfaces),
	}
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
	if !g.isTracked(ch.LockKey) {
		return PlanItem{}, false
	}
	why := "git tracks " + ch.LockKey
	if g.trackedErr != nil {
		why = fmt.Sprintf("git could not say whether %s is tracked (%v), so it counts as tracked;", ch.LockKey, g.trackedErr)
	}
	reason := fmt.Sprintf("refused: %s in this public repository (public_repo: true), and the content would include text from %s; writing it would publish that text, so nothing was written. Fix: %s",
		why, strings.Join(sources, ", "), RefusalFix(ch.LockKey))
	return PlanItem{
		Action:  ActionRefusePrivate,
		Scope:   ch.Scope,
		LockKey: ch.LockKey,
		Path:    ch.Path,
		Reason:  reason,
		Change:  ch,
	}, true
}

// RefusalFix is the one-step way past a refuse_private row for lockKey: keep opskit's text out of
// the tracked file. For AGENTS.md the rules then go to each harness's untracked local file.
func RefusalFix(lockKey string) string {
	if strings.EqualFold(paths.NormalizeLockKey(lockKey), "AGENTS.md") {
		return "add AGENTS.md to preserve_paths in .opskit.yaml, or set projection: local for this repository; opskit then writes the rules to untracked local files instead."
	}
	return fmt.Sprintf("add %s to preserve_paths in .opskit.yaml; opskit then leaves that file alone.", paths.NormalizeLockKey(lockKey))
}

func (g *publicGuard) isTracked(lockKey string) bool {
	if !g.loaded {
		g.loaded = true
		files, err := g.lister(g.ctx, g.target.RepoRoot)
		if err != nil {
			g.trackedErr = err
		} else {
			g.tracked = make(map[string]bool, len(files))
			for _, f := range files {
				g.tracked[strings.ToLower(paths.NormalizeLockKey(f))] = true
			}
		}
	}
	if g.trackedErr != nil {
		return true
	}
	// Case-insensitive on purpose: on Windows and macOS AGENTS.md and agents.md are one file, and
	// treating a case twin as tracked can only refuse more, never publish more.
	return g.tracked[strings.ToLower(paths.NormalizeLockKey(lockKey))]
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
	switch {
	case hasInstruction(surf, key):
		g.instructionSources(ch, found)
	case hasMCP(surf, key):
		for name := range harness.ActiveMCPs(g.bundle.RepoMCPs) {
			origin := g.bundle.RepoMCPOrigins[name]
			if origin == harness.OriginRepoConfig {
				if g.isTracked(".opskit.yaml") {
					continue
				}
				found["MCP servers from an untracked .opskit.yaml"] = true
				continue
			}
			g.addOrigin(found, origin)
		}
	case hasHook(surf, key):
		// Hook configs hold only opskit's own fixed hook commands.
	default:
		if doc, ok := skillForKey(surf, key, g.bundle.RepoSkills); ok {
			g.addOrigin(found, doc)
		} else if origins, ok := agentsForKey(surf, key, g.bundle.RepoAgents); ok {
			for _, o := range origins {
				g.addOrigin(found, o)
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

func (g *publicGuard) addOrigin(found map[string]bool, origin string) {
	if origin == harness.OriginKit {
		return
	}
	found[originLabel(origin)] = true
}

// instructionSources finds private rule text and untracked include files in a rules file. The
// rules are spliced verbatim by harness.PlanRepoRules (every adapter uses it), so a private rule's
// normalized text appearing in the opskit-owned part of the file is the evidence.
func (g *publicGuard) instructionSources(ch harness.PlannedChange, found map[string]bool) {
	raw := ch.NewContent
	if raw == nil {
		var err error
		if raw, err = os.ReadFile(ch.Path); err != nil {
			found["content opskit could not read back ("+err.Error()+")"] = true
			return
		}
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if ch.Mode == harness.ModeSubtree {
		block, ok := harness.ExtractRuleBlock([]byte(text))
		if !ok {
			return
		}
		text = block
	}
	for _, r := range g.bundle.Rules {
		if r.Origin == harness.OriginKit {
			continue
		}
		frag := strings.TrimRightFunc(strings.ReplaceAll(r.Content, "\r\n", "\n"), unicode.IsSpace)
		if frag != "" && strings.Contains(text, frag) {
			found[originLabel(r.Origin)] = true
		}
	}
	for _, inc := range g.bundle.IncludeInstructions {
		rel := paths.NormalizeLockKey(inc.RelPath)
		if rel != "" && strings.Contains(text, rel) && !g.isTracked(rel) {
			found["an untracked include_instructions file"] = true
		}
	}
}

func originLabel(origin string) string {
	switch origin {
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

// skillForKey returns the Origin of the repo skill whose file key is, when key is under one of
// the adapter's repo skill folders and names a known skill.
func skillForKey(s harness.HarnessSurfaces, key string, skills []harness.SkillDoc) (string, bool) {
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
				return doc.Origin, true
			}
		}
	}
	return "", false
}

// agentsForKey returns the Origins an agent file (one agent) or an agent manifest (every repo
// agent) carries, when key is one of the adapter's repo agent targets naming known agents.
func agentsForKey(s harness.HarnessSurfaces, key string, agents []harness.AgentDoc) ([]string, bool) {
	for _, ag := range s.Agents {
		if ag.Scope != harness.ScopeRepo || ag.InspectOnly {
			continue
		}
		if ag.ManifestLockKey != "" && paths.NormalizeLockKey(ag.ManifestLockKey) == key {
			origins := make([]string, 0, len(agents))
			for _, doc := range agents {
				origins = append(origins, doc.Origin)
			}
			return origins, true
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
				return []string{doc.Origin}, true
			}
		}
	}
	return nil, false
}
