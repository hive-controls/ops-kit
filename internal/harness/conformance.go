package harness

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
)

// FixtureSetup creates a messy target workspace (with pre-existing foreign config/comments)
// and returns the adapter, target, IRBundle, plus verification hooks for foreign-data survival
// and prune cleanliness.
type FixtureSetup struct {
	Adapter             HarnessAdapter
	Target              Target
	Bundle              IRBundle
	CheckForeignSurvive func(root string) error
	CheckPrunedClean    func(root string) error
	PruneTargets        []PruneTarget
	ExpectZeroChanges   bool   // true only for detection/wake-only adapters (e.g., t3) with all write capabilities false
	MutateTargetPath    string // optional: path to mutate concurrently for CAS test; defaults to first planned change
}

// AdapterFactory constructs a fresh isolated fixture inside root.
type AdapterFactory func(root string) (FixtureSetup, error)

// CheckConformance verifies all mandatory HarnessAdapter invariants and returns any
// violations found (empty slice means fully compliant).
func CheckConformance(root string, factory AdapterFactory) []string {
	var failures []string
	ctx := context.Background()

	dir1 := filepath.Join(root, "idempotency")
	if err := os.MkdirAll(dir1, 0o755); err != nil {
		return []string{fmt.Sprintf("mkdir %s: %v", dir1, err)}
	}
	f1, err := factory(dir1)
	if err != nil {
		return []string{fmt.Sprintf("factory: %v", err)}
	}

	caps := f1.Adapter.Capabilities()
	_ = f1.Adapter.Detect(ctx, f1.Target)

	beforePlan, err := snapshotTree(dir1)
	if err != nil {
		return []string{fmt.Sprintf("snapshot before Plan: %v", err)}
	}
	changes1, err := f1.Adapter.Plan(ctx, f1.Bundle, f1.Target)
	if err != nil {
		return []string{fmt.Sprintf("Plan 1 failed: %v", err)}
	}
	afterPlan, err := snapshotTree(dir1)
	if err != nil {
		return []string{fmt.Sprintf("snapshot after Plan: %v", err)}
	}
	if !treesEqual(beforePlan, afterPlan) {
		failures = append(failures, "Plan mutated files on disk (dry-run invariant violated)")
	}
	if syms := findSymlinks(dir1); len(syms) > 0 {
		failures = append(failures, fmt.Sprintf("adapter created symlink(s) during Plan: %v", syms))
	}

	if f1.ExpectZeroChanges {
		if caps.Rules || caps.Skills || caps.Agents || caps.MCP || caps.Hooks {
			failures = append(failures, fmt.Sprintf("ExpectZeroChanges set on adapter %s with write capabilities %+v", f1.Adapter.Name(), caps))
		}
		if len(changes1) != 0 {
			failures = append(failures, fmt.Sprintf("ExpectZeroChanges adapter returned %d changes, want 0", len(changes1)))
		}
		return failures
	}

	if len(changes1) == 0 {
		return append(failures, "Plan 1 returned 0 changes (adapter did nothing)")
	}

	surfaces := f1.Adapter.Surfaces(f1.Target)
	for _, ch := range changes1 {
		if !surfaces.MatchesChange(ch) {
			failures = append(failures, fmt.Sprintf("Plan 1 (%s, scope=%s) emitted path %q not matching Surfaces(target) path/scope/lockKey", ch.LockKey, ch.Scope, ch.Path))
		}
		if ch.NewDigest == "" {
			failures = append(failures, fmt.Sprintf("Plan 1 (%s) omitted NewDigest", ch.LockKey))
		}
		if err := f1.Adapter.Apply(ctx, ch); err != nil {
			failures = append(failures, fmt.Sprintf("Apply 1 (%s) failed: %v", ch.Path, err))
		}
	}

	// Verify ScopeFilter isolation on all Surfaces(target) categories.
	checkScopeIsolation := func(want Scope) {
		scopedTarget := f1.Target
		scopedTarget.ScopeFilter = want
		s := f1.Adapter.Surfaces(scopedTarget)
		for _, is := range s.Instructions {
			if is.Scope != want {
				failures = append(failures, fmt.Sprintf("Surfaces(%s) leaked non-%s instruction surface %s", want, want, is.LockKey))
			}
		}
		for _, hs := range s.Hooks {
			if hs.Scope != want {
				failures = append(failures, fmt.Sprintf("Surfaces(%s) leaked non-%s hook surface %s", want, want, hs.LockKey))
			}
		}
		for _, ms := range s.MCPs {
			if ms.Scope != want {
				failures = append(failures, fmt.Sprintf("Surfaces(%s) leaked non-%s MCP surface %s", want, want, ms.LockKey))
			}
		}
		for _, ss := range s.Skills {
			if ss.Scope != want {
				failures = append(failures, fmt.Sprintf("Surfaces(%s) leaked non-%s skill surface %s", want, want, ss.LockPrefix))
			}
		}
		for _, as := range s.Agents {
			if as.Scope != want {
				failures = append(failures, fmt.Sprintf("Surfaces(%s) leaked non-%s agent surface %s", want, want, as.LockPrefix))
			}
		}
	}
	checkScopeIsolation(ScopeRepo)
	checkScopeIsolation(ScopeMachine)

	if f1.CheckForeignSurvive != nil {
		if err := f1.CheckForeignSurvive(dir1); err != nil {
			failures = append(failures, fmt.Sprintf("foreign content/comment preservation failed: %v", err))
		}
	}

	if syms := findSymlinks(dir1); len(syms) > 0 {
		failures = append(failures, fmt.Sprintf("adapter created symlink(s): %v", syms))
	}

	// 2nd Plan after Apply must emit desired entries marked NoOp=true with CurrentDigest == NewDigest
	// and write 0 bytes + 0 new backups on Apply.
	afterApply1, err := snapshotTree(dir1)
	if err != nil {
		failures = append(failures, fmt.Sprintf("snapshot after Apply 1: %v", err))
	}
	changes2, err := f1.Adapter.Plan(ctx, f1.Bundle, f1.Target)
	if err != nil {
		failures = append(failures, fmt.Sprintf("Plan 2 failed: %v", err))
	}
	if len(changes2) == 0 {
		failures = append(failures, "Plan 2 returned 0 entries (expected NoOp entries for kit.lock parity)")
	}
	for _, ch := range changes2 {
		if !ch.NoOp {
			failures = append(failures, fmt.Sprintf("Plan 2 (%s) expected NoOp=true after Apply 1", ch.LockKey))
		}
		if ch.CurrentDigest == "" || ch.CurrentDigest != ch.NewDigest {
			failures = append(failures, fmt.Sprintf("Plan 2 (%s) CurrentDigest=%q != NewDigest=%q", ch.LockKey, ch.CurrentDigest, ch.NewDigest))
		}
		if err := f1.Adapter.Apply(ctx, ch); err != nil {
			failures = append(failures, fmt.Sprintf("Apply 2 (%s) failed: %v", ch.Path, err))
		}
	}
	afterApply2, err := snapshotTree(dir1)
	if err != nil {
		failures = append(failures, fmt.Sprintf("snapshot after Apply 2: %v", err))
	}
	if !treesEqual(afterApply1, afterApply2) {
		failures = append(failures, "2nd Plan+Apply was not idempotent (disk bytes or backup files changed)")
	}

	// Concurrent-edit CAS refusal.
	dirCAS := filepath.Join(root, "cas")
	if err := os.MkdirAll(dirCAS, 0o755); err != nil {
		return append(failures, fmt.Sprintf("mkdir %s: %v", dirCAS, err))
	}
	fCAS, err := factory(dirCAS)
	if err != nil {
		return append(failures, fmt.Sprintf("CAS factory: %v", err))
	}
	casChanges, err := fCAS.Adapter.Plan(ctx, fCAS.Bundle, fCAS.Target)
	if err != nil || len(casChanges) == 0 {
		failures = append(failures, fmt.Sprintf("CAS Plan failed: len=%d err=%v", len(casChanges), err))
	} else {
		var targetChange PlannedChange
		foundWritable := false
		if fCAS.MutateTargetPath != "" {
			for _, ch := range casChanges {
				if ch.Path == fCAS.MutateTargetPath && !ch.NoOp {
					targetChange = ch
					foundWritable = true
					break
				}
			}
		} else {
			for _, ch := range casChanges {
				if !ch.NoOp {
					targetChange = ch
					foundWritable = true
					break
				}
			}
		}
		if !foundWritable {
			failures = append(failures, "CAS test found no non-NoOp PlannedChange")
		} else if err := os.MkdirAll(filepath.Dir(targetChange.Path), 0o755); err != nil {
			failures = append(failures, fmt.Sprintf("mkdir CAS target: %v", err))
		} else if err := os.WriteFile(targetChange.Path, []byte("concurrent external mutation\n"), 0o644); err != nil {
			failures = append(failures, fmt.Sprintf("mutate CAS target: %v", err))
		} else if err := fCAS.Adapter.Apply(ctx, targetChange); err == nil {
			failures = append(failures, fmt.Sprintf("CAS failure: Apply overwrote concurrently modified %s instead of refusing", targetChange.Path))
		}
	}

	// Clean prune removes only kit-owned entries and preserves foreign content.
	if len(f1.PruneTargets) > 0 {
		pruneChanges, err := f1.Adapter.Prune(ctx, f1.PruneTargets, f1.Target)
		if err != nil {
			failures = append(failures, fmt.Sprintf("Prune failed: %v", err))
		}
		for _, ch := range pruneChanges {
			if !surfaces.MatchesChange(ch) {
				failures = append(failures, fmt.Sprintf("Prune (%s, scope=%s) emitted path %q not matching Surfaces(target)", ch.LockKey, ch.Scope, ch.Path))
			}
			if ch.Mode == ModeSubtree && !ch.NoOp && ch.CurrentDigest == "" {
				failures = append(failures, fmt.Sprintf("Prune (%s) missing CurrentDigest on ModeSubtree change", ch.Path))
			}
			if err := f1.Adapter.Apply(ctx, ch); err != nil {
				failures = append(failures, fmt.Sprintf("Prune Apply (%s) failed: %v", ch.Path, err))
			}
		}
		if f1.CheckForeignSurvive != nil {
			if err := f1.CheckForeignSurvive(dir1); err != nil {
				failures = append(failures, fmt.Sprintf("foreign content lost after Prune: %v", err))
			}
		}
		if f1.CheckPrunedClean != nil {
			if err := f1.CheckPrunedClean(dir1); err != nil {
				failures = append(failures, fmt.Sprintf("kit-owned entries remained after Prune: %v", err))
			}
		}
	}

	// Uniform env_refs invariant: every MCP-capable adapter must reject env_refs on URL MCPs.
	if caps.MCP {
		badBundle := f1.Bundle
		badBundle.UserMCPs = map[string]formats.MCPServerSpec{
			"bad-url-mcp": {
				URL:     "https://example.invalid/mcp",
				EnvRefs: map[string]string{"API_KEY": "env.API_KEY"},
			},
		}
		if _, err := f1.Adapter.Plan(ctx, badBundle, Target{
			RepoRoot: f1.Target.RepoRoot,
			HomeDir:  f1.Target.HomeDir,
			Paths:    f1.Target.Paths,
		}); err == nil {
			failures = append(failures, fmt.Sprintf("adapter %s accepted URL MCP with env_refs; expected error", f1.Adapter.Name()))
		}
	}

	// Multi-file skill bundle projection + idempotency + pruning invariant.
	if caps.Skills {
		dirSkills := filepath.Join(root, "multifile-skills")
		if err := os.MkdirAll(dirSkills, 0o755); err != nil {
			failures = append(failures, fmt.Sprintf("mkdir %s: %v", dirSkills, err))
		} else if fSk, err := factory(dirSkills); err != nil {
			failures = append(failures, fmt.Sprintf("multifile skill factory: %v", err))
		} else {
			multiSkill := SkillDoc{
				Name:        "conformance-bundle",
				Description: "Multi-file conformance skill",
				Content:     "---\nname: conformance-bundle\ndescription: Multi-file conformance skill\n---\n\n# Bundle\n",
				Assets: []SkillAsset{
					{
						RelPath: "references/guide.md",
						Content: []byte("# Reference Guide\n"),
						Mode:    0o644,
					},
					{
						RelPath: "scripts/run.sh",
						Content: []byte("#!/bin/sh\necho ok\n"),
						Mode:    0o755,
					},
				},
			}
			skBundle := fSk.Bundle
			skBundle.Skills = []SkillDoc{multiSkill}
			skSurfaces := fSk.Adapter.Surfaces(fSk.Target)
			hasRepoSkills := false
			for _, ss := range skSurfaces.Skills {
				if ss.InspectOnly {
					continue
				}
				if ss.Scope == ScopeRepo {
					hasRepoSkills = true
					break
				}
			}
			if hasRepoSkills {
				skBundle.RepoSkills = []SkillDoc{multiSkill}
			}

			skChanges1, err := fSk.Adapter.Plan(ctx, skBundle, fSk.Target)
			if err != nil {
				failures = append(failures, fmt.Sprintf("multifile skill Plan 1 failed: %v", err))
			} else {
				var emittedPaths []string
				var scriptPaths []string
				var pruneTargets []PruneTarget
				emittedLockKeys := make(map[string]bool)
				for _, ch := range skChanges1 {
					normKey := filepath.ToSlash(ch.LockKey)
					if !strings.Contains(normKey, "conformance-bundle/") {
						continue
					}
					if !skSurfaces.MatchesChange(ch) {
						failures = append(failures, fmt.Sprintf("multifile skill Plan 1 (%s) did not match Surfaces(target)", ch.LockKey))
					}
					if err := fSk.Adapter.Apply(ctx, ch); err != nil {
						failures = append(failures, fmt.Sprintf("multifile skill Apply 1 (%s) failed: %v", ch.Path, err))
					}
					emittedLockKeys[normKey] = true
					if strings.HasSuffix(normKey, "/scripts/run.sh") {
						scriptPaths = append(scriptPaths, ch.Path)
					}
					emittedPaths = append(emittedPaths, ch.Path)
					pruneTargets = append(pruneTargets, PruneTarget{
						Scope:   ch.Scope,
						LockKey: ch.LockKey,
						Mode:    ch.Mode,
					})
				}
				for _, ss := range skSurfaces.Skills {
					if ss.InspectOnly {
						continue
					}
					if fSk.Target.ScopeFilter != "" && ss.Scope != fSk.Target.ScopeFilter {
						continue
					}
					if ss.Scope == ScopeRepo && strings.TrimSpace(fSk.Target.RepoRoot) == "" {
						continue
					}
					pref := strings.TrimSuffix(filepath.ToSlash(ss.LockPrefix), "/")
					for _, rel := range []string{"SKILL.md", "references/guide.md", "scripts/run.sh"} {
						wantKey := pref + "/conformance-bundle/" + rel
						if !emittedLockKeys[wantKey] {
							failures = append(failures, fmt.Sprintf("multifile skill Plan 1 omitted %s for scope %s", wantKey, ss.Scope))
						}
					}
				}
				for _, p := range emittedPaths {
					if _, serr := os.Stat(p); serr != nil {
						failures = append(failures, fmt.Sprintf("multifile skill Apply 1 did not create %s: %v", p, serr))
					}
				}
				if runtime.GOOS != "windows" {
					for _, sp := range scriptPaths {
						if info, serr := os.Stat(sp); serr == nil && info.Mode().Perm() != 0o755 {
							failures = append(failures, fmt.Sprintf("multifile skill script %s mode = %04o, want 0755", sp, info.Mode().Perm()))
						}
					}
				}
				skChanges2, err := fSk.Adapter.Plan(ctx, skBundle, fSk.Target)
				if err != nil {
					failures = append(failures, fmt.Sprintf("multifile skill Plan 2 failed: %v", err))
				} else {
					var refChange *PlannedChange
					for i := range skChanges2 {
						ch := skChanges2[i]
						normKey := filepath.ToSlash(ch.LockKey)
						if !strings.Contains(normKey, "conformance-bundle/") {
							continue
						}
						if !ch.NoOp {
							failures = append(failures, fmt.Sprintf("multifile skill Plan 2 (%s) expected NoOp=true", ch.LockKey))
						}
						if refChange == nil && strings.HasSuffix(normKey, "/references/guide.md") {
							cp := ch
							refChange = &cp
						}
					}
					if refChange != nil {
						if werr := os.WriteFile(refChange.Path, []byte("# tampered\n"), 0o644); werr != nil {
							failures = append(failures, fmt.Sprintf("multifile skill CAS setup %s: %v", refChange.Path, werr))
						} else {
							staleWrite := *refChange
							staleWrite.NoOp = false
							staleWrite.NewContent = []byte("# overwritten\n")
							if aerr := fSk.Adapter.Apply(ctx, staleWrite); aerr == nil {
								failures = append(failures, fmt.Sprintf("multifile skill Apply on modified %s succeeded, want CAS mismatch error", refChange.Path))
							}
							if rerr := os.WriteFile(refChange.Path, []byte("# Reference Guide\n"), 0o644); rerr != nil {
								failures = append(failures, fmt.Sprintf("multifile skill CAS restore %s: %v", refChange.Path, rerr))
							}
						}
					} else {
						failures = append(failures, "multifile skill Plan 2 omitted references/guide.md for CAS check")
					}
				}
				skPrune, err := fSk.Adapter.Prune(ctx, pruneTargets, fSk.Target)
				if err != nil {
					failures = append(failures, fmt.Sprintf("multifile skill Prune failed: %v", err))
				} else {
					if len(skPrune) != len(pruneTargets) {
						failures = append(failures, fmt.Sprintf("multifile skill Prune returned %d change(s), want %d", len(skPrune), len(pruneTargets)))
					}
					var pruneRef *PlannedChange
					for i := range skPrune {
						if strings.HasSuffix(filepath.ToSlash(skPrune[i].LockKey), "/references/guide.md") {
							cp := skPrune[i]
							pruneRef = &cp
							break
						}
					}
					if pruneRef == nil {
						failures = append(failures, "multifile skill Prune omitted references/guide.md for CAS check")
					} else {
						if werr := os.WriteFile(pruneRef.Path, []byte("# tampered-prune\n"), 0o644); werr != nil {
							failures = append(failures, fmt.Sprintf("multifile skill Prune CAS setup %s: %v", pruneRef.Path, werr))
						} else {
							if aerr := fSk.Adapter.Apply(ctx, *pruneRef); aerr == nil {
								failures = append(failures, fmt.Sprintf("multifile skill Prune Apply on modified %s succeeded, want CAS mismatch error", pruneRef.Path))
							}
							if rerr := os.WriteFile(pruneRef.Path, []byte("# Reference Guide\n"), 0o644); rerr != nil {
								failures = append(failures, fmt.Sprintf("multifile skill Prune CAS restore %s: %v", pruneRef.Path, rerr))
							}
						}
					}
					skBackupDir := filepath.Join(dirSkills, "backups")
					for _, ch := range skPrune {
						ch.BackupDir = skBackupDir
						if err := fSk.Adapter.Apply(ctx, ch); err != nil {
							failures = append(failures, fmt.Sprintf("multifile skill Prune Apply (%s) failed: %v", ch.Path, err))
						}
					}
					for _, p := range emittedPaths {
						if _, serr := os.Stat(p); !os.IsNotExist(serr) {
							failures = append(failures, fmt.Sprintf("multifile skill Prune left %s on disk", p))
						}
					}
					for _, ss := range skSurfaces.Skills {
						if ss.InspectOnly {
							continue
						}
						if fSk.Target.ScopeFilter != "" && ss.Scope != fSk.Target.ScopeFilter {
							continue
						}
						if ss.Scope == ScopeRepo && strings.TrimSpace(fSk.Target.RepoRoot) == "" {
							continue
						}
						if _, serr := os.Stat(filepath.Join(ss.Dir, "conformance-bundle")); !os.IsNotExist(serr) {
							failures = append(failures, fmt.Sprintf("multifile skill Prune left empty dir %s on disk", filepath.Join(ss.Dir, "conformance-bundle")))
						}
						if info, serr := os.Stat(ss.Dir); serr != nil || !info.IsDir() {
							failures = append(failures, fmt.Sprintf("multifile skill Prune removed PruneDirRoot %s (err=%v)", ss.Dir, serr))
						}
					}
				}
			}
		}

		// Thin pointer-stub skill conformance + PruneDirRoot foreign-file negative control.
		dirStub := filepath.Join(root, "stub-skills")
		if err := os.MkdirAll(dirStub, 0o755); err != nil {
			failures = append(failures, fmt.Sprintf("mkdir %s: %v", dirStub, err))
		} else if fStub, err := factory(dirStub); err != nil {
			failures = append(failures, fmt.Sprintf("stub skill factory: %v", err))
		} else {
			stubSurfaces := fStub.Adapter.Surfaces(fStub.Target)
			var repoSkillSurfaces []SkillSurface
			var machineSkillSurfaces []SkillSurface
			for _, ss := range stubSurfaces.Skills {
				if ss.InspectOnly {
					continue
				}
				if fStub.Target.ScopeFilter != "" && ss.Scope != fStub.Target.ScopeFilter {
					continue
				}
				if ss.Scope == ScopeRepo && strings.TrimSpace(fStub.Target.RepoRoot) != "" {
					repoSkillSurfaces = append(repoSkillSurfaces, ss)
				}
				if ss.Scope == ScopeMachine {
					machineSkillSurfaces = append(machineSkillSurfaces, ss)
				}
			}

			stubSkill := SkillDoc{
				Name:         "conformance-stub",
				Description:  "Repo pointer-stub conformance skill",
				Content:      "---\nname: conformance-stub\ndescription: Repo pointer-stub conformance skill\nallowed-tools: Read, Grep\n---\n\n# Secret Full Body Should Not Duplicate\n",
				CanonicalDir: ".opskit/local-skills/conformance-stub-dir",
				Assets: []SkillAsset{
					{
						RelPath: "references/should-not-emit.md",
						Content: []byte("# Should not duplicate\n"),
						Mode:    0o644,
					},
				},
			}

			// Negative control: CanonicalDir in machine-scoped Skills must fail closed.
			if len(machineSkillSurfaces) > 0 {
				badMachineBundle := fStub.Bundle
				badMachineBundle.Skills = []SkillDoc{stubSkill}
				if _, err := fStub.Adapter.Plan(ctx, badMachineBundle, fStub.Target); err == nil {
					failures = append(failures, fmt.Sprintf("adapter %s accepted CanonicalDir pointer-stub skill in ScopeMachine; expected error", fStub.Adapter.Name()))
				}
			}

			// Positive repo-scope pointer-stub projection, idempotency, and empty-dir prune.
			if len(repoSkillSurfaces) > 0 {
				stubBundle := fStub.Bundle
				stubBundle.RepoSkills = []SkillDoc{stubSkill}
				stubChanges1, err := fStub.Adapter.Plan(ctx, stubBundle, fStub.Target)
				if err != nil {
					failures = append(failures, fmt.Sprintf("stub skill Plan 1 failed: %v", err))
				} else {
					emittedStubKeys := make(map[string]bool)
					var stubPruneTargets []PruneTarget
					for _, ch := range stubChanges1 {
						normKey := filepath.ToSlash(ch.LockKey)
						if !strings.Contains(normKey, "conformance-stub/") {
							continue
						}
						if !strings.HasSuffix(normKey, "/conformance-stub/SKILL.md") {
							failures = append(failures, fmt.Sprintf("stub skill Plan 1 emitted unexpected asset %s", ch.LockKey))
						}
						if !stubSurfaces.MatchesChange(ch) {
							failures = append(failures, fmt.Sprintf("stub skill Plan 1 (%s) did not match Surfaces(target)", ch.LockKey))
						}
						if err := fStub.Adapter.Apply(ctx, ch); err != nil {
							failures = append(failures, fmt.Sprintf("stub skill Apply 1 (%s) failed: %v", ch.Path, err))
						}
						rawStub, rerr := os.ReadFile(ch.Path)
						if rerr != nil {
							failures = append(failures, fmt.Sprintf("stub skill read %s: %v", ch.Path, rerr))
						} else {
							body := string(rawStub)
							if !strings.Contains(body, "allowed-tools: Read, Grep") {
								failures = append(failures, fmt.Sprintf("stub skill %s lost extra frontmatter key", ch.Path))
							}
							if !strings.Contains(body, "Canonical skill definition: `.opskit/local-skills/conformance-stub-dir/SKILL.md`.") {
								failures = append(failures, fmt.Sprintf("stub skill %s missing canonical pointer", ch.Path))
							}
							if strings.Contains(body, "Secret Full Body Should Not Duplicate") {
								failures = append(failures, fmt.Sprintf("stub skill %s duplicated full body", ch.Path))
							}
						}
						emittedStubKeys[normKey] = true
						stubPruneTargets = append(stubPruneTargets, PruneTarget{
							Scope:   ch.Scope,
							LockKey: ch.LockKey,
							Mode:    ch.Mode,
						})
					}
					for _, ss := range repoSkillSurfaces {
						pref := strings.TrimSuffix(filepath.ToSlash(ss.LockPrefix), "/")
						wantKey := pref + "/conformance-stub/SKILL.md"
						if !emittedStubKeys[wantKey] {
							failures = append(failures, fmt.Sprintf("stub skill Plan 1 omitted %s", wantKey))
						}
					}
					stubChanges2, err := fStub.Adapter.Plan(ctx, stubBundle, fStub.Target)
					if err != nil {
						failures = append(failures, fmt.Sprintf("stub skill Plan 2 failed: %v", err))
					} else {
						for _, ch := range stubChanges2 {
							if strings.Contains(filepath.ToSlash(ch.LockKey), "conformance-stub/") && !ch.NoOp {
								failures = append(failures, fmt.Sprintf("stub skill Plan 2 (%s) expected NoOp=true", ch.LockKey))
							}
						}
					}
					stubPrune, err := fStub.Adapter.Prune(ctx, stubPruneTargets, fStub.Target)
					stubBackupDir := filepath.Join(dirStub, "backups")
					if err != nil {
						failures = append(failures, fmt.Sprintf("stub skill Prune failed: %v", err))
					} else {
						for _, ch := range stubPrune {
							ch.BackupDir = stubBackupDir
							if err := fStub.Adapter.Apply(ctx, ch); err != nil {
								failures = append(failures, fmt.Sprintf("stub skill Prune Apply (%s) failed: %v", ch.Path, err))
							}
						}
						for _, ss := range repoSkillSurfaces {
							if _, serr := os.Stat(filepath.Join(ss.Dir, "conformance-stub")); !os.IsNotExist(serr) {
								failures = append(failures, fmt.Sprintf("stub skill Prune left empty dir %s", filepath.Join(ss.Dir, "conformance-stub")))
							}
							if info, serr := os.Stat(ss.Dir); serr != nil || !info.IsDir() {
								failures = append(failures, fmt.Sprintf("stub skill Prune removed PruneDirRoot %s (err=%v)", ss.Dir, serr))
							}
						}
					}
				}
			}

			// Negative control: PruneDirRoot must preserve non-empty foreign dirs and PruneDirRoot itself.
			allActiveSkillSurfaces := append(append([]SkillSurface(nil), repoSkillSurfaces...), machineSkillSurfaces...)
			for _, ss := range allActiveSkillSurfaces {
				foreignRefDir := filepath.Join(ss.Dir, "conformance-foreign", "references")
				if err := os.MkdirAll(foreignRefDir, 0o755); err != nil {
					failures = append(failures, fmt.Sprintf("mkdir foreign ref dir %s: %v", foreignRefDir, err))
					continue
				}
				managedPath := filepath.Join(foreignRefDir, "stale.md")
				foreignPath := filepath.Join(foreignRefDir, "user-foreign.txt")
				if err := os.WriteFile(managedPath, []byte("# stale\n"), 0o644); err != nil {
					failures = append(failures, fmt.Sprintf("write managed %s: %v", managedPath, err))
					continue
				}
				if err := os.WriteFile(foreignPath, []byte("keep foreign\n"), 0o644); err != nil {
					failures = append(failures, fmt.Sprintf("write foreign %s: %v", foreignPath, err))
					continue
				}
				pref := strings.TrimSuffix(filepath.ToSlash(ss.LockPrefix), "/")
				foreignPrune, err := fStub.Adapter.Prune(ctx, []PruneTarget{{
					Scope:   ss.Scope,
					LockKey: pref + "/conformance-foreign/references/stale.md",
					Mode:    ModeFile,
				}}, fStub.Target)
				if err != nil {
					failures = append(failures, fmt.Sprintf("foreign Prune (%s) failed: %v", ss.LockPrefix, err))
					continue
				}
				foreignBackupDir := filepath.Join(dirStub, "backups")
				for _, ch := range foreignPrune {
					ch.BackupDir = foreignBackupDir
					if err := fStub.Adapter.Apply(ctx, ch); err != nil {
						failures = append(failures, fmt.Sprintf("foreign Prune Apply (%s) failed: %v", ch.Path, err))
					}
				}
				if _, serr := os.Stat(managedPath); !os.IsNotExist(serr) {
					failures = append(failures, fmt.Sprintf("foreign Prune left stale file %s", managedPath))
				}
				if data, rerr := os.ReadFile(foreignPath); rerr != nil || string(data) != "keep foreign\n" {
					failures = append(failures, fmt.Sprintf("foreign Prune damaged foreign file %s (err=%v)", foreignPath, rerr))
				}
				if info, serr := os.Stat(ss.Dir); serr != nil || !info.IsDir() {
					failures = append(failures, fmt.Sprintf("foreign Prune removed PruneDirRoot %s (err=%v)", ss.Dir, serr))
				}
			}
		}
	}

	// Native agent projection + idempotency + CAS + prune + empty-dir + foreign-agent survival invariant.
	if caps.Agents {
		dirAgents := filepath.Join(root, "agents-conformance")
		if err := os.MkdirAll(dirAgents, 0o755); err != nil {
			failures = append(failures, fmt.Sprintf("mkdir %s: %v", dirAgents, err))
		} else if fAg, err := factory(dirAgents); err != nil {
			failures = append(failures, fmt.Sprintf("agents factory: %v", err))
		} else {
			agSurfaces := fAg.Adapter.Surfaces(fAg.Target)
			var activeAgentSurfaces []AgentSurface
			hasRepoAgents := false
			hasMachineAgents := false
			for _, as := range agSurfaces.Agents {
				if as.InspectOnly {
					continue
				}
				if fAg.Target.ScopeFilter != "" && as.Scope != fAg.Target.ScopeFilter {
					continue
				}
				if as.Scope == ScopeRepo && strings.TrimSpace(fAg.Target.RepoRoot) == "" {
					continue
				}
				activeAgentSurfaces = append(activeAgentSurfaces, as)
				if as.Scope == ScopeRepo {
					hasRepoAgents = true
				}
				if as.Scope == ScopeMachine {
					hasMachineAgents = true
				}
			}
			if len(activeAgentSurfaces) == 0 {
				failures = append(failures, fmt.Sprintf("adapter %s sets Capabilities.Agents=true but declares no writable AgentSurfaces", fAg.Adapter.Name()))
			} else {
				auditor := AgentDoc{
					Name:        "conformance-auditor",
					Description: "Read-only conformance audit subagent.",
					Mode:        "subagent",
					ReadOnly:    true,
					Tools:       []string{"read", "search"},
					ModelTier:   "high",
					MaxTurns:    15,
					Skills:      []string{"ui-verify"},
					Body:        "# Conformance Auditor\n\nInspect files read-only.\n",
				}
				agBundle := fAg.Bundle
				if hasMachineAgents {
					agBundle.Agents = []AgentDoc{auditor}
				}
				if hasRepoAgents {
					agBundle.RepoAgents = []AgentDoc{auditor}
				}

				// Negative control: pre-existing foreign agent file in every writable AgentSurface must survive Plan, Apply, and Prune!
				foreignFiles := make(map[string]string, len(activeAgentSurfaces))
				for _, as := range activeAgentSurfaces {
					ext := as.Ext
					if ext == "" {
						ext = ".md"
					}
					if err := os.MkdirAll(as.Dir, 0o755); err != nil {
						failures = append(failures, fmt.Sprintf("agents mkdir %s: %v", as.Dir, err))
						continue
					}
					fp := filepath.Join(as.Dir, "user-foreign"+ext)
					if err := os.WriteFile(fp, []byte("# user hand-authored foreign agent\n"), 0o644); err != nil {
						failures = append(failures, fmt.Sprintf("agents write foreign %s: %v", fp, err))
						continue
					}
					foreignFiles[as.LockPrefix] = fp
				}

				agChanges1, err := fAg.Adapter.Plan(ctx, agBundle, fAg.Target)
				if err != nil {
					failures = append(failures, fmt.Sprintf("agents Plan 1 failed: %v", err))
				} else {
					isAgentChange := func(ch PlannedChange) bool {
						nk := filepath.ToSlash(ch.LockKey)
						for _, as := range activeAgentSurfaces {
							if as.Scope != ch.Scope {
								continue
							}
							if as.ManifestLockKey != "" && nk == filepath.ToSlash(as.ManifestLockKey) {
								return true
							}
							if as.LockPrefix != "" && strings.HasPrefix(nk, filepath.ToSlash(as.LockPrefix)) {
								return true
							}
						}
						return false
					}

					emittedKeys := make(map[string]bool)
					var emittedPaths []string
					var pruneTargets []PruneTarget
					var firstAgentChange *PlannedChange
					for i := range agChanges1 {
						ch := agChanges1[i]
						if !isAgentChange(ch) {
							continue
						}
						if !agSurfaces.MatchesChange(ch) {
							failures = append(failures, fmt.Sprintf("agents Plan 1 (%s) did not match Surfaces(target)", ch.LockKey))
						}
						if err := fAg.Adapter.Apply(ctx, ch); err != nil {
							failures = append(failures, fmt.Sprintf("agents Apply 1 (%s) failed: %v", ch.Path, err))
						}
						emittedKeys[string(ch.Scope)+"|"+filepath.ToSlash(ch.LockKey)] = true
						emittedPaths = append(emittedPaths, ch.Path)
						pruneTargets = append(pruneTargets, PruneTarget{
							Scope:   ch.Scope,
							LockKey: ch.LockKey,
							Mode:    ch.Mode,
						})
						if firstAgentChange == nil && strings.Contains(filepath.ToSlash(ch.LockKey), "conformance-auditor") {
							cp := ch
							firstAgentChange = &cp
						}
					}

					for _, as := range activeAgentSurfaces {
						ext := as.Ext
						if ext == "" {
							ext = ".md"
						}
						wantKey := string(as.Scope) + "|" + filepath.ToSlash(as.LockPrefix) + "conformance-auditor" + ext
						if !emittedKeys[wantKey] {
							failures = append(failures, fmt.Sprintf("agents Plan 1 omitted %s", wantKey))
						}
						if as.ManifestLockKey != "" {
							wantManifest := string(as.Scope) + "|" + filepath.ToSlash(as.ManifestLockKey)
							if !emittedKeys[wantManifest] {
								failures = append(failures, fmt.Sprintf("agents Plan 1 omitted plugin manifest %s", wantManifest))
							}
						}
					}
					for _, p := range emittedPaths {
						if _, serr := os.Stat(p); serr != nil {
							failures = append(failures, fmt.Sprintf("agents Apply 1 did not create %s: %v", p, serr))
						}
					}

					// Plan 2 must be NoOp=true.
					agChanges2, err := fAg.Adapter.Plan(ctx, agBundle, fAg.Target)
					if err != nil {
						failures = append(failures, fmt.Sprintf("agents Plan 2 failed: %v", err))
					} else {
						for _, ch := range agChanges2 {
							if isAgentChange(ch) && !ch.NoOp {
								failures = append(failures, fmt.Sprintf("agents Plan 2 (%s) expected NoOp=true", ch.LockKey))
							}
						}
					}

					// Concurrent-edit CAS refusal on agent file.
					if firstAgentChange != nil {
						origBytes, rerr := os.ReadFile(firstAgentChange.Path)
						if rerr != nil {
							failures = append(failures, fmt.Sprintf("agents CAS read %s: %v", firstAgentChange.Path, rerr))
						} else {
							if werr := os.WriteFile(firstAgentChange.Path, []byte("# tampered agent\n"), 0o644); werr != nil {
								failures = append(failures, fmt.Sprintf("agents CAS mutate %s: %v", firstAgentChange.Path, werr))
							} else {
								stale := *firstAgentChange
								stale.NoOp = false
								stale.NewContent = []byte("# overwritten\n")
								if aerr := fAg.Adapter.Apply(ctx, stale); aerr == nil {
									failures = append(failures, fmt.Sprintf("agents Apply on concurrently modified %s succeeded, want CAS error", firstAgentChange.Path))
								}
								if rerr := os.WriteFile(firstAgentChange.Path, origBytes, 0o644); rerr != nil {
									failures = append(failures, fmt.Sprintf("agents CAS restore %s: %v", firstAgentChange.Path, rerr))
								}
							}
						}
					}

					// Prune removes kit-owned agent files while foreign hand-authored agent files survive.
					agPrune, err := fAg.Adapter.Prune(ctx, pruneTargets, fAg.Target)
					if err != nil {
						failures = append(failures, fmt.Sprintf("agents Prune failed: %v", err))
					} else {
						if len(agPrune) != len(pruneTargets) {
							failures = append(failures, fmt.Sprintf("agents Prune returned %d change(s), want %d", len(agPrune), len(pruneTargets)))
						}
						agBackupDir := filepath.Join(dirAgents, "backups")
						for _, ch := range agPrune {
							if !agSurfaces.MatchesChange(ch) {
								failures = append(failures, fmt.Sprintf("agents Prune (%s) did not match Surfaces(target)", ch.LockKey))
							}
							ch.BackupDir = agBackupDir
							if err := fAg.Adapter.Apply(ctx, ch); err != nil {
								failures = append(failures, fmt.Sprintf("agents Prune Apply (%s) failed: %v", ch.Path, err))
							}
						}
						for _, p := range emittedPaths {
							if _, serr := os.Stat(p); !os.IsNotExist(serr) {
								failures = append(failures, fmt.Sprintf("agents Prune left %s on disk", p))
							}
						}
						for _, fp := range foreignFiles {
							data, rerr := os.ReadFile(fp)
							if rerr != nil || string(data) != "# user hand-authored foreign agent\n" {
								failures = append(failures, fmt.Sprintf("agents Prune damaged foreign agent file %s (err=%v)", fp, rerr))
							}
						}
					}

					// Empty-dir cleanup check (when no foreign files remain in AgentSurface.Dir).
					dirEmpty := filepath.Join(root, "agents-empty-cleanup")
					if err := os.MkdirAll(dirEmpty, 0o755); err != nil {
						failures = append(failures, fmt.Sprintf("mkdir %s: %v", dirEmpty, err))
					} else if fEmpty, err := factory(dirEmpty); err != nil {
						failures = append(failures, fmt.Sprintf("agents empty-cleanup factory: %v", err))
					} else {
						emptyBundle := fEmpty.Bundle
						if hasMachineAgents {
							emptyBundle.Agents = []AgentDoc{auditor}
						}
						if hasRepoAgents {
							emptyBundle.RepoAgents = []AgentDoc{auditor}
						}
						emptySurfaces := fEmpty.Adapter.Surfaces(fEmpty.Target)
						var emptyActive []AgentSurface
						for _, as := range emptySurfaces.Agents {
							if as.InspectOnly {
								continue
							}
							if fEmpty.Target.ScopeFilter != "" && as.Scope != fEmpty.Target.ScopeFilter {
								continue
							}
							if as.Scope == ScopeRepo && strings.TrimSpace(fEmpty.Target.RepoRoot) == "" {
								continue
							}
							emptyActive = append(emptyActive, as)
						}
						// Ensure empty-cleanup workspace starts with no factory-seeded foreign files in AgentSurface.Dir.
						for _, as := range emptyActive {
							_ = os.RemoveAll(as.Dir)
							if as.ManifestPath != "" {
								_ = os.RemoveAll(filepath.Dir(as.ManifestPath))
							}
						}
						eChanges, err := fEmpty.Adapter.Plan(ctx, emptyBundle, fEmpty.Target)
						if err != nil {
							failures = append(failures, fmt.Sprintf("agents empty-cleanup Plan failed: %v", err))
						} else {
							var ePruneTargets []PruneTarget
							for _, ch := range eChanges {
								nk := filepath.ToSlash(ch.LockKey)
								matched := false
								for _, as := range emptyActive {
									if as.Scope != ch.Scope {
										continue
									}
									if (as.ManifestLockKey != "" && nk == filepath.ToSlash(as.ManifestLockKey)) ||
										(as.LockPrefix != "" && strings.HasPrefix(nk, filepath.ToSlash(as.LockPrefix))) {
										matched = true
										break
									}
								}
								if !matched {
									continue
								}
								if err := fEmpty.Adapter.Apply(ctx, ch); err != nil {
									failures = append(failures, fmt.Sprintf("agents empty-cleanup Apply (%s) failed: %v", ch.Path, err))
								}
								ePruneTargets = append(ePruneTargets, PruneTarget{Scope: ch.Scope, LockKey: ch.LockKey, Mode: ch.Mode})
							}
							ePrunes, err := fEmpty.Adapter.Prune(ctx, ePruneTargets, fEmpty.Target)
							if err != nil {
								failures = append(failures, fmt.Sprintf("agents empty-cleanup Prune failed: %v", err))
							} else {
								eBackupDir := filepath.Join(dirEmpty, "backups")
								for _, ch := range ePrunes {
									ch.BackupDir = eBackupDir
									if err := fEmpty.Adapter.Apply(ctx, ch); err != nil {
										failures = append(failures, fmt.Sprintf("agents empty-cleanup Prune Apply (%s) failed: %v", ch.Path, err))
									}
								}
								for _, as := range emptyActive {
									if _, serr := os.Stat(as.Dir); !os.IsNotExist(serr) {
										failures = append(failures, fmt.Sprintf("agents empty-cleanup left empty dir %s", as.Dir))
									}
									if as.ManifestPath != "" {
										if _, serr := os.Stat(filepath.Dir(as.ManifestPath)); !os.IsNotExist(serr) {
											failures = append(failures, fmt.Sprintf("agents empty-cleanup left empty plugin dir %s", filepath.Dir(as.ManifestPath)))
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}

	return failures
}

// RunConformanceSuite runs CheckConformance and fails t if any invariant breaks.
func RunConformanceSuite(t *testing.T, factory AdapterFactory) {
	t.Helper()
	failures := CheckConformance(t.TempDir(), factory)
	for _, msg := range failures {
		t.Errorf("conformance violation: %s", msg)
	}
}

func snapshotTree(root string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = atomicfile.SHA256Hex(data)
		return nil
	})
	return out, err
}

func treesEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || vb != va {
			return false
		}
	}
	return true
}

// treesEqualIgnoreBackups remains available for diagnostics where backups are expected.
func treesEqualIgnoreBackups(a, b map[string]string) bool {
	filter := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			if bytes.Contains([]byte(k), []byte(".bak-")) {
				continue
			}
			out[k] = v
		}
		return out
	}
	return treesEqual(filter(a), filter(b))
}

func findSymlinks(root string) []string {
	var found []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			found = append(found, p)
		}
		return nil
	})
	return found
}
