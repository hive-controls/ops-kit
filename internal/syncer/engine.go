package syncer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// DefaultEngine implements Engine with 3-way heal-vs-protect reconciliation across
// dual-scope kit.lock ledgers and adapter injection.
type DefaultEngine struct {
	adapters []harness.HarnessAdapter
	resolver paths.Resolver
	store    LedgerStore
	Now      func() time.Time
	// Git is how the public-repo guard asks git about a repository (its index and its ignore
	// rules). nil means repos.DefaultGit().
	Git repos.Git
}

// NewEngine constructs a DefaultEngine with injected adapters, path resolver, and ledger store.
func NewEngine(adapters []harness.HarnessAdapter, resolver paths.Resolver, store LedgerStore) *DefaultEngine {
	if store == nil {
		store = NewFileLedgerStore()
	}
	if resolver.GOOS == "" && resolver.HomeDir == nil && resolver.LookupEnv == nil {
		resolver = paths.Default()
	}
	copied := make([]harness.HarnessAdapter, 0, len(adapters))
	for _, a := range adapters {
		if a != nil {
			copied = append(copied, a)
		}
	}
	return &DefaultEngine{
		adapters: copied,
		resolver: resolver,
		store:    store,
		Now:      time.Now,
	}
}

var _ Engine = (*DefaultEngine)(nil)

type scopeKey struct {
	scope   harness.Scope
	lockKey string
}

type plannedContext struct {
	result             PlanResult
	bundle             harness.IRBundle
	target             harness.Target
	wantRepo           bool
	wantMachine        bool
	repoLockPath       string
	machineLockPath    string
	repoLock           formats.KitLock
	machineLock        formats.KitLock
	allAdapters        map[string]harness.HarnessAdapter
	guard              *publicGuard
	repoExcludeEntries []string
	repoSlug           string
	dataDir            string
	backupDir          string
}

// Plan compiles the IR bundle, queries active adapters, reconciles against repo and machine
// kit.lock ledgers, and returns the 3-way sync plan without mutating disk.
func (e *DefaultEngine) Plan(ctx context.Context, opts Options) (PlanResult, error) {
	pc, err := e.planInternal(ctx, opts, true)
	if err != nil {
		return PlanResult{}, err
	}
	return pc.result, nil
}

// Apply executes the 3-way sync plan, updating repo and machine kit.lock ledgers and
// public-repo .git/info/exclude blocks. When DryRun or Check is set, no files or ledgers
// are modified.
func (e *DefaultEngine) Apply(ctx context.Context, opts Options) (ApplyResult, error) {
	pc, err := e.planInternal(ctx, opts, opts.DryRun || opts.Check)
	if err != nil {
		return ApplyResult{}, err
	}

	items := make([]PlanItem, len(pc.result.Items))
	copy(items, pc.result.Items)
	res := ApplyResult{
		Items: items,
	}

	if opts.DryRun || opts.Check {
		for _, item := range res.Items {
			switch item.Action {
			case ActionCreate:
				res.Applied++
			case ActionHeal:
				res.Healed++
			case ActionSkipUnchanged:
				res.Skipped++
			case ActionProtectModified:
				res.Protected++
			case ActionPrune:
				res.Pruned++
			case ActionRefusePrivate:
				res.Refused++
			}
		}
		return res, nil
	}

	// The exclude block goes on disk before any file: no file opskit writes is ever outside it.
	// Then git, with the block in place, says which private targets it keeps out.
	if pc.wantRepo && shouldManageRepoExcludes(pc.bundle.Opskit) {
		if _, err := EnsureRepoExcludes(pc.target.RepoRoot, pc.repoExcludeEntries, shouldExcludeLocalAuthored(pc.bundle.Opskit), false); err != nil {
			return res, fmt.Errorf("update git info/exclude: %w", err)
		}
	}
	refusals := pc.guard.confirm()
	for i := range res.Items {
		if r, ok := refusals[scopeKey{scope: res.Items[i].Scope, lockKey: res.Items[i].LockKey}]; ok {
			res.Items[i] = r
		}
	}

	nowFn := e.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowUTC := nowFn().UTC().Format(time.RFC3339)

	var repoDirty, machineDirty, repoMutated bool
	var casErr error
	var fatalErr error

	ledgerFor := func(scope harness.Scope) (*formats.KitLock, *bool) {
		if scope == harness.ScopeRepo {
			return &pc.repoLock, &repoDirty
		}
		return &pc.machineLock, &machineDirty
	}

	for i := range res.Items {
		item := &res.Items[i]
		ledger, dirty := ledgerFor(item.Scope)

		switch item.Action {
		case ActionProtectModified:
			res.Protected++

		case ActionRefusePrivate:
			res.Refused++

		case ActionSkipUnchanged:
			res.Skipped++
			desiredEntry := buildLockEntry(item.Change, nowUTC)
			existing, ok := ledger.Entries[item.LockKey]
			if !ok || !lockEntryEquivalent(existing, desiredEntry) {
				ledger.Entries[item.LockKey] = desiredEntry
				*dirty = true
			}

		case ActionCreate, ActionHeal:
			adapter, ok := pc.allAdapters[item.Change.Adapter]
			if !ok {
				fatalErr = fmt.Errorf("apply %s: adapter %q not registered", item.LockKey, item.Change.Adapter)
				break
			}
			// A private target's missing folders and file are made empty and checked against the
			// file system's listing first; a name it stores otherwise refuses the row here.
			made, refusal, refused := pc.guard.place(item)
			if refused {
				*item = refusal
				res.Refused++
				continue
			}
			ch := item.Change
			if ch.BackupDir == "" {
				ch.BackupDir = pc.backupDir
			}
			if err := adapter.Apply(ctx, ch); err != nil {
				unplace(made)
				if errors.Is(err, atomicfile.ErrConcurrentModification) {
					item.Action = ActionConflictCAS
					item.Reason = err.Error()
					if casErr == nil {
						casErr = err
					}
					continue
				}
				fatalErr = fmt.Errorf("apply %s (%s): %w", item.Change.Adapter, item.LockKey, err)
				break
			}
			if item.Action == ActionCreate {
				res.Applied++
			} else {
				res.Healed++
			}
			if item.Scope == harness.ScopeRepo {
				repoMutated = true
			}
			ledger.Entries[item.LockKey] = buildLockEntry(item.Change, nowUTC)
			*dirty = true

		case ActionPrune:
			if !item.Change.NoOp {
				adapter, ok := pc.allAdapters[item.Change.Adapter]
				if !ok {
					fatalErr = fmt.Errorf("prune %s: adapter %q not registered", item.LockKey, item.Change.Adapter)
					break
				}
				ch := item.Change
				if ch.BackupDir == "" {
					ch.BackupDir = pc.backupDir
				}
				if err := adapter.Apply(ctx, ch); err != nil {
					if errors.Is(err, atomicfile.ErrConcurrentModification) {
						item.Action = ActionConflictCAS
						item.Reason = err.Error()
						if casErr == nil {
							casErr = err
						}
						continue
					}
					fatalErr = fmt.Errorf("prune %s (%s): %w", item.Change.Adapter, item.LockKey, err)
					break
				}
				if item.Scope == harness.ScopeRepo {
					repoMutated = true
				}
			}
			res.Pruned++
			if _, exists := ledger.Entries[item.LockKey]; exists {
				delete(ledger.Entries, item.LockKey)
				*dirty = true
			}
		}

		if fatalErr != nil {
			break
		}
	}

	// Persist any successfully committed ledger updates so ledgers accurately reflect disk state.
	if pc.wantRepo && repoDirty {
		if err := e.store.Save(pc.repoLockPath, pc.repoLock); err != nil {
			if fatalErr == nil {
				fatalErr = fmt.Errorf("save repo kit.lock: %w", err)
			}
		}
	}
	if pc.wantMachine && machineDirty {
		if err := e.store.Save(pc.machineLockPath, pc.machineLock); err != nil {
			if fatalErr == nil {
				fatalErr = fmt.Errorf("save machine kit.lock: %w", err)
			}
		}
	}

	if pc.wantRepo && !shouldManageRepoExcludes(pc.bundle.Opskit) && ((fatalErr == nil && casErr == nil) || repoMutated) {
		if _, err := cleanupRepoExcludeBlock(pc.target.RepoRoot, false); err != nil {
			if fatalErr == nil && casErr == nil {
				return res, fmt.Errorf("update git info/exclude: %w", err)
			}
		}
	}

	if fatalErr != nil {
		return res, fatalErr
	}
	if casErr != nil {
		return res, fmt.Errorf("sync apply aborted due to concurrent modification: %w", casErr)
	}

	if pc.wantRepo && strings.TrimSpace(pc.target.RepoRoot) != "" && pc.dataDir != "" {
		if _, uerr := repos.Upsert(ctx, pc.dataDir, repos.Entry{
			Root:       pc.target.RepoRoot,
			Slug:       pc.repoSlug,
			Projection: harness.EffectiveProjection(pc.bundle.Opskit),
			PublicRepo: pc.bundle.Opskit.PublicRepo,
			UpdatedAt:  nowUTC,
		}); uerr != nil {
			return res, fmt.Errorf("register repo in repos.json: %w", uerr)
		}
	}

	return res, nil
}

// planInternal builds the plan. predict: nothing is written after it (Plan, --dry-run, --check),
// so the public-repo guard asks git's ignore rules now; Apply asks them after writing the block.
func (e *DefaultEngine) planInternal(ctx context.Context, opts Options, predict bool) (*plannedContext, error) {
	if opts.RepoOnly && opts.MachineOnly {
		return nil, fmt.Errorf("sync options invalid: RepoOnly and MachineOnly are mutually exclusive")
	}

	resolver := e.resolver
	if opts.HomeDir != "" {
		home := filepath.Clean(opts.HomeDir)
		resolver.HomeDir = func() (string, error) { return home, nil }
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		h, err := resolver.Home()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		homeDir = h
	} else {
		homeDir = filepath.Clean(homeDir)
	}

	repoRoot := strings.TrimSpace(opts.RepoRoot)
	if repoRoot != "" {
		if abs, err := filepath.Abs(repoRoot); err == nil {
			repoRoot = filepath.Clean(abs)
		} else {
			repoRoot = filepath.Clean(repoRoot)
		}
	}
	if opts.RepoOnly && repoRoot == "" {
		return nil, fmt.Errorf("sync options invalid: RepoRoot is required when RepoOnly is set")
	}

	wantRepo := repoRoot != "" && !opts.MachineOnly
	wantMachine := !opts.RepoOnly

	var scopeFilter harness.Scope
	switch {
	case wantRepo && !wantMachine:
		scopeFilter = harness.ScopeRepo
	case wantMachine && !wantRepo:
		scopeFilter = harness.ScopeMachine
	}

	target := harness.Target{
		RepoRoot:    repoRoot,
		HomeDir:     homeDir,
		Paths:       resolver,
		ScopeFilter: scopeFilter,
	}

	bundle, repoSlug, err := compileIRBundle(ctx, resolver, repoRoot, wantRepo)
	if err != nil {
		return nil, err
	}

	// Index all adapters and determine active vs disabled adapters deterministically.
	allAdapters := make(map[string]harness.HarnessAdapter, len(e.adapters))
	sortedAdapters := make([]harness.HarnessAdapter, 0, len(e.adapters))
	for _, a := range e.adapters {
		name := a.Name()
		if _, dup := allAdapters[name]; dup {
			return nil, fmt.Errorf("duplicate harness adapter registered: %q", name)
		}
		allAdapters[name] = a
		sortedAdapters = append(sortedAdapters, a)
	}
	sort.Slice(sortedAdapters, func(i, j int) bool {
		return sortedAdapters[i].Name() < sortedAdapters[j].Name()
	})

	activeAdapters := make([]harness.HarnessAdapter, 0, len(sortedAdapters))
	uninstalledAdapters := make(map[string]bool)
	for _, a := range sortedAdapters {
		if pref, ok := bundle.Profile.Harnesses[a.Name()]; ok {
			if !pref.Enabled {
				continue
			}
		} else if !a.Detect(ctx, target).Installed {
			// Track adapters absent on this host (not explicitly disabled) so cross-OS/host
			// repo check/sync does not prune committed repo targets created on another machine.
			uninstalledAdapters[a.Name()] = true
			continue
		}
		activeAdapters = append(activeAdapters, a)
	}

	var repoLockPath, machineLockPath string
	var repoLock, machineLock formats.KitLock

	if wantRepo {
		repoLockPath = resolver.RepoLockPath(repoRoot)
		repoLock, err = e.store.Load(repoLockPath, harness.ScopeRepo)
		if err != nil {
			return nil, fmt.Errorf("load repo ledger: %w", err)
		}
		normalizeLedgerKeys(&repoLock)
	}
	if wantMachine {
		machineLockPath, err = resolver.MachineLockPath()
		if err != nil {
			return nil, fmt.Errorf("resolve machine ledger path: %w", err)
		}
		machineLock, err = e.store.Load(machineLockPath, harness.ScopeMachine)
		if err != nil {
			return nil, fmt.Errorf("load machine ledger: %w", err)
		}
		normalizeLedgerKeys(&machineLock)
	}

	prevKeys := make(map[string][]string)
	if wantRepo {
		for lk, entry := range repoLock.Entries {
			if len(entry.ManagedKeys) > 0 {
				cp := make([]string, len(entry.ManagedKeys))
				copy(cp, entry.ManagedKeys)
				prevKeys[harness.PreviousKeysLockKey(harness.ScopeRepo, lk)] = cp
			}
		}
	}
	if wantMachine {
		for lk, entry := range machineLock.Entries {
			if len(entry.ManagedKeys) > 0 {
				cp := make([]string, len(entry.ManagedKeys))
				copy(cp, entry.ManagedKeys)
				prevKeys[harness.PreviousKeysLockKey(harness.ScopeMachine, lk)] = cp
			}
		}
	}
	if len(prevKeys) > 0 {
		target.PreviousManagedKeys = prevKeys
	}

	// Collect and deduplicate PlannedChanges across active adapters.
	dedupChanges := make(map[scopeKey]harness.PlannedChange)
	emittedKeys := make(map[scopeKey]bool)

	for _, adapter := range activeAdapters {
		changes, err := adapter.Plan(ctx, bundle, target)
		if err != nil {
			return nil, fmt.Errorf("plan adapter %s: %w", adapter.Name(), err)
		}
		for _, ch := range changes {
			if ch.Scope == harness.ScopeRepo && !wantRepo {
				continue
			}
			if ch.Scope == harness.ScopeMachine && !wantMachine {
				continue
			}
			if ch.Scope != harness.ScopeRepo && ch.Scope != harness.ScopeMachine {
				return nil, fmt.Errorf("adapter %s emitted invalid scope %q for %s", adapter.Name(), ch.Scope, ch.LockKey)
			}
			ch.LockKey = paths.NormalizeLockKey(ch.LockKey)
			if ch.LockKey == "" {
				return nil, fmt.Errorf("adapter %s emitted empty LockKey for path %s", adapter.Name(), ch.Path)
			}
			if ch.NewDigest == "" && !ch.NoOp && !ch.Delete {
				// Such a change would record an empty sha256 in kit.lock. Removing what an adapter wrote
				// is the stale-entry prune's job: the adapter plans nothing for the key.
				return nil, fmt.Errorf("adapter %s planned %s with no content digest; leave removals to the stale-entry prune", adapter.Name(), ch.LockKey)
			}
			if ch.Scope == harness.ScopeRepo && matchesRepoPreservePath(ch.LockKey, bundle.Opskit.PreservePaths) {
				continue
			}
			if ch.Adapter == "" {
				ch.Adapter = adapter.Name()
			}
			if ch.Mode == "" {
				ch.Mode = harness.ModeFile
			}

			key := scopeKey{scope: ch.Scope, lockKey: ch.LockKey}
			if existing, exists := dedupChanges[key]; exists {
				if existing.NewDigest != ch.NewDigest || existing.Mode != ch.Mode {
					return nil, fmt.Errorf("conflicting planned content for %s:%s between adapters %s and %s",
						ch.Scope, ch.LockKey, existing.Adapter, ch.Adapter)
				}
				continue
			}
			dedupChanges[key] = ch
			emittedKeys[key] = true
		}
	}

	// Classify deduplicated changes using 3-way heal-vs-protect logic, after the public-repo guard:
	// a refusal wins over every other decision, --force included.
	items := make([]PlanItem, 0, len(dedupChanges))
	protected := 0
	refused := 0
	needsApply := false
	repoExcludeEntries := make([]string, 0)

	orderedKeys := make([]scopeKey, 0, len(dedupChanges))
	for k := range dedupChanges {
		orderedKeys = append(orderedKeys, k)
	}
	sort.Slice(orderedKeys, func(i, j int) bool {
		if orderedKeys[i].scope != orderedKeys[j].scope {
			return orderedKeys[i].scope < orderedKeys[j].scope
		}
		return orderedKeys[i].lockKey < orderedKeys[j].lockKey
	})
	guard := newPublicGuard(ctx, bundle, target, allAdapters, e.Git)
	guard.knowLedgers(repoLock, machineLock)
	ordered := make([]harness.PlannedChange, len(orderedKeys))
	for i, k := range orderedKeys {
		ordered[i] = dedupChanges[k]
	}
	refusals := guard.judge(ordered, predict)

	for _, k := range orderedKeys {
		ch := dedupChanges[k]
		var ledger formats.KitLock
		if ch.Scope == harness.ScopeRepo {
			ledger = repoLock
			repoExcludeEntries = append(repoExcludeEntries, ch.LockKey)
		} else {
			ledger = machineLock
		}

		if item, ok := refusals[k]; ok {
			refused++
			items = append(items, item)
			continue
		}
		lockEntry, hasLock := ledger.Entries[ch.LockKey]
		item := classifyChange(ch, lockEntry, hasLock, opts.Force)
		if item.Action == ActionProtectModified && !hasLock && ch.ExpectedSHA256 == emptyDigest && guard.isPending(k) {
			// An empty file at a private target no ledger records is the placeholder of a sync that
			// stopped before its write (guard.place): no one's content, and the write's check still
			// requires it to be empty.
			item.Action = ActionCreate
			item.Reason = "an empty file left by an interrupted sync; writing it"
		}
		if item.Action == ActionProtectModified {
			protected++
		}
		if item.Action == ActionCreate || item.Action == ActionHeal {
			needsApply = true
		}
		items = append(items, item)
	}

	// Plan stale lock entry pruning for active scopes.
	pruneScope := func(scope harness.Scope, ledger formats.KitLock) error {
		staleByAdapter := make(map[string][]harness.PruneTarget)
		lockKeys := make([]string, 0, len(ledger.Entries))
		for k := range ledger.Entries {
			lockKeys = append(lockKeys, k)
		}
		sort.Strings(lockKeys)

		for _, lk := range lockKeys {
			normKey := paths.NormalizeLockKey(lk)
			if emittedKeys[scopeKey{scope: scope, lockKey: normKey}] {
				continue
			}
			entry := ledger.Entries[lk]
			if scope == harness.ScopeRepo && uninstalledAdapters[entry.Adapter] {
				repoExcludeEntries = append(repoExcludeEntries, normKey)
				continue
			}
			mode := harness.ChangeMode(entry.Mode)
			if mode == "" {
				mode = harness.ModeFile
			}
			staleByAdapter[entry.Adapter] = append(staleByAdapter[entry.Adapter], harness.PruneTarget{
				Scope:       scope,
				LockKey:     normKey,
				Mode:        mode,
				ManagedKeys: append([]string(nil), entry.ManagedKeys...),
			})
		}

		adapterNames := make([]string, 0, len(staleByAdapter))
		for name := range staleByAdapter {
			adapterNames = append(adapterNames, name)
		}
		sort.Strings(adapterNames)

		for _, adapterName := range adapterNames {
			targets := staleByAdapter[adapterName]
			adapter, ok := allAdapters[adapterName]
			if !ok {
				for _, pt := range targets {
					// The file stays on disk, so it keeps its line in the exclude block.
					if scope == harness.ScopeRepo {
						repoExcludeEntries = append(repoExcludeEntries, pt.LockKey)
					}
					protected++
					items = append(items, PlanItem{
						Action:  ActionProtectModified,
						Scope:   scope,
						LockKey: pt.LockKey,
						Reason:  fmt.Sprintf("owning adapter %q is not registered; cannot safely prune stale entry", adapterName),
					})
				}
				continue
			}

			pruneChanges, err := adapter.Prune(ctx, targets, target)
			if err != nil {
				return fmt.Errorf("prune adapter %s (%s): %w", adapterName, scope, err)
			}

			seenPruned := make(map[string]bool, len(pruneChanges))
			for _, pch := range pruneChanges {
				pch.LockKey = paths.NormalizeLockKey(pch.LockKey)
				if pch.Scope != "" && pch.Scope != scope {
					continue
				}
				if pch.Scope == "" {
					pch.Scope = scope
				}
				if pch.Adapter == "" {
					pch.Adapter = adapterName
				}
				if pch.Mode == "" {
					pch.Mode = harness.ModeFile
				}
				seenPruned[pch.LockKey] = true

				entry := ledger.Entries[pch.LockKey]
				if pch.CurrentDigest != "" && pch.CurrentDigest != entry.SHA256 && !opts.Force {
					// The edited file stays on disk, so it keeps its line in the exclude block: without
					// it, git would no longer ignore what an earlier sync wrote there.
					if scope == harness.ScopeRepo {
						repoExcludeEntries = append(repoExcludeEntries, pch.LockKey)
					}
					protected++
					items = append(items, PlanItem{
						Action:  ActionProtectModified,
						Scope:   pch.Scope,
						LockKey: pch.LockKey,
						Path:    pch.Path,
						Reason:  "stale target has local edits differing from kit.lock; refusing to prune without --force",
						Change:  pch,
					})
					continue
				}
				if opts.Force && pch.CurrentDigest != "" && pch.CurrentDigest != entry.SHA256 {
					pch.Backup = true
				}
				needsApply = true
				items = append(items, PlanItem{
					Action:  ActionPrune,
					Scope:   pch.Scope,
					LockKey: pch.LockKey,
					Path:    pch.Path,
					Reason:  "stale kit.lock entry no longer emitted by active adapters",
					Change:  pch,
				})
			}

			// If adapter.Prune omitted a stale target (e.g. already deleted from disk),
			// schedule a no-op prune so Apply cleans the stale key from kit.lock.
			for _, pt := range targets {
				normKey := paths.NormalizeLockKey(pt.LockKey)
				if seenPruned[normKey] {
					continue
				}
				needsApply = true
				items = append(items, PlanItem{
					Action:  ActionPrune,
					Scope:   scope,
					LockKey: pt.LockKey,
					Reason:  "stale kit.lock entry already absent on disk",
					Change: harness.PlannedChange{
						Scope:   scope,
						Mode:    pt.Mode,
						LockKey: pt.LockKey,
						Adapter: adapterName,
						Delete:  true,
						NoOp:    true,
					},
				})
			}
		}
		return nil
	}

	if wantRepo {
		if err := pruneScope(harness.ScopeRepo, repoLock); err != nil {
			return nil, err
		}
	}
	if wantMachine {
		if err := pruneScope(harness.ScopeMachine, machineLock); err != nil {
			return nil, err
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Scope != items[j].Scope {
			// Repo scope before machine scope for readability.
			return items[i].Scope == harness.ScopeRepo
		}
		if items[i].LockKey != items[j].LockKey {
			return items[i].LockKey < items[j].LockKey
		}
		return items[i].Action < items[j].Action
	})

	if wantRepo {
		var excludeChanged bool
		var err error
		if shouldManageRepoExcludes(bundle.Opskit) {
			excludeChanged, err = EnsureRepoExcludes(repoRoot, repoExcludeEntries, shouldExcludeLocalAuthored(bundle.Opskit), true)
		} else {
			excludeChanged, err = cleanupRepoExcludeBlock(repoRoot, true)
		}
		if err != nil {
			return nil, fmt.Errorf("check git info/exclude: %w", err)
		}
		if excludeChanged {
			needsApply = true
		}
	}

	var dataDir, backupDir string
	if resolvedDataDir, dErr := resolver.DataDir(); dErr == nil && strings.TrimSpace(resolvedDataDir) != "" {
		dataDir = resolvedDataDir
		backupDir = filepath.Join(resolvedDataDir, "backups")
	}

	return &plannedContext{
		result: PlanResult{
			Items:      items,
			NeedsApply: needsApply,
			Protected:  protected,
			Refused:    refused,
		},
		bundle:             bundle,
		target:             target,
		wantRepo:           wantRepo,
		wantMachine:        wantMachine,
		repoLockPath:       repoLockPath,
		machineLockPath:    machineLockPath,
		repoLock:           repoLock,
		machineLock:        machineLock,
		allAdapters:        allAdapters,
		guard:              guard,
		repoExcludeEntries: repoExcludeEntries,
		repoSlug:           repoSlug,
		dataDir:            dataDir,
		backupDir:          backupDir,
	}, nil
}

func classifyChange(ch harness.PlannedChange, lockEntry formats.KitLockEntry, hasLock, force bool) PlanItem {
	item := PlanItem{
		Scope:   ch.Scope,
		LockKey: ch.LockKey,
		Path:    ch.Path,
		Change:  ch,
	}

	switch {
	case ch.CurrentDigest == "":
		item.Action = ActionCreate
		if hasLock {
			item.Reason = "previously tracked target absent on disk; recreating"
		} else {
			item.Reason = "target absent on disk"
		}

	case ch.NoOp || ch.CurrentDigest == ch.NewDigest:
		item.Action = ActionSkipUnchanged
		item.Reason = "up to date"

	case hasLock && ch.CurrentDigest == lockEntry.SHA256:
		item.Action = ActionHeal
		item.Reason = "kit-owned content unmodified locally; healing to new baseline"

	case force:
		item.Action = ActionHeal
		item.Change.Backup = true
		item.Reason = "overwriting local edits due to --force (backup enabled)"

	default:
		item.Action = ActionProtectModified
		if hasLock {
			item.Reason = "local edits differ from kit.lock baseline; refusing to overwrite without --force"
		} else {
			item.Reason = "existing content not tracked in kit.lock; refusing to overwrite without --force"
		}
	}

	return item
}

func compileIRBundle(ctx context.Context, resolver paths.Resolver, repoRoot string, wantRepo bool) (harness.IRBundle, string, error) {
	opskitCfg := formats.OpskitConfig{
		Version: 1,
		Profile: "standard",
	}
	if wantRepo {
		opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
		raw, err := os.ReadFile(opskitPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return harness.IRBundle{}, "", fmt.Errorf("read %s: %w", opskitPath, err)
			}
		} else {
			loaded, err := formats.LoadOpskitYAML(raw)
			if err != nil {
				return harness.IRBundle{}, "", fmt.Errorf("load %s: %w", opskitPath, err)
			}
			opskitCfg = loaded
		}
	}

	profileCfg := formats.ProfileConfig{
		Version: 1,
	}
	profilePath, err := resolver.ProfilePath()
	if err != nil {
		return harness.IRBundle{}, "", fmt.Errorf("resolve profile.yaml path: %w", err)
	}
	rawProfile, err := os.ReadFile(profilePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return harness.IRBundle{}, "", fmt.Errorf("read %s: %w", profilePath, err)
		}
	} else {
		loaded, err := formats.LoadProfileYAML(rawProfile)
		if err != nil {
			return harness.IRBundle{}, "", fmt.Errorf("load %s: %w", profilePath, err)
		}
		profileCfg = loaded
	}
	if profileCfg.Hooks == nil {
		enabled := true
		profileCfg.Hooks = &formats.HooksConfig{Enabled: &enabled}
	}

	overlays, err := overlay.ResolveOverlays(resolver, profileCfg)
	if err != nil {
		return harness.IRBundle{}, "", err
	}

	repoMCPOrigins := make(map[string]string, len(opskitCfg.MCPs))
	for name := range opskitCfg.MCPs {
		repoMCPOrigins[name] = harness.OriginRepoConfig
	}

	var repoSlug string
	var ovRepo overlay.RepoOverrideBundle
	if wantRepo && strings.TrimSpace(repoRoot) != "" {
		repoSlug, err = repos.ResolveProjectSlug(ctx, repoRoot, "")
		if err != nil {
			return harness.IRBundle{}, "", fmt.Errorf("identify repository %s: %w", repoRoot, err)
		}
		if repoSlug != "" {
			loadedOvRepo, err := overlay.LoadRepoOverride(overlays, repoSlug)
			if err != nil {
				return harness.IRBundle{}, "", err
			}
			ovRepo = loadedOvRepo
			if ovRepo.Config != nil {
				opskitCfg = overlay.MergeRepoOverrideIntoOpskit(opskitCfg, *ovRepo.Config)
				for name := range ovRepo.Config.MCPs {
					repoMCPOrigins[name] = harness.OriginOverlay
				}
			}
		}
	}

	machineDisabledRules := buildDisabledSet(profileCfg.DisabledCoreRules)
	disabledRules := mergedDisabledRules(profileCfg, opskitCfg, wantRepo)
	disabledSkills := buildDisabledSet(profileCfg.DisabledCoreSkills)

	rawRules, err := content.LoadRules()
	if err != nil {
		return harness.IRBundle{}, "", fmt.Errorf("load embedded rules: %w", err)
	}
	machineRules := make([]harness.RuleDoc, 0, len(rawRules))
	for _, r := range rawRules {
		if isDisabledRule(r.Name, machineDisabledRules) {
			continue
		}
		machineRules = append(machineRules, harness.RuleDoc{
			Name:    r.Name,
			Content: r.Content,
			Origin:  harness.OriginKit,
		})
	}
	ovRules, err := overlay.LoadRules(overlays)
	if err != nil {
		return harness.IRBundle{}, "", err
	}
	for _, r := range ovRules {
		if isDisabledRule(r.Name, machineDisabledRules) || isDisabledRule(strings.TrimPrefix(r.Name, "overlay-"), machineDisabledRules) {
			continue
		}
		machineRules = append(machineRules, harness.RuleDoc{
			Name:    r.Name,
			Content: r.Content,
			Origin:  harness.OriginOverlay,
		})
	}

	var rules []harness.RuleDoc
	if wantRepo {
		rules = make([]harness.RuleDoc, 0, len(rawRules)+len(ovRules))
		for _, r := range rawRules {
			if isDisabledRule(r.Name, disabledRules) {
				continue
			}
			rules = append(rules, harness.RuleDoc{
				Name:    r.Name,
				Content: r.Content,
				Origin:  harness.OriginKit,
			})
		}
		for _, r := range ovRules {
			if isDisabledRule(r.Name, disabledRules) || isDisabledRule(strings.TrimPrefix(r.Name, "overlay-"), disabledRules) {
				continue
			}
			rules = append(rules, harness.RuleDoc{
				Name:    r.Name,
				Content: r.Content,
				Origin:  harness.OriginOverlay,
			})
		}
		if strings.TrimSpace(repoRoot) != "" {
			for _, r := range ovRepo.Rules {
				if isDisabledRule(r.Name, disabledRules) || isDisabledRule(strings.TrimPrefix(r.Name, "overlay-repo-"), disabledRules) {
					continue
				}
				rules = append(rules, harness.RuleDoc{
					Name:    r.Name,
					Content: r.Content,
					Origin:  harness.OriginOverlay,
				})
			}
			localRules, err := LoadLocalRules(filepath.Join(repoRoot, ".opskit", "local-rules"))
			if err != nil {
				return harness.IRBundle{}, "", err
			}
			rules = append(rules, localRules...)
		}
	}

	rawSkills, err := content.LoadSkills()
	if err != nil {
		return harness.IRBundle{}, "", fmt.Errorf("load embedded skills: %w", err)
	}
	skills := make([]harness.SkillDoc, 0, len(rawSkills))
	seenSkills := make(map[string]string, len(rawSkills))
	skillIdx := make(map[string]int, len(rawSkills))
	for _, s := range rawSkills {
		if disabledSkills[s.Name] {
			continue
		}
		skillIdx[s.Name] = len(skills)
		skills = append(skills, toHarnessSkillDoc(s, harness.OriginKit))
		seenSkills[s.Name] = "core"
	}

	ovSkills, err := overlay.LoadSkills(overlays)
	if err != nil {
		return harness.IRBundle{}, "", err
	}
	for _, s := range ovSkills {
		doc := toHarnessSkillDoc(s, harness.OriginOverlay)
		if src, exists := seenSkills[s.Name]; exists && src == "core" {
			skills[skillIdx[s.Name]] = doc
			seenSkills[s.Name] = "overlay"
			continue
		}
		if !exists(seenSkills, s.Name) {
			skillIdx[s.Name] = len(skills)
			skills = append(skills, doc)
			seenSkills[s.Name] = "overlay"
		}
	}

	ovAgents, err := overlay.LoadAgents(overlays)
	if err != nil {
		return harness.IRBundle{}, "", err
	}
	agents := make([]harness.AgentDoc, 0, len(ovAgents))
	seenAgents := make(map[string]string, len(ovAgents))
	for _, ag := range ovAgents {
		agents = append(agents, toHarnessAgentDoc(ag, harness.OriginOverlay))
		seenAgents[ag.Name] = "overlay"
	}

	extras, err := ResolveConfiguredExtras(resolver, profileCfg, opskitCfg, wantRepo, seenSkills, seenAgents)
	if err != nil {
		return harness.IRBundle{}, "", err
	}
	for _, r := range extras.MachinePackRules {
		if isDisabledRule(r.Name, machineDisabledRules) {
			continue
		}
		machineRules = append(machineRules, r)
	}
	if wantRepo {
		for _, r := range extras.PackRules {
			if isDisabledRule(r.Name, disabledRules) {
				continue
			}
			rules = append(rules, r)
		}
	}
	skills = append(skills, extras.PackSkills...)
	skills = append(skills, extras.ExternalSkills...)

	for _, s := range extras.PackSkills {
		seenSkills[s.Name] = "pack"
	}
	for _, s := range extras.ExternalSkills {
		seenSkills[s.Name] = "external_skills"
	}

	var repoSkills []harness.SkillDoc
	repoSkills = append(repoSkills, extras.RepoPackSkills...)
	for _, s := range extras.RepoPackSkills {
		seenSkills[s.Name] = "repo-pack"
	}

	agents = append(agents, extras.PackAgents...)
	for _, a := range extras.PackAgents {
		seenAgents[a.Name] = "pack"
	}
	var repoAgents []harness.AgentDoc
	repoAgents = append(repoAgents, extras.RepoPackAgents...)
	for _, a := range extras.RepoPackAgents {
		seenAgents[a.Name] = "repo-pack"
	}

	var includeInstructions []harness.IncludedInstruction
	if wantRepo && strings.TrimSpace(repoRoot) != "" {
		for _, s := range ovRepo.Skills {
			doc := toHarnessSkillDoc(s, harness.OriginOverlay)
			if prevSrc, dup := seenSkills[doc.Name]; dup {
				return harness.IRBundle{}, "", fmt.Errorf("overlay repo skill %q collides with %s", doc.Name, prevSrc)
			}
			seenSkills[doc.Name] = "overlay-repo"
			repoSkills = append(repoSkills, doc)
		}

		localSkills, err := loadLocalSkills(repoRoot)
		if err != nil {
			return harness.IRBundle{}, "", err
		}
		for _, ls := range localSkills {
			if prevSrc, dup := seenSkills[ls.Name]; dup {
				return harness.IRBundle{}, "", fmt.Errorf("local-skill %q collides with %s", ls.Name, prevSrc)
			}
			seenSkills[ls.Name] = "local-skills"
			repoSkills = append(repoSkills, ls)
		}

		for _, a := range ovRepo.Agents {
			doc := toHarnessAgentDoc(a, harness.OriginOverlay)
			if prevSrc, dup := seenAgents[doc.Name]; dup {
				return harness.IRBundle{}, "", fmt.Errorf("overlay repo agent %q collides with %s", doc.Name, prevSrc)
			}
			seenAgents[doc.Name] = "overlay-repo"
			repoAgents = append(repoAgents, doc)
		}

		localAgents, err := LoadLocalAgents(repoRoot)
		if err != nil {
			return harness.IRBundle{}, "", err
		}
		for _, la := range localAgents {
			if prevSrc, dup := seenAgents[la.Name]; dup {
				return harness.IRBundle{}, "", fmt.Errorf("local-agent %q collides with %s", la.Name, prevSrc)
			}
			seenAgents[la.Name] = "local-agents"
			repoAgents = append(repoAgents, la)
		}

		includeInstructions, err = loadIncludeInstructions(repoRoot, opskitCfg.IncludeInstructions)
		if err != nil {
			return harness.IRBundle{}, "", err
		}
	}

	repoMCPs := map[string]formats.MCPServerSpec{}
	if wantRepo {
		repoMCPs = filterEnabledMCPs(opskitCfg.MCPs)
	}
	if err := rejectRuleEndMarker(machineRules, rules, includeInstructions, harness.UsePublicOverrideRules(harness.IRBundle{Opskit: opskitCfg}), repoSlug); err != nil {
		return harness.IRBundle{}, "", err
	}

	return harness.IRBundle{
		Opskit:              opskitCfg,
		Profile:             profileCfg,
		MachineRules:        machineRules,
		Rules:               rules,
		IncludeInstructions: includeInstructions,
		Skills:              skills,
		RepoSkills:          repoSkills,
		Agents:              agents,
		RepoAgents:          repoAgents,
		UserMCPs:            filterEnabledMCPs(profileCfg.MCPs),
		RepoMCPs:            repoMCPs,
		RepoMCPOrigins:      repoMCPOrigins,
	}, repoSlug, nil
}

// rejectRuleEndMarker refuses text that would be spliced into opskit's marked block of a shared
// rules file and holds the block's end marker. The splice ends the block at the first end marker,
// so the next sync would see only part of its block and a removal would leave rule text behind.
// Spliced are the machine rules (Hermes's SOUL.md) and, unless the repository's rules go to whole
// local files (override), the repo rules and the include paths listed in AGENTS.md. A whole-file
// target and an include's own text are never spliced, so they are not checked.
func rejectRuleEndMarker(machineRules, rules []harness.RuleDoc, includes []harness.IncludedInstruction, override bool, repoSlug string) error {
	const fix = "reword or remove that line (for example, write \"the opskit end marker\"), then run opskit sync again"
	groups := [][]harness.RuleDoc{machineRules}
	if !override {
		groups = append(groups, rules)
	}
	for _, group := range groups {
		for _, r := range group {
			if strings.Contains(r.Content, harness.RuleEndMarker) {
				return fmt.Errorf("rule %s from %s contains %s, the line that ends opskit's block in shared rules files; %s", ruleDisplayName(r, repoSlug), originLabel(r.Origin), harness.RuleEndMarker, fix)
			}
		}
	}
	for _, inc := range includes {
		if !override && strings.Contains(inc.RelPath, harness.RuleEndMarker) {
			return fmt.Errorf("an include_instructions path contains %s, the line that ends opskit's block in shared rules files; rename that file, then run opskit sync again", harness.RuleEndMarker)
		}
	}
	return nil
}

// ruleDisplayName names a rule by where it lives, relative to its source and never absolute:
// a repository's local rule by its path, an overlay rule as rules/<file> (or repos/<slug>/rules/<file>).
func ruleDisplayName(r harness.RuleDoc, repoSlug string) string {
	switch {
	case r.SourcePath != "":
		return r.SourcePath
	case r.Origin == harness.OriginOverlay && strings.HasPrefix(r.Name, "overlay-repo-"):
		return "repos/" + repoSlug + "/rules/" + strings.TrimPrefix(r.Name, "overlay-repo-")
	case r.Origin == harness.OriginOverlay:
		return "rules/" + strings.TrimPrefix(r.Name, "overlay-")
	}
	return r.Name
}

// ConfiguredExtras holds resolved pack rules/skills/agents and user-declared external skills.
type ConfiguredExtras struct {
	PackNames          []string
	MachinePackRules   []harness.RuleDoc
	PackRules          []harness.RuleDoc
	PackRulesByPack    map[string][]harness.RuleDoc
	PackSkills         []harness.SkillDoc
	RepoPackSkills     []harness.SkillDoc
	PackSkillsByPack   map[string][]harness.SkillDoc
	PackAgents         []harness.AgentDoc
	RepoPackAgents     []harness.AgentDoc
	PackAgentsByPack   map[string][]harness.AgentDoc
	ExternalSkills     []harness.SkillDoc
	ExternalSkillNames []string
}

// ResolveConfiguredExtras loads enabled packs (local <config-dir>/packs/<name>/, then
// configured overlays, then embedded official packs) and machine-declared external_skills,
// routing profile.yaml packs to machine PackSkills and .opskit.yaml packs to RepoPackSkills.
func ResolveConfiguredExtras(resolver paths.Resolver, profileCfg formats.ProfileConfig, opskitCfg formats.OpskitConfig, wantRepo bool, baseSkills, baseAgents map[string]string) (ConfiguredExtras, error) {
	seenSkills := make(map[string]string, len(baseSkills))
	for k, v := range baseSkills {
		seenSkills[k] = v
	}
	if len(seenSkills) == 0 {
		disabledSkills := buildDisabledSet(profileCfg.DisabledCoreSkills)
		coreSkills, err := content.LoadSkills()
		if err != nil {
			return ConfiguredExtras{}, fmt.Errorf("load embedded skills: %w", err)
		}
		for _, s := range coreSkills {
			if disabledSkills[s.Name] {
				continue
			}
			seenSkills[s.Name] = "core"
		}
	}

	overlays, err := overlay.ResolveOverlays(resolver, profileCfg)
	if err != nil {
		return ConfiguredExtras{}, err
	}
	if len(baseSkills) == 0 {
		ovSkills, oerr := overlay.LoadSkills(overlays)
		if oerr != nil {
			return ConfiguredExtras{}, oerr
		}
		for _, s := range ovSkills {
			seenSkills[s.Name] = "overlay"
		}
	}
	seenAgents := make(map[string]string, len(baseAgents))
	for k, v := range baseAgents {
		seenAgents[k] = v
	}
	if baseAgents == nil {
		if ovAgents, oerr := overlay.LoadAgents(overlays); oerr != nil {
			return ConfiguredExtras{}, oerr
		} else {
			for _, ag := range ovAgents {
				seenAgents[ag.Name] = "overlay"
			}
		}
	}

	type packRequest struct {
		name    string
		machine bool
		repo    bool
	}
	reqIdx := make(map[string]int)
	var requests []packRequest
	for _, name := range profileCfg.Packs {
		clean := strings.TrimSpace(name)
		if clean == "" {
			continue
		}
		if _, exists := reqIdx[clean]; exists {
			continue
		}
		reqIdx[clean] = len(requests)
		requests = append(requests, packRequest{name: clean, machine: true})
	}
	if wantRepo {
		for _, name := range opskitCfg.Packs {
			clean := strings.TrimSpace(name)
			if clean == "" {
				continue
			}
			if idx, exists := reqIdx[clean]; exists {
				requests[idx].repo = true
				continue
			}
			reqIdx[clean] = len(requests)
			requests = append(requests, packRequest{name: clean, repo: true})
		}
	}

	machineDisabledRules := buildDisabledSet(profileCfg.DisabledCoreRules)
	disabledRules := mergedDisabledRules(profileCfg, opskitCfg, wantRepo)
	cfgDir, _ := resolver.ConfigDir()
	var res ConfiguredExtras
	for _, req := range requests {
		res.PackNames = append(res.PackNames, req.name)
		var (
			pk  content.Pack
			err error
		)
		origin := "" // private until a branch below shows it ships in the binary
		if dir, source, ok, rerr := overlay.ResolvePackDir(overlays, cfgDir, req.name); rerr != nil {
			return ConfiguredExtras{}, fmt.Errorf("resolve pack %q: %w", req.name, rerr)
		} else if ok {
			pk, err = content.LoadPackDir(req.name, dir)
			origin = harness.OriginOverlay
			if strings.HasPrefix(source, "local:") {
				origin = harness.OriginConfigPack
			}
		} else {
			pk, err = content.LoadPack(req.name)
			origin = harness.OriginKit
		}
		if err != nil {
			return ConfiguredExtras{}, fmt.Errorf("load pack %q: %w", req.name, err)
		}
		if req.machine {
			for _, r := range pk.Rules {
				if isDisabledRule(r.Name, machineDisabledRules) || isDisabledRule(strings.TrimPrefix(r.Name, "pack-"+req.name+"-"), machineDisabledRules) {
					continue
				}
				res.MachinePackRules = append(res.MachinePackRules, harness.RuleDoc{
					Name:    r.Name,
					Content: r.Content,
					Origin:  origin,
				})
			}
		}
		if wantRepo {
			for _, r := range pk.Rules {
				if isDisabledRule(r.Name, disabledRules) || isDisabledRule(strings.TrimPrefix(r.Name, "pack-"+req.name+"-"), disabledRules) {
					continue
				}
				doc := harness.RuleDoc{
					Name:    r.Name,
					Content: r.Content,
					Origin:  origin,
				}
				res.PackRules = append(res.PackRules, doc)
				if res.PackRulesByPack == nil {
					res.PackRulesByPack = make(map[string][]harness.RuleDoc)
				}
				res.PackRulesByPack[req.name] = append(res.PackRulesByPack[req.name], doc)
			}
		}
		for _, s := range pk.Skills {
			if prevSrc, dup := seenSkills[s.Name]; dup {
				return ConfiguredExtras{}, fmt.Errorf("skill %q from pack %q collides with %s", s.Name, req.name, prevSrc)
			}
			scopeLabel := "repo-pack:" + req.name
			if req.machine {
				scopeLabel = "pack:" + req.name
			}
			seenSkills[s.Name] = scopeLabel
			doc := toHarnessSkillDoc(s, origin)
			if req.machine {
				res.PackSkills = append(res.PackSkills, doc)
			}
			if req.repo {
				res.RepoPackSkills = append(res.RepoPackSkills, doc)
			}
			if res.PackSkillsByPack == nil {
				res.PackSkillsByPack = make(map[string][]harness.SkillDoc)
			}
			res.PackSkillsByPack[req.name] = append(res.PackSkillsByPack[req.name], doc)
		}
		for _, ag := range pk.Agents {
			if prevSrc, dup := seenAgents[ag.Name]; dup {
				return ConfiguredExtras{}, fmt.Errorf("agent %q from pack %q collides with %s", ag.Name, req.name, prevSrc)
			}
			scopeLabel := "repo-pack:" + req.name
			if req.machine {
				scopeLabel = "pack:" + req.name
			}
			seenAgents[ag.Name] = scopeLabel
			doc := toHarnessAgentDoc(ag, origin)
			if req.machine {
				res.PackAgents = append(res.PackAgents, doc)
			}
			if req.repo {
				res.RepoPackAgents = append(res.RepoPackAgents, doc)
			}
			if res.PackAgentsByPack == nil {
				res.PackAgentsByPack = make(map[string][]harness.AgentDoc)
			}
			res.PackAgentsByPack[req.name] = append(res.PackAgentsByPack[req.name], doc)
		}
	}

	for _, ext := range profileCfg.ExternalSkills {
		if ext.Enabled != nil && !*ext.Enabled {
			continue
		}
		name := strings.TrimSpace(ext.Name)
		if name == "" {
			continue
		}
		if prevSrc, dup := seenSkills[name]; dup {
			return ConfiguredExtras{}, fmt.Errorf("external_skills entry %q collides with %s", name, prevSrc)
		}
		srcPath, err := resolver.ExpandHome(ext.Path)
		if err != nil {
			return ConfiguredExtras{}, fmt.Errorf("resolve external_skill %q path %q: %w", name, ext.Path, err)
		}
		if homeDir, hErr := resolver.Home(); hErr == nil && strings.TrimSpace(homeDir) != "" {
			if absHome, err1 := filepath.Abs(homeDir); err1 == nil {
				if absSrc, err2 := filepath.Abs(srcPath); err2 == nil {
					if rel, err3 := filepath.Rel(absHome, absSrc); err3 == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
						if rerr := paths.RejectSymlinksOnly(absHome, absSrc); rerr != nil {
							return ConfiguredExtras{}, fmt.Errorf("external_skill %q (%s): %w", name, srcPath, rerr)
						}
					}
				}
			}
		}
		info, err := os.Lstat(srcPath)
		if err != nil {
			return ConfiguredExtras{}, fmt.Errorf("stat external_skill %q (%s): %w", name, srcPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return ConfiguredExtras{}, fmt.Errorf("external_skill %q (%s) is a symlink (symlinks disallowed)", name, srcPath)
		}
		skillFile := srcPath
		if info.IsDir() {
			skillFile = filepath.Join(srcPath, "SKILL.md")
		} else if !info.Mode().IsRegular() {
			return ConfiguredExtras{}, fmt.Errorf("external_skill %q (%s) is not a regular file or directory", name, srcPath)
		}
		raw, _, err := content.ReadBoundedOSFile(skillFile, content.MaxSkillAssetBytes)
		if err != nil {
			return ConfiguredExtras{}, fmt.Errorf("read external_skill %q (%s): %w", name, skillFile, err)
		}
		_, desc, fmErr := content.ParseSkillFrontmatter(string(raw))
		if fmErr != nil {
			desc = "External skill: " + name
		}
		var assets []harness.SkillAsset
		if info.IsDir() {
			loadedAssets, aerr := content.LoadSkillAssetsOS(srcPath)
			if aerr != nil {
				return ConfiguredExtras{}, fmt.Errorf("external_skill %q (%s): %w", name, srcPath, aerr)
			}
			assets = toHarnessSkillAssets(loadedAssets)
		}
		seenSkills[name] = "external_skills"
		res.ExternalSkillNames = append(res.ExternalSkillNames, name)
		res.ExternalSkills = append(res.ExternalSkills, harness.SkillDoc{
			Name:        name,
			Description: desc,
			Content:     string(raw),
			Assets:      assets,
			Origin:      harness.OriginExternal,
		})
	}

	return res, nil
}

func exists(m map[string]string, k string) bool {
	_, ok := m[k]
	return ok
}

func mergedDisabledRules(profileCfg formats.ProfileConfig, opskitCfg formats.OpskitConfig, wantRepo bool) map[string]bool {
	disabledRules := buildDisabledSet(profileCfg.DisabledCoreRules)
	if wantRepo && opskitCfg.Policy != nil {
		for k := range buildDisabledSet(opskitCfg.Policy.DisabledRules) {
			disabledRules[k] = true
		}
	}
	return disabledRules
}

func buildDisabledSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		t := strings.TrimSpace(item)
		if t != "" {
			out[t] = true
		}
	}
	return out
}

func isDisabledRule(name string, disabled map[string]bool) bool {
	if len(disabled) == 0 {
		return false
	}
	if disabled[name] {
		return true
	}
	stem := strings.TrimSuffix(name, ".md")
	return disabled[stem] || disabled[stem+".md"]
}

func toHarnessSkillAssets(in []content.SkillAsset) []harness.SkillAsset {
	if len(in) == 0 {
		return nil
	}
	out := make([]harness.SkillAsset, len(in))
	for i, a := range in {
		out[i] = harness.SkillAsset{
			RelPath: a.RelPath,
			Content: a.Content,
			Mode:    a.Mode,
		}
	}
	return out
}

func toHarnessSkillDoc(s content.Skill, origin string) harness.SkillDoc {
	return harness.SkillDoc{
		Name:        s.Name,
		Description: s.Description,
		Content:     s.Content,
		Assets:      toHarnessSkillAssets(s.Assets),
		Origin:      origin,
	}
}

func toHarnessAgentDoc(a content.Agent, origin string) harness.AgentDoc {
	return harness.AgentDoc{
		Name:        a.Name,
		Description: a.Description,
		Mode:        a.Mode,
		ReadOnly:    a.ReadOnly,
		Tools:       append([]string(nil), a.Tools...),
		ModelTier:   a.ModelTier,
		MaxTurns:    a.MaxTurns,
		Skills:      append([]string(nil), a.Skills...),
		Body:        a.Body,
		Raw:         a.Raw,
		Origin:      origin,
	}
}

// LoadLocalAgents reads canonical <name>.md agents from a repository's .opskit/local-agents/ directory.
func LoadLocalAgents(repoRoot string) ([]harness.AgentDoc, error) {
	agents, err := content.LoadAgentTreeOS(repoRoot, filepath.Join(repoRoot, ".opskit", "local-agents"))
	if err != nil {
		return nil, err
	}
	out := make([]harness.AgentDoc, 0, len(agents))
	for _, ag := range agents {
		doc := toHarnessAgentDoc(ag, harness.OriginLocal)
		doc.SourcePath = ag.RelPath
		out = append(out, doc)
	}
	return out, nil
}

func loadLocalSkills(repoRoot string) ([]harness.SkillDoc, error) {
	skills, err := content.LoadSkillTreeOS(repoRoot, filepath.Join(repoRoot, ".opskit", "local-skills"))
	if err != nil {
		return nil, err
	}
	out := make([]harness.SkillDoc, 0, len(skills))
	for _, sk := range skills {
		doc := toHarnessSkillDoc(sk, harness.OriginLocal)
		dirName := sk.DirName
		if dirName == "" {
			dirName = sk.Name
		}
		doc.CanonicalDir = path.Join(".opskit", "local-skills", dirName)
		doc.SourcePath = doc.CanonicalDir
		doc.Assets = nil
		out = append(out, doc)
	}
	return out, nil
}

func filterEnabledMCPs(in map[string]formats.MCPServerSpec) map[string]formats.MCPServerSpec {
	out := make(map[string]formats.MCPServerSpec, len(in))
	for id, spec := range in {
		if spec.Enabled != nil && !*spec.Enabled {
			continue
		}
		out[id] = spec
	}
	return out
}

// LoadLocalRules reads non-symlink .md files from a repository's .opskit/local-rules/ directory.
func LoadLocalRules(dir string) ([]harness.RuleDoc, error) {
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat local rules dir %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("local rules dir %s is a symlink (symlinks disallowed)", dir)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("local rules path %s is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read local rules dir %s: %w", dir, err)
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			return nil, fmt.Errorf("stat local rule %s: %w", full, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("local rule %s is a symlink (symlinks disallowed)", full)
		}
		if info.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]harness.RuleDoc, 0, len(names))
	for _, name := range names {
		full := filepath.Join(dir, name)
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("read local rule %s: %w", full, err)
		}
		out = append(out, harness.RuleDoc{
			Name:       "local/" + name,
			Content:    string(raw),
			Origin:     harness.OriginLocal,
			SourcePath: path.Join(".opskit", "local-rules", name),
		})
	}
	return out, nil
}

func buildLockEntry(ch harness.PlannedChange, updatedAt string) formats.KitLockEntry {
	mode := string(ch.Mode)
	if mode == "" {
		mode = string(harness.ModeFile)
	}
	var managed []string
	if len(ch.ManagedKeys) > 0 {
		managed = append([]string(nil), ch.ManagedKeys...)
		sort.Strings(managed)
	}
	return formats.KitLockEntry{
		SHA256:      ch.NewDigest,
		Mode:        mode,
		Adapter:     ch.Adapter,
		ManagedKeys: managed,
		UpdatedAt:   updatedAt,
	}
}

func lockEntryEquivalent(a, b formats.KitLockEntry) bool {
	if a.SHA256 != b.SHA256 || a.Mode != b.Mode || a.Adapter != b.Adapter {
		return false
	}
	if len(a.ManagedKeys) != len(b.ManagedKeys) {
		return false
	}
	for i := range a.ManagedKeys {
		if a.ManagedKeys[i] != b.ManagedKeys[i] {
			return false
		}
	}
	return true
}

func matchesRepoPreservePath(lockKey string, patterns []string) bool {
	return harness.MatchesRepoPreservePath(lockKey, patterns)
}

func shouldManageRepoExcludes(cfg formats.OpskitConfig) bool {
	switch harness.EffectiveProjection(cfg) {
	case "local":
		return true
	case "committed":
		return false
	default:
		return cfg.PublicRepo
	}
}

func cleanupRepoExcludeBlock(repoRoot string, dryRun bool) (bool, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return false, nil
	}
	gitDir, ok, err := resolveGitExcludeDir(repoRoot)
	if err != nil || !ok {
		return false, err
	}
	excludePath := filepath.Join(gitDir, "info", "exclude")
	existing, err := os.ReadFile(excludePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read %s: %w", excludePath, err)
	}
	if !bytes.Contains(existing, []byte(publicRepoBlockStart)) {
		return false, nil
	}
	rendered := renderPublicRepoExclude(existing, nil)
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

func shouldExcludeLocalAuthored(cfg formats.OpskitConfig) bool {
	return cfg.PublicRepo && !cfg.TrackLocalAuthored
}

func loadIncludeInstructions(repoRoot string, rawPaths []string) ([]harness.IncludedInstruction, error) {
	if len(rawPaths) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(rawPaths))
	out := make([]harness.IncludedInstruction, 0, len(rawPaths))
	for _, raw := range rawPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, fmt.Errorf("include_instructions: empty path")
		}
		if strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) || trimmed == "~" {
			return nil, fmt.Errorf("include_instructions %q: home-relative paths are disallowed", raw)
		}
		if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) || (len(trimmed) >= 2 && trimmed[1] == ':') {
			return nil, fmt.Errorf("include_instructions %q: absolute paths are disallowed", raw)
		}
		for _, seg := range strings.Split(strings.ReplaceAll(trimmed, `\`, `/`), "/") {
			if seg == ".." {
				return nil, fmt.Errorf("include_instructions %q: traversal '..' is disallowed", raw)
			}
		}
		rel := paths.NormalizeLockKey(trimmed)
		if rel == "" {
			return nil, fmt.Errorf("include_instructions %q: invalid relative path", raw)
		}
		if seen[rel] {
			continue
		}
		seen[rel] = true

		absTarget := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if _, err := paths.ContainPath(repoRoot, absTarget); err != nil {
			return nil, fmt.Errorf("include_instructions %q: %w", raw, err)
		}
		if err := paths.RejectSymlinks(repoRoot, absTarget); err != nil {
			return nil, fmt.Errorf("include_instructions %q: %w", raw, err)
		}
		if paths.IsSecretPathResolved(repoRoot, trimmed) || paths.IsSecretPathResolved(repoRoot, rel) {
			return nil, fmt.Errorf("include_instructions %q: secret path is disallowed", raw)
		}
		data, _, err := content.ReadBoundedOSFile(absTarget, content.MaxSkillAssetBytes)
		if err != nil {
			return nil, fmt.Errorf("include_instructions %q: %w", raw, err)
		}
		out = append(out, harness.IncludedInstruction{
			RelPath: rel,
			Content: string(data),
		})
	}
	return out, nil
}
