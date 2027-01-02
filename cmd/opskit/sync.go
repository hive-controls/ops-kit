package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/enroll"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/provenance"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

type syncDiffPreview struct {
	enabled bool
	opts    syncer.DiffOptions
}

func runSync(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindSyncApply, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkMode := fs.Bool("check", false, "check if sync changes are needed and exit 1 if drift exists")
	dryRun := fs.Bool("dry-run", false, "plan sync changes without writing to disk")
	diffOut := fs.Bool("diff", false, "show unified diff preview for planned create/heal/prune changes (implies --dry-run unless --check is set)")
	diffFull := fs.Bool("diff-full", false, "show uncapped unified diff including full new-file bodies (implies --diff)")
	statOut := fs.Bool("stat", false, "show per-file A/M/D +ins -del summary (implies --dry-run unless --check is set)")
	nameOnly := fs.Bool("name-only", false, "show changed file paths only (implies --dry-run unless --check is set)")
	force := fs.Bool("force", false, "overwrite user-modified kit targets with 0600 backup")
	repoOnly := fs.Bool("repo-only", false, "sync repository-scope targets only")
	machineOnly := fs.Bool("machine-only", false, "sync machine-scope targets only")
	allRepos := fs.Bool("all", false, "sync machine scope once and repo scope for every repository in repos.json")
	repoFlag := fs.String("repo", "", "repository root (defaults to detected repo root)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	if *repoOnly && *machineOnly {
		fmt.Fprintln(stderr, "opskit sync: --repo-only and --machine-only are mutually exclusive")
		return 2
	}
	if *allRepos && (*repoOnly || *machineOnly || strings.TrimSpace(*repoFlag) != "") {
		fmt.Fprintln(stderr, "opskit sync: --all is mutually exclusive with --repo, --repo-only, and --machine-only")
		return 2
	}
	if *statOut && *nameOnly {
		fmt.Fprintln(stderr, "opskit sync: --stat and --name-only are mutually exclusive")
		return 2
	}
	if *diffFull && (*statOut || *nameOnly) {
		fmt.Fprintln(stderr, "opskit sync: --diff-full is mutually exclusive with --stat and --name-only")
		return 2
	}

	preview := syncDiffPreview{}
	switch {
	case *nameOnly:
		preview = syncDiffPreview{enabled: true, opts: syncer.DiffOptions{NameOnly: true}}
	case *statOut:
		preview = syncDiffPreview{enabled: true, opts: syncer.DiffOptions{StatOnly: true}}
	case *diffFull:
		preview = syncDiffPreview{enabled: true, opts: syncer.DiffOptions{MaxCreateLines: 0}}
	case *diffOut:
		preview = syncDiffPreview{enabled: true, opts: syncer.DiffOptions{MaxCreateLines: syncer.DefaultMaxCreateDiffLines}}
	}

	if preview.enabled && !*dryRun && !*checkMode {
		*dryRun = true
	}
	switch {
	case *allRepos:
		env.setKind(kindSyncAll)
	case *checkMode || *dryRun:
		env.setKind(kindSyncPlan)
	}

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit sync: %v\n", err)
		return 1
	}

	if *allRepos {
		return runSyncAll(context.Background(), resolver, homeDir, *dryRun, *checkMode, preview, *force, env, stdout, stderr)
	}

	repoRoot := strings.TrimSpace(*repoFlag)
	hasRepo := repoRoot != ""
	if hasRepo {
		info, err := os.Stat(repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "opskit sync: invalid --repo %q: %v\n", repoRoot, err)
			return 2
		}
		if !info.IsDir() {
			fmt.Fprintf(stderr, "opskit sync: invalid --repo %q: not a directory\n", repoRoot)
			return 2
		}
	} else if !*machineOnly {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit sync: %v\n", err)
			return 1
		}
		repoRoot, hasRepo = findRepoRoot(wd)
	}
	if *repoOnly && !hasRepo {
		fmt.Fprintln(stderr, "opskit sync: --repo-only requires a repository (pass --repo <path>)")
		return 2
	}

	opts := syncer.Options{
		RepoRoot:    repoRoot,
		HomeDir:     homeDir,
		DryRun:      *dryRun,
		Check:       *checkMode,
		Force:       *force,
		RepoOnly:    *repoOnly,
		MachineOnly: *machineOnly || (!hasRepo && !*repoOnly),
	}

	engine := newSyncEngine(defaultAdapters(), resolver)
	ctx := context.Background()

	if opts.Check || opts.DryRun {
		plan, err := engine.Plan(ctx, opts)
		if err != nil {
			fmt.Fprintf(stderr, "opskit sync: %v\n", err)
			return 1
		}
		if *jsonOut {
			env.payload(kindSyncPlan, plan)
		} else if preview.enabled && preview.opts.NameOnly {
			if d := syncer.RenderPlanDiffWithOptions(plan.Items, preview.opts); d != "" {
				fmt.Fprint(stdout, d)
			}
		} else if preview.enabled && preview.opts.StatOnly {
			if d := syncer.RenderPlanDiffWithOptions(plan.Items, preview.opts); d != "" {
				fmt.Fprint(stdout, d)
			} else {
				fmt.Fprintln(stdout, "0 file(s) changed")
			}
		} else {
			hookCaps := doctor.SummarizeHookCapabilities(defaultAdapters(), harness.Target{
				RepoRoot: opts.RepoRoot,
				HomeDir:  opts.HomeDir,
				Paths:    resolver,
			}, resolver)
			var capSummary *doctor.HookCapabilitiesSummary
			if opts.DryRun || hookCaps.HasNotes() {
				capSummary = &hookCaps
			}
			renderPlanText(stdout, plan, capSummary)
			if preview.enabled {
				if d := syncer.RenderPlanDiffWithOptions(plan.Items, preview.opts); d != "" {
					fmt.Fprintln(stdout)
					fmt.Fprint(stdout, d)
				}
			}
		}
		if opts.Check && plan.Refused > 0 {
			return reportRefusals(env, stderr, "opskit sync", plan.Items)
		}
		if opts.Check && plan.NeedsApply {
			return env.fail(1, errCodeSyncDrift, "sync changes are needed", "run `opskit sync` to apply them")
		}
		return 0
	}

	res, err := engine.Apply(ctx, opts)
	if err != nil {
		if *jsonOut && errors.Is(err, atomicfile.ErrConcurrentModification) {
			env.payload(kindSyncApply, res)
		}
		fmt.Fprintf(stderr, "opskit sync: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindSyncApply, res)
	} else if res.Refused > 0 {
		fmt.Fprintf(stdout, "sync not complete: applied=%d healed=%d skipped=%d protected=%d pruned=%d refused=%d\n",
			res.Applied, res.Healed, res.Skipped, res.Protected, res.Pruned, res.Refused)
	} else {
		fmt.Fprintf(stdout, "sync complete: applied=%d healed=%d skipped=%d protected=%d pruned=%d\n",
			res.Applied, res.Healed, res.Skipped, res.Protected, res.Pruned)
	}
	for _, item := range res.Items {
		if item.Action == syncer.ActionConflictCAS {
			return env.fail(1, errCodeSyncConflict, "one or more targets changed concurrently (CAS conflict)", "re-run `opskit sync`")
		}
	}
	if res.Refused > 0 {
		return reportRefusals(env, stderr, "opskit sync", res.Items)
	}
	return 0
}

// reportRefusals ends a command whose sync refused a target (refuse_private): each refusal goes
// to stderr (in JSON mode too, which keeps stdout a clean envelope, and reaches a caller that runs
// sync with --json, such as fleet join), then exit 1 with sync_refused. Never a silent skip.
func reportRefusals(env *envelopeRun, stderr io.Writer, command string, items []syncer.PlanItem) int {
	for _, l := range syncer.RefusalLines(items) {
		fmt.Fprintf(stderr, "%s: %s\n", command, l)
	}
	refused := 0
	for _, it := range items {
		if it.Action == syncer.ActionRefusePrivate {
			refused++
		}
	}
	return env.fail(1, errCodeSyncRefused,
		fmt.Sprintf("%d target(s) refused: private text would go into a file git would publish in this public repository", refused),
		syncer.RefusalFix(items))
}

// guardGit is the git the public-repository guard of every sync engine asks (tests lift its bound).
var guardGit = repos.DefaultGit

// newSyncEngine is the sync engine of the commands that sync.
func newSyncEngine(adapters []harness.HarnessAdapter, resolver paths.Resolver) *syncer.DefaultEngine {
	engine := syncer.NewEngine(adapters, resolver, syncer.NewFileLedgerStore())
	engine.Git = guardGit()
	return engine
}

func renderPlanText(w io.Writer, plan syncer.PlanResult, hookCaps *doctor.HookCapabilitiesSummary) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ACTION\tSCOPE\tLOCK_KEY\tREASON")
	for _, it := range plan.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Action, it.Scope, it.LockKey, it.Reason)
	}
	_ = tw.Flush()
	if plan.Refused > 0 {
		fmt.Fprintf(w, "needs_apply=%t protected=%d refused=%d total=%d\n", plan.NeedsApply, plan.Protected, plan.Refused, len(plan.Items))
	} else {
		fmt.Fprintf(w, "needs_apply=%t protected=%d total=%d\n", plan.NeedsApply, plan.Protected, len(plan.Items))
	}
	if hookCaps != nil {
		for _, line := range hookCaps.FormatSummaryLines() {
			fmt.Fprintln(w, line)
		}
	}
}

func previewSyncPlan(ctx context.Context, resolver paths.Resolver) (*syncer.PlanResult, error) {
	homeDir, err := resolver.Home()
	if err != nil {
		return nil, err
	}
	repoRoot, err := resolveOptionalRepo("")
	if err != nil {
		return nil, err
	}
	hasRepo := repoRoot != ""
	engine := newSyncEngine(defaultAdapters(), resolver)
	plan, err := engine.Plan(ctx, syncer.Options{
		RepoRoot:    repoRoot,
		HomeDir:     homeDir,
		DryRun:      true,
		MachineOnly: !hasRepo,
	})
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

type syncAllReport struct {
	Version    int                 `json:"version"`
	Mode       string              `json:"mode"`
	NeedsApply bool                `json:"needs_apply"`
	Machine    syncAllMachineState `json:"machine"`
	Repos      []syncAllRepoState  `json:"repos"`
	Summary    syncAllSummary      `json:"summary"`
	Provenance *provenance.Report  `json:"provenance,omitempty"`
}

type syncAllMachineState struct {
	Status string              `json:"status"`
	Error  string              `json:"error,omitempty"`
	Plan   *syncer.PlanResult  `json:"plan,omitempty"`
	Apply  *syncer.ApplyResult `json:"apply,omitempty"`
}

type syncAllRepoState struct {
	Root       string              `json:"root"`
	Slug       string              `json:"slug"`
	Projection string              `json:"projection,omitempty"`
	PublicRepo bool                `json:"public_repo,omitempty"`
	Status     string              `json:"status"`
	Missing    bool                `json:"missing,omitempty"`
	Error      string              `json:"error,omitempty"`
	Plan       *syncer.PlanResult  `json:"plan,omitempty"`
	Apply      *syncer.ApplyResult `json:"apply,omitempty"`
	Provenance *provenance.Report  `json:"provenance,omitempty"`
}

type syncAllSummary struct {
	TotalRepos   int `json:"total_repos"`
	SyncedRepos  int `json:"synced_repos"`
	DriftRepos   int `json:"drift_repos"`
	MissingRepos int `json:"missing_repos"`
	FailedRepos  int `json:"failed_repos"`
}

func runSyncAll(ctx context.Context, resolver paths.Resolver, homeDir string, dryRun, checkMode bool, preview syncDiffPreview, force bool, env *envelopeRun, stdout, stderr io.Writer) int {
	dataDir, err := resolver.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit sync --all: %v\n", err)
		return 1
	}
	reg, err := repos.Load(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit sync --all: load repos registry: %v\n", err)
		return 1
	}

	mode := "apply"
	if checkMode {
		mode = "check"
	} else if dryRun {
		mode = "dry-run"
	}

	report := syncAllReport{
		Version: 1,
		Mode:    mode,
		Repos:   make([]syncAllRepoState, 0, len(reg.Repos)),
		Summary: syncAllSummary{
			TotalRepos: len(reg.Repos),
		},
	}

	engine := newSyncEngine(defaultAdapters(), resolver)
	hasError := false

	machineOpts := syncer.Options{
		HomeDir:     homeDir,
		DryRun:      dryRun,
		Check:       checkMode,
		Force:       force,
		MachineOnly: true,
	}
	if checkMode || dryRun {
		plan, err := engine.Plan(ctx, machineOpts)
		if err != nil {
			report.Machine.Status = "error"
			report.Machine.Error = err.Error()
			hasError = true
		} else {
			report.Machine.Plan = &plan
			if plan.NeedsApply {
				report.NeedsApply = true
				if checkMode {
					report.Machine.Status = "drift"
				} else {
					report.Machine.Status = "ok"
				}
			} else {
				report.Machine.Status = "ok"
			}
		}
	} else {
		res, err := engine.Apply(ctx, machineOpts)
		if err != nil {
			if errors.Is(err, atomicfile.ErrConcurrentModification) {
				report.Machine.Status = "conflict_cas"
				report.Machine.Apply = &res
			} else {
				report.Machine.Status = "error"
			}
			report.Machine.Error = err.Error()
			hasError = true
		} else {
			report.Machine.Apply = &res
			if hasCASConflict(res) {
				report.Machine.Status = "conflict_cas"
				hasError = true
			} else {
				report.Machine.Status = "ok"
			}
		}
	}

	for _, entry := range reg.Repos {
		rs := syncAllRepoState{
			Root:       entry.Root,
			Slug:       entry.Slug,
			Projection: entry.Projection,
			PublicRepo: entry.PublicRepo,
		}
		info, statErr := os.Stat(entry.Root)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				rs.Status = "missing"
				rs.Missing = true
				rs.Error = statErr.Error()
				report.Summary.MissingRepos++
			} else {
				rs.Status = "error"
				rs.Error = statErr.Error()
				report.Summary.FailedRepos++
				hasError = true
			}
			report.Repos = append(report.Repos, rs)
			continue
		}
		if !info.IsDir() {
			rs.Status = "missing"
			rs.Missing = true
			rs.Error = "registered repo path is not a directory"
			report.Summary.MissingRepos++
			report.Repos = append(report.Repos, rs)
			continue
		}

		repoOpts := syncer.Options{
			RepoRoot: entry.Root,
			HomeDir:  homeDir,
			DryRun:   dryRun,
			Check:    checkMode,
			Force:    force,
			RepoOnly: true,
		}
		if checkMode || dryRun {
			plan, err := engine.Plan(ctx, repoOpts)
			if err != nil {
				rs.Status = "error"
				rs.Error = err.Error()
				report.Summary.FailedRepos++
				hasError = true
			} else {
				rs.Plan = &plan
				if p := provenance.Build(nil, nil, &plan); provenance.HasChanges(p) {
					rs.Provenance = &p
				}
				if plan.Refused > 0 && checkMode {
					rs.Status = "refused"
					report.Summary.FailedRepos++
					hasError = true
				} else if plan.NeedsApply {
					report.NeedsApply = true
					if checkMode {
						rs.Status = "drift"
						report.Summary.DriftRepos++
					} else {
						rs.Status = "ok"
						report.Summary.SyncedRepos++
					}
				} else {
					rs.Status = "ok"
					report.Summary.SyncedRepos++
				}
			}
		} else {
			res, err := engine.Apply(ctx, repoOpts)
			if err != nil {
				if errors.Is(err, atomicfile.ErrConcurrentModification) {
					rs.Status = "conflict_cas"
					rs.Apply = &res
					if p := provenance.BuildFromApply(nil, nil, &res); provenance.HasChanges(p) {
						rs.Provenance = &p
					}
				} else {
					rs.Status = "error"
				}
				rs.Error = err.Error()
				report.Summary.FailedRepos++
				hasError = true
			} else {
				rs.Apply = &res
				if p := provenance.BuildFromApply(nil, nil, &res); provenance.HasChanges(p) {
					rs.Provenance = &p
				}
				if hasCASConflict(res) {
					rs.Status = "conflict_cas"
					report.Summary.FailedRepos++
					hasError = true
				} else if res.Refused > 0 {
					rs.Status = "refused"
					report.Summary.FailedRepos++
					hasError = true
				} else {
					rs.Status = "ok"
					report.Summary.SyncedRepos++
				}
			}
		}
		report.Repos = append(report.Repos, rs)
	}

	if !checkMode && !dryRun {
		if updatedReg, rerr := repos.Load(dataDir); rerr == nil {
			byRoot := make(map[string]repos.Entry, len(updatedReg.Repos))
			for _, e := range updatedReg.Repos {
				byRoot[e.Root] = e
			}
			for i := range report.Repos {
				if fresh, ok := byRoot[report.Repos[i].Root]; ok {
					report.Repos[i].Slug = fresh.Slug
					report.Repos[i].Projection = fresh.Projection
					report.Repos[i].PublicRepo = fresh.PublicRepo
				}
			}
		}
	}

	report.Provenance = buildSyncAllProvenance(report)

	if env.active {
		env.payload(kindSyncAll, report)
	} else {
		renderSyncAllText(stdout, report, preview)
	}

	if hasError {
		return env.fail(1, errCodeSyncFailed, fmt.Sprintf("sync --all: %d repository(ies) failed, conflicted or refused a target", report.Summary.FailedRepos), "see data.repos for per-repository status")
	}
	if checkMode && report.NeedsApply {
		return env.fail(1, errCodeSyncDrift, "sync changes are needed", "run `opskit sync --all` to apply them")
	}
	return 0
}

func buildSyncAllProvenance(report syncAllReport) *provenance.Report {
	var allTargets []provenance.TargetDelta
	if report.Machine.Plan != nil {
		allTargets = append(allTargets, provenance.FromSyncPlan(*report.Machine.Plan)...)
	} else if report.Machine.Apply != nil {
		allTargets = append(allTargets, provenance.FromApplyResult(*report.Machine.Apply)...)
	}
	for _, rs := range report.Repos {
		if rs.Provenance != nil {
			allTargets = append(allTargets, rs.Provenance.Targets...)
		}
	}
	if len(allTargets) == 0 {
		return nil
	}
	built := provenance.BuildFromTargets(nil, nil, allTargets)
	return &built
}

func hasCASConflict(res syncer.ApplyResult) bool {
	for _, item := range res.Items {
		if item.Action == syncer.ActionConflictCAS {
			return true
		}
	}
	return false
}

func renderSyncAllText(w io.Writer, report syncAllReport, preview syncDiffPreview) {
	if preview.enabled && preview.opts.NameOnly {
		if report.Machine.Plan != nil {
			if d := syncer.RenderPlanDiffWithOptions(report.Machine.Plan.Items, preview.opts); d != "" {
				fmt.Fprint(w, d)
			}
		}
		for _, r := range report.Repos {
			if r.Plan != nil {
				if d := syncer.RenderPlanDiffWithOptions(r.Plan.Items, preview.opts); d != "" {
					fmt.Fprintf(w, "# repo: %s (%s)\n%s", r.Slug, r.Root, d)
				}
			}
		}
		return
	}

	if report.Machine.Plan != nil {
		fmt.Fprintf(w, "machine: status=%s needs_apply=%t protected=%d total=%d\n",
			report.Machine.Status, report.Machine.Plan.NeedsApply, report.Machine.Plan.Protected, len(report.Machine.Plan.Items))
	} else if report.Machine.Apply != nil {
		fmt.Fprintf(w, "machine: status=%s applied=%d healed=%d skipped=%d protected=%d pruned=%d\n",
			report.Machine.Status, report.Machine.Apply.Applied, report.Machine.Apply.Healed, report.Machine.Apply.Skipped, report.Machine.Apply.Protected, report.Machine.Apply.Pruned)
	} else {
		fmt.Fprintf(w, "machine: status=%s error=%s\n", report.Machine.Status, report.Machine.Error)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SLUG\tSTATUS\tROOT\tDETAILS")
	for _, r := range report.Repos {
		detail := r.Error
		if detail == "" && r.Plan != nil {
			detail = fmt.Sprintf("needs_apply=%t protected=%d total=%d", r.Plan.NeedsApply, r.Plan.Protected, len(r.Plan.Items))
		} else if detail == "" && r.Apply != nil {
			detail = fmt.Sprintf("applied=%d healed=%d skipped=%d protected=%d pruned=%d", r.Apply.Applied, r.Apply.Healed, r.Apply.Skipped, r.Apply.Protected, r.Apply.Pruned)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Slug, r.Status, r.Root, detail)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "sync --all (%s): total=%d synced=%d drift=%d missing=%d failed=%d needs_apply=%t\n",
		report.Mode, report.Summary.TotalRepos, report.Summary.SyncedRepos, report.Summary.DriftRepos, report.Summary.MissingRepos, report.Summary.FailedRepos, report.NeedsApply)
	if preview.enabled {
		if report.Machine.Plan != nil {
			if d := syncer.RenderPlanDiffWithOptions(report.Machine.Plan.Items, preview.opts); d != "" {
				fmt.Fprintln(w)
				fmt.Fprint(w, d)
			}
		}
		for _, r := range report.Repos {
			if r.Plan != nil {
				if d := syncer.RenderPlanDiffWithOptions(r.Plan.Items, preview.opts); d != "" {
					fmt.Fprintf(w, "\n# repo: %s (%s)\n%s", r.Slug, r.Root, d)
				}
			}
		}
	}
}

// enrollNextStep is the line `opskit enroll` ends with. It follows the README Quickstart: a repository
// with existing AI files is adopted first (which also syncs); one with nothing to adopt is just synced.
func enrollNextStep(strataFound int) string {
	if strataFound > 0 {
		return "next: run `opskit adopt --apply --sync` (after reviewing the plan), then `opskit git-gate install` and `opskit doctor --board`"
	}
	return "next: run `opskit sync`, then `opskit git-gate install` and `opskit doctor --board`"
}

func runEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profileFlag := fs.String("profile", "standard", "repo profile (solo|standard|team)")
	publicRepo := fs.Bool("public-repo", false, "mark repo public: writes public_repo: true and projection: local, so opskit's files stay out of git (.git/info/exclude)")
	packsCSV := fs.String("packs", "", "comma-separated optional packs")
	force := fs.Bool("force", false, "overwrite existing .opskit.yaml")
	repoFlag := fs.String("repo", "", "repository root (defaults to detected repo root or cwd)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*repoFlag)
	if root == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit enroll: %v\n", err)
			return 1
		}
		if detected, ok := findRepoRoot(wd); ok {
			root = detected
		} else {
			root = wd
		}
	}
	if absRoot, err := filepath.Abs(root); err == nil {
		root = filepath.Clean(absRoot)
	} else {
		root = filepath.Clean(root)
	}

	var packs []string
	for _, p := range strings.Split(*packsCSV, ",") {
		if t := strings.TrimSpace(p); t != "" {
			packs = append(packs, t)
		}
	}

	resolver := paths.Default()
	var dataDir string
	var enrollBackupDir string
	if resolvedDataDir, dErr := resolver.DataDir(); dErr == nil && strings.TrimSpace(resolvedDataDir) != "" {
		dataDir = resolvedDataDir
		enrollBackupDir = filepath.Join(dataDir, "backups")
	}
	// Identify the repository before writing anything: a git that does not answer must not leave a
	// half-enrolled repo or register it under a guessed identity.
	var enrollSlug string
	if dataDir != "" {
		var slugErr error
		if enrollSlug, slugErr = repos.ResolveProjectSlug(context.Background(), root, ""); slugErr != nil {
			fmt.Fprintf(stderr, "opskit enroll: could not identify repository %s; nothing was written: %v\n", root, slugErr)
			return 1
		}
	}
	outPath, err := enroll.EnrollRepo(root, enroll.EnrollOptions{
		Profile:    *profileFlag,
		PublicRepo: *publicRepo,
		Packs:      packs,
		Force:      *force,
		BackupDir:  enrollBackupDir,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit enroll: %v\n", err)
		return 1
	}
	if dataDir != "" {
		if rawCfg, rerr := os.ReadFile(outPath); rerr == nil {
			if cfg, lerr := formats.LoadOpskitYAML(rawCfg); lerr == nil {
				ctx := context.Background()
				if _, uerr := repos.Upsert(ctx, dataDir, repos.Entry{
					Root:       root,
					Slug:       enrollSlug,
					Projection: harness.EffectiveProjection(cfg),
					PublicRepo: cfg.PublicRepo,
				}); uerr != nil {
					fmt.Fprintf(stderr, "opskit enroll: register repo in repos.json: %v\n", uerr)
					return 1
				}
			}
		}
	}
	fmt.Fprintf(stdout, "enrolled %s\n", outPath)
	strata := 0
	if plan, aerr := adopt.Scan(context.Background(), adopt.ScanOptions{
		RepoRoot: root,
		Scope:    adopt.ScopeRepo,
		Resolver: paths.Default(),
		Adapters: defaultAdapters(),
	}); aerr == nil && len(plan.Items) > 0 {
		strata = len(plan.Items)
		fmt.Fprintf(stdout, "note: detected %d existing repo strata/conflict item(s); run `opskit adopt --scope repo` to review and consolidate before syncing\n", strata)
	}
	fmt.Fprintln(stdout, enrollNextStep(strata))
	return 0
}
