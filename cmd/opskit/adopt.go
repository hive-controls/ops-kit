package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

func runAdopt(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindAdoptPlan, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root (defaults to detected repo root)")
	scopeFlag := fs.String("scope", "all", "scope to scan/apply: repo | machine | all")
	onlyFlag := fs.String("only", "", "comma-separated category filter for preview/selection (e.g. hook,symlink)")
	jsonOut := fs.Bool("json", false, "output the --json envelope (plan data matches adopt-plan.schema.json)")
	outPlanFlag := fs.String("out-plan", "", "write JSON AdoptionPlan to file (for Cockpit UI or review)")
	applyFlag := fs.Bool("apply", false, "execute approved consolidation actions")
	planFlag := fs.String("plan", "", "path to approved AdoptionPlan JSON to re-validate and apply")
	dryRun := fs.Bool("dry-run", false, "preview Stage 1 actions without mutating disk")
	yesRecommended := fs.Bool("yes-recommended", false, "non-interactively accept default recommended selections")
	confirmSHA := fs.String("confirm-plan-sha256", "", "explicit plan_sha256 confirmation for non-interactive --plan apply")
	runSync := fs.Bool("sync", false, "Stage 2: run opskit sync after Stage 1 consolidation commits")
	runGitGate := fs.Bool("git-gate", false, "Stage 2: run opskit git-gate install after Stage 1 commits")
	listQuarantine := fs.Bool("list-quarantine", false, "list reversible quarantine batches")
	restoreID := fs.String("restore", "", "restore a quarantine batch by ID")
	forceFlag := fs.Bool("force", false, "force restore over files modified after adopt")
	var restorePaths stringSliceFlag
	fs.Var(&restorePaths, "path", "restore only entries matching this path/prefix (repeatable, --restore only)")
	var trustOverlays stringSliceFlag
	fs.Var(&trustOverlays, "trust-overlay", "trust adopt-rules defaults from named overlay (repeatable)")

	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		env.bind(false) // usage text is the output, not an envelope
		printAdoptUsage(stdout)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	if *listQuarantine {
		env.setKind(kindAdoptQuarantine)
	} else if strings.TrimSpace(*restoreID) != "" {
		env.setKind(kindAdoptRestore)
	} else if *applyFlag {
		env.setKind(kindAdoptApply)
	}

	scopeExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "scope" {
			scopeExplicit = true
		}
	})

	onlyCategories, err := adopt.ParseCategoryFilter(*onlyFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit adopt: invalid --only: %v\n", err)
		return 2
	}
	if len(onlyCategories) > 0 && (*listQuarantine || strings.TrimSpace(*restoreID) != "") {
		fmt.Fprintln(stderr, "opskit adopt: --only cannot be combined with --list-quarantine or --restore")
		return 2
	}

	resolver := paths.Default()
	dataDir, _ := resolver.DataDir()

	if *listQuarantine {
		preserveMarkers := loadOverlayPreserveMarkers(resolver)
		manifests, err := adopt.ListQuarantineWithMarkers(dataDir, preserveMarkers)
		if err != nil {
			fmt.Fprintf(stderr, "opskit adopt --list-quarantine: %v\n", err)
			return 1
		}
		if *jsonOut {
			env.payload(kindAdoptQuarantine, manifests)
			return 0
		}
		if len(manifests) == 0 {
			fmt.Fprintln(stdout, "no quarantine batches found")
			return 0
		}
		for _, m := range manifests {
			var preserved []adopt.QuarantineEntry
			for _, ent := range m.Entries {
				if len(ent.PreserveMarkers) > 0 {
					preserved = append(preserved, ent)
				}
			}
			extra := ""
			if len(preserved) > 0 {
				extra = fmt.Sprintf("  flagged_preserved=%d", len(preserved))
			}
			fmt.Fprintf(stdout, "%s  status=%-14s scope=%-7s entries=%d%s  created=%s\n",
				m.ID, m.Status, m.Scope, len(m.Entries), extra, m.CreatedAt)
			for _, ent := range preserved {
				fmt.Fprintf(stdout, "  preserved-marker entry: %s (%s) markers=%s\n",
					ent.OriginalPath, ent.Kind, strings.Join(ent.PreserveMarkers, ", "))
			}
		}
		return 0
	}

	if strings.TrimSpace(*restoreID) != "" {
		rep, err := adopt.RestoreQuarantine(dataDir, *restoreID, adopt.RestoreOptions{
			DryRun: *dryRun,
			Force:  *forceFlag,
			Paths:  restorePaths,
		})
		if *jsonOut {
			if rep.ID != "" {
				env.payload(kindAdoptRestore, rep)
			}
			if err != nil {
				fmt.Fprintf(stderr, "opskit adopt --restore: %v\n", err)
				return 1
			}
			return 0
		}
		if rep.ID != "" {
			if rep.DryRun {
				fmt.Fprintf(stdout, "would restore quarantine %s (dry_run=true, ready=%d, conflicts=%d)\n",
					rep.ID, rep.RestoredCount, len(rep.Conflicts))
			} else if err == nil {
				fmt.Fprintf(stdout, "restored quarantine %s (dry_run=false, count=%d)\n", rep.ID, rep.RestoredCount)
			}
			for _, p := range rep.RestoredPaths {
				fmt.Fprintf(stdout, "  ready: %s\n", p)
			}
			for _, c := range rep.Conflicts {
				fmt.Fprintf(stdout, "  conflict: %s (%s): %s\n", c.OriginalPath, c.Kind, c.Reason)
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "opskit adopt --restore: %v\n", err)
			return 1
		}
		return 0
	}

	// Read --plan before resolving scope/repo so omitted --scope infers the approved plan's scope.
	var approvedPlan *adopt.Plan
	if *applyFlag {
		if pPath := strings.TrimSpace(*planFlag); pPath != "" {
			raw, err := os.ReadFile(pPath)
			if err != nil {
				fmt.Fprintf(stderr, "opskit adopt --apply: read --plan %s: %v\n", pPath, err)
				return 1
			}
			parsed, err := adopt.ParseApprovedPlanJSON(raw)
			if err != nil {
				fmt.Fprintf(stderr, "opskit adopt --apply: invalid --plan %s: %v\n", pPath, err)
				return 1
			}
			approvedPlan = &parsed
		}
	}

	scopeStr := strings.ToLower(strings.TrimSpace(*scopeFlag))
	if !scopeExplicit && approvedPlan != nil && strings.TrimSpace(approvedPlan.Scope) != "" {
		scopeStr = strings.ToLower(strings.TrimSpace(approvedPlan.Scope))
	}
	scope := adopt.Scope(scopeStr)
	switch scope {
	case adopt.ScopeRepo, adopt.ScopeMachine, adopt.ScopeAll:
	default:
		fmt.Fprintf(stderr, "opskit adopt: invalid --scope %q (want repo|machine|all)\n", scopeStr)
		return 2
	}

	repoRoot := ""
	if scope != adopt.ScopeMachine {
		var err error
		repoRoot, err = resolveOptionalRepo(*repoFlag)
		if err != nil {
			fmt.Fprintf(stderr, "opskit adopt: %v\n", err)
			return 1
		}
		if scope == adopt.ScopeRepo && repoRoot == "" {
			fmt.Fprintln(stderr, "opskit adopt: --scope repo requires a git repository or --repo <dir>")
			return 1
		}
	}
	homeDir, _ := resolver.Home()

	scanOpts := adopt.ScanOptions{
		RepoRoot:      repoRoot,
		HomeDir:       homeDir,
		Scope:         scope,
		Resolver:      resolver,
		Adapters:      defaultAdapters(),
		TrustOverlays: trustOverlays,
	}

	if !*applyFlag {
		plan, err := adopt.Scan(context.Background(), scanOpts)
		if err != nil {
			fmt.Fprintf(stderr, "opskit adopt: %v\n", err)
			return 1
		}
		if len(onlyCategories) > 0 {
			plan, err = adopt.FilterPlanSelection(plan, onlyCategories)
			if err != nil {
				fmt.Fprintf(stderr, "opskit adopt: %v\n", err)
				return 2
			}
		}
		rawPlan, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "opskit adopt: encode plan: %v\n", err)
			return 1
		}
		rawPlan = append(rawPlan, '\n')
		if err := formats.ValidateAdoptPlanJSON(rawPlan); err != nil {
			fmt.Fprintf(stderr, "opskit adopt: internal plan schema error: %v\n", err)
			return 1
		}
		if outPath := strings.TrimSpace(*outPlanFlag); outPath != "" {
			if err := atomicfile.WriteAtomic(outPath, rawPlan, 0o600, atomicfile.WriteOptions{}); err != nil {
				fmt.Fprintf(stderr, "opskit adopt: write --out-plan %s: %v\n", outPath, err)
				return 1
			}
			fmt.Fprintf(stderr, "wrote adoption plan (%d items, sha256=%s) to %s\n", len(plan.Items), plan.PlanSHA256, outPath)
		}
		if *jsonOut {
			// rawPlan is the exact adopt-plan.schema.json document (also what
			// --out-plan wrote); it becomes data unchanged.
			env.payload(kindAdoptPlan, json.RawMessage(rawPlan))
			return 0
		}
		renderAdoptPlanTextWithFilter(stdout, plan, onlyCategories)
		return 0
	}

	// --apply path: enforce explicit approval (TTY or --plan + --confirm-plan-sha256 or --yes-recommended outside agent ancestry).

	interactive := isStdinTTY(stdin)
	if !*dryRun && !interactive {
		if !*yesRecommended && strings.TrimSpace(*confirmSHA) == "" {
			fmt.Fprintln(stderr, "opskit adopt --apply: non-interactive apply requires --yes-recommended or --plan <file> --confirm-plan-sha256 <hex> (or run with --dry-run)")
			return 2
		}
		if chain, err := proctree.InspectAncestry(); err == nil {
			if isAgent, who := proctree.IsAgentAncestor(chain); isAgent && approvedPlan != nil && strings.TrimSpace(*confirmSHA) == "" {
				fmt.Fprintf(stderr, "opskit adopt --apply: refused unconfirmed --plan apply under autonomous harness %q (pass --confirm-plan-sha256)\n", who)
				return 1
			}
		}
	}

	canTrustHooks := interactive
	if chain, err := proctree.InspectAncestry(); err == nil {
		if isAgent, _ := proctree.IsAgentAncestor(chain); isAgent {
			canTrustHooks = false
		}
	}

	rep, err := adopt.Apply(context.Background(), adopt.ApplyOptions{
		ScanOptions:        scanOpts,
		DataDir:            dataDir,
		DryRun:             *dryRun,
		ApprovedPlan:       approvedPlan,
		OnlyCategories:     onlyCategories,
		ExpectedPlanSHA256: strings.TrimSpace(*confirmSHA),
		RunSync:            *runSync,
		RunGitGate:         *runGitGate,
		TrustHooks:         canTrustHooks,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit adopt --apply: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindAdoptApply, rep)
		if rep.Stage2Error != "" {
			return env.fail(1, errCodeAdoptStage2Failed, rep.Stage2Error, "Stage 1 consolidation committed; fix the Stage 2 step and re-run it")
		}
		return 0
	}
	fmt.Fprintf(stdout, "adopt apply complete (dry_run=%t, applied=%d, skipped=%d", rep.DryRun, rep.AppliedCount, rep.SkippedCount)
	if rep.PlanSHA256 != "" {
		fmt.Fprintf(stdout, ", plan_sha256=%s", rep.PlanSHA256)
	}
	if rep.QuarantineID != "" {
		fmt.Fprintf(stdout, ", quarantine_id=%s", rep.QuarantineID)
	}
	fmt.Fprintln(stdout, ")")
	if *dryRun && rep.PlanSHA256 != "" {
		fmt.Fprintf(stdout, "confirm: pass --confirm-plan-sha256 %s to apply this plan\n", rep.PlanSHA256)
	}
	for _, a := range rep.ActionsTaken {
		fmt.Fprintf(stdout, "  - %s\n", a)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	if rep.Stage2Error != "" {
		fmt.Fprintf(stderr, "warning: %s\n", rep.Stage2Error)
		return 1
	}
	return 0
}

func renderAdoptPlanText(w io.Writer, plan adopt.Plan) {
	renderAdoptPlanTextWithFilter(w, plan, nil)
}

func renderAdoptPlanTextWithFilter(w io.Writer, plan adopt.Plan, onlyCategories []string) {
	onlySet := make(map[string]bool, len(onlyCategories))
	for _, c := range onlyCategories {
		onlySet[c] = true
	}
	items := plan.Items
	if len(onlySet) > 0 {
		filtered := make([]adopt.Item, 0, len(plan.Items))
		for _, it := range plan.Items {
			if onlySet[it.Category] {
				filtered = append(filtered, it)
			}
		}
		items = filtered
		fmt.Fprintf(w, "opskit adopt plan (scope=%s, showing=%d/%d items, only=%s, sha256=%s)\n",
			plan.Scope, len(items), len(plan.Items), strings.Join(onlyCategories, ","), plan.PlanSHA256)
	} else {
		fmt.Fprintf(w, "opskit adopt plan (scope=%s, items=%d, sha256=%s)\n", plan.Scope, len(plan.Items), plan.PlanSHA256)
	}
	if len(plan.RecommendedPacks) > 0 {
		var packs []string
		for _, rp := range plan.RecommendedPacks {
			mark := " "
			if rp.Selected {
				mark = "*"
			}
			packs = append(packs, fmt.Sprintf("[%s]%s (%s)", mark, rp.Pack, strings.Join(rp.Evidence, ", ")))
		}
		fmt.Fprintf(w, "recommended packs: %s\n", strings.Join(packs, "; "))
	}
	if len(items) == 0 {
		if len(onlySet) > 0 && len(plan.Items) > 0 {
			fmt.Fprintf(w, "no items match --only %s (%d other item(s) kept)\n", strings.Join(onlyCategories, ","), len(plan.Items))
		} else {
			fmt.Fprintln(w, "no conflicting or redundant strata detected")
		}
	}
	for _, it := range items {
		fmt.Fprintf(w, "  %-9s %-11s %-8s [%s -> %s] %s\n", it.Severity, it.Category, it.Scope, it.RecommendedAction, it.SelectedAction, it.Target)
		if it.Evidence != "" {
			fmt.Fprintf(w, "            evidence: %s (source=%s, id=%s)\n", it.Evidence, it.Source, it.ID)
		}
		if it.FileCount > 0 {
			fmt.Fprintf(w, "            files: %d\n", it.FileCount)
		}
		if len(it.DuplicatePaths) > 0 {
			fmt.Fprintf(w, "            duplicates: %s\n", strings.Join(it.DuplicatePaths, ", "))
		}
		if len(it.ReferencedBy) > 0 {
			fmt.Fprintf(w, "            referenced_by: %s\n", strings.Join(it.ReferencedBy, ", "))
		}
		if it.PrePushCommand != nil {
			fmt.Fprintf(w, "            pre_push_command: %s %q\n", it.PrePushCommand.Name, it.PrePushCommand.Argv)
		}
		if it.ReplacementHint != "" {
			fmt.Fprintf(w, "            hint: %s\n", it.ReplacementHint)
		}
	}
	for _, warn := range plan.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
	if len(plan.Items) > 0 || len(plan.RecommendedPacks) > 0 {
		fmt.Fprintln(w, "next: review above, export via `--out-plan plan.json` (for Cockpit UI), or apply via `opskit adopt --apply --dry-run`")
	}
}

func printAdoptUsage(w io.Writer) {
	fmt.Fprintln(w, `usage: opskit adopt [flags]

Scan, consolidate, and reversibly quarantine conflicting AI strata across repo and machine scopes.

Flags:
  --repo <dir>                Repository root (defaults to detected repo root)
  --scope repo|machine|all    Scope to inspect/apply (default: all; inferred from --plan when omitted)
  --only <categories>         Comma-separated category filter for preview/selection (e.g. hook,symlink)
  --json                      Output the --json envelope (plan data: adopt-plan.schema.json)
  --out-plan <path>           Write JSON AdoptionPlan to file (for Cockpit UI / review)
  --apply                     Execute approved Stage 1 consolidation actions
  --plan <path>               Re-validate and apply an approved AdoptionPlan JSON
  --dry-run                   Preview actions without mutating disk
  --yes-recommended           Non-interactively accept default recommended selections
  --confirm-plan-sha256 <hex> Confirm computed plan_sha256 for non-interactive --plan apply
  --trust-overlay <name>      Trust adopt-rules defaults from named overlay (repeatable)
  --sync                      Stage 2: run opskit sync after Stage 1 commits
  --git-gate                  Stage 2: run opskit git-gate install after Stage 1 commits
  --list-quarantine           List reversible quarantine batches (flagging preserved markers)
  --restore <id>              Restore a quarantine batch by ID (--dry-run, --force, --path)
  --path <path>               Selectively restore entries matching path/prefix (--restore only)`)
}

func loadOverlayPreserveMarkers(resolver paths.Resolver) []string {
	var profCfg formats.ProfileConfig
	if pPath, err := resolver.ProfilePath(); err == nil {
		if raw, rerr := os.ReadFile(pPath); rerr == nil {
			if parsed, perr := formats.LoadProfileYAML(raw); perr == nil {
				profCfg = parsed
			}
		}
	}
	overlays, err := overlay.ResolveOverlays(resolver, profCfg)
	if err != nil || len(overlays) == 0 {
		return nil
	}
	loaded, err := overlay.LoadAdoptRules(overlays)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var markers []string
	add := func(list []string) {
		for _, m := range list {
			tr := strings.TrimSpace(m)
			if tr != "" && !seen[tr] {
				seen[tr] = true
				markers = append(markers, tr)
			}
		}
	}
	for _, lr := range loaded {
		add(lr.Manifest.PreserveMarkers)
		for _, pr := range lr.Manifest.Paths {
			add(pr.PreserveMarkers)
		}
	}
	return markers
}
