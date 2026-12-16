package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/provenance"
	"github.com/hive-controls/ops-kit/internal/syncer"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

const upgradeJSONSchemaVersion = 1

type upgradeJSONReport struct {
	SchemaVersion   int                `json:"schema_version"`
	CurrentVersion  string             `json:"current_version"`
	TargetVersion   string             `json:"target_version"`
	UpdateAvailable bool               `json:"update_available"`
	IsPrerelease    bool               `json:"is_prerelease"`
	Changelog       string             `json:"changelog"`
	BinaryPath      string             `json:"binary_path"`
	ManagedBy       string             `json:"managed_by"`
	Applied         bool               `json:"applied"`
	DryRun          bool               `json:"dry_run"`
	SyncPreview     *syncer.PlanResult `json:"sync_preview"`
	Provenance      *provenance.Report `json:"provenance,omitempty"`
	DaemonRestarted bool               `json:"daemon_restarted"`
	Advice          string             `json:"advice,omitempty"`
	Error           string             `json:"error,omitempty"`
}

type upgradeDeps struct {
	checkFn          func(ctx context.Context, opts upgrade.Options) (upgrade.CheckResult, error)
	applyFn          func(ctx context.Context, opts upgrade.Options) (upgrade.ApplyResult, error)
	applyWithCheckFn func(ctx context.Context, opts upgrade.Options, chk upgrade.CheckResult) (upgrade.ApplyResult, error)
	syncPlan         func(ctx context.Context, resolver paths.Resolver) (*syncer.PlanResult, error)
	postSyncPlan     func(ctx context.Context, targetBinary string, resolver paths.Resolver) (*syncer.PlanResult, error)
	isTTY            func(r io.Reader) bool
	resolver         paths.Resolver
}

func defaultUpgradeDeps() upgradeDeps {
	return upgradeDeps{
		checkFn:          upgrade.Check,
		applyFn:          upgrade.Apply,
		applyWithCheckFn: upgrade.ApplyWithCheck,
		syncPlan:         previewSyncPlan,
		postSyncPlan:     previewInstalledBinarySyncPlan,
		isTTY:            isStdinTTY,
		resolver:         paths.Default(),
	}
}

func previewInstalledBinarySyncPlan(ctx context.Context, targetBinary string, resolver paths.Resolver) (*syncer.PlanResult, error) {
	bin := strings.TrimSpace(targetBinary)
	if bin == "" {
		return nil, fmt.Errorf("empty target binary")
	}
	repoRoot, err := resolveOptionalRepo("")
	if err != nil {
		return nil, err
	}
	args := []string{"sync", "--dry-run", "--json"}
	if repoRoot != "" {
		args = append(args, "--repo", repoRoot)
	} else {
		args = append(args, "--machine-only")
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = resolverChildEnv(resolver)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	// Strict decode of the installed binary's envelope. A different envelope
	// number, a different kind, or output with no envelope at all (an older,
	// pre-envelope release) is an error, never an empty preview. The caller runs
	// after the upgrade is already applied, so it cannot abort: it warns (stderr
	// and the envelope's warnings) and keeps the in-process preview instead.
	var plan syncer.PlanResult
	if err := decodeEnvelope(out, kindSyncPlan, &plan); err != nil {
		return nil, fmt.Errorf("decode %s sync --dry-run --json: %w", bin, err)
	}
	return &plan, nil
}

func resolverChildEnv(resolver paths.Resolver) []string {
	overrides := map[string]string{}
	if home, err := resolver.Home(); err == nil && strings.TrimSpace(home) != "" {
		overrides["HOME"] = home
		overrides["USERPROFILE"] = home
	}
	if cfgDir, err := resolver.ConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		overrides["OPSKIT_CONFIG_DIR"] = cfgDir
	}
	if dataDir, err := resolver.DataDir(); err == nil && strings.TrimSpace(dataDir) != "" {
		overrides["OPSKIT_DATA_DIR"] = dataDir
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func runUpgrade(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runUpgradeWithDeps(args, stdin, stdout, stderr, defaultUpgradeDeps())
}

func runUpgradeWithDeps(args []string, stdin io.Reader, stdout, stderr io.Writer, deps upgradeDeps) (code int) {
	env, stderr := beginEnvelope(args, kindUpgradeApply, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkMode := fs.Bool("check", false, "check if a newer release is available and exit 0")
	dryRun := fs.Bool("dry-run", false, "preview version diff, release changelog, and sync --dry-run without modifying disk")
	targetVer := fs.String("version", "", "explicit release tag to install (e.g. v0.1.0 or v0.1.0-rc1)")
	includePre := fs.Bool("pre", false, "include prereleases when resolving latest release")
	yesFlag := fs.Bool("yes", false, "apply upgrade non-interactively")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	kind := kindUpgradeApply
	switch {
	case *checkMode:
		kind = kindUpgradeCheck
	case *dryRun:
		kind = kindUpgradePlan
	}
	env.setKind(kind)

	if *checkMode && *yesFlag {
		fmt.Fprintln(stderr, "opskit upgrade: --check and --yes are mutually exclusive")
		return 2
	}
	if *dryRun && *yesFlag {
		fmt.Fprintln(stderr, "opskit upgrade: --dry-run and --yes are mutually exclusive")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	wd, _ := os.Getwd()
	opts := upgrade.Options{
		CurrentVersion: version,
		TargetVersion:  strings.TrimSpace(*targetVer),
		IncludePre:     *includePre,
		WorkDir:        wd,
	}

	chk, err := deps.checkFn(ctx, opts)
	if err != nil {
		return emitUpgradeError(env, kind, stderr, chk, nil, err.Error(), 1)
	}

	if *checkMode {
		rep := buildUpgradeJSONReport(chk, nil, false, false, false)
		if *jsonOut {
			env.payload(kind, rep)
			return 0
		}
		renderUpgradeCheckText(stdout, chk)
		return 0
	}

	if *dryRun {
		syncPreview, err := deps.syncPlan(ctx, deps.resolver)
		if err != nil {
			return emitUpgradeError(env, kind, stderr, chk, nil, fmt.Sprintf("sync preview failed: %v", err), 1)
		}
		rep := buildUpgradeJSONReport(chk, syncPreview, false, true, false)
		if *jsonOut {
			env.payload(kind, rep)
			return 0
		}
		renderUpgradePreviewText(stdout, chk, syncPreview)
		return 0
	}

	if chk.Location.ManagedBy != upgrade.PkgMgrNone {
		msg := fmt.Sprintf("binary at %s is managed by %s; run `%s` instead",
			chk.Location.TargetPath, chk.Location.ManagedBy, chk.Location.Advice)
		return emitUpgradeError(env, kind, stderr, chk, nil, msg, 1)
	}
	if chk.PrereleaseBlocked {
		msg := fmt.Sprintf("%v (target=%s)", upgrade.ErrPrereleaseRefused, chk.TargetVersion)
		return emitUpgradeError(env, kind, stderr, chk, nil, msg, 1)
	}
	if chk.DowngradeBlocked {
		msg := fmt.Sprintf("%v (current=%s target=%s)",
			upgrade.ErrDowngradeRefused, chk.CurrentVersion, chk.TargetVersion)
		return emitUpgradeError(env, kind, stderr, chk, nil, msg, 1)
	}
	if !chk.UpdateAvailable {
		rep := buildUpgradeJSONReport(chk, nil, false, false, false)
		if *jsonOut {
			env.payload(kind, rep)
			return 0
		}
		fmt.Fprintf(stdout, "opskit is already up to date (%s)\n", chk.CurrentVersion)
		return 0
	}

	if !*yesFlag && !deps.isTTY(stdin) {
		return emitUpgradeError(env, kind, stderr, chk, nil,
			"non-interactive apply requires --yes (or pass --check / --dry-run)", 2)
	}

	var syncPreview *syncer.PlanResult
	if *jsonOut || !*yesFlag {
		syncPreview, err = deps.syncPlan(ctx, deps.resolver)
		if err != nil {
			return emitUpgradeError(env, kind, stderr, chk, nil, fmt.Sprintf("sync preview failed: %v", err), 1)
		}
	}

	if !*yesFlag {
		promptOut := stdout
		if *jsonOut {
			promptOut = stderr
		}
		renderUpgradePreviewText(promptOut, chk, syncPreview)
		fmt.Fprintf(promptOut, "Proceed with upgrade %s -> %s? [y/N]: ", chk.CurrentVersion, chk.TargetVersion)
		if !confirmPromptYes(stdin) {
			if *jsonOut {
				rep := buildUpgradeJSONReport(chk, syncPreview, false, true, false)
				env.payload(kind, rep)
				return 0
			}
			fmt.Fprintln(stdout, "Upgrade cancelled.")
			return 0
		}
	}

	var res upgrade.ApplyResult
	if deps.applyWithCheckFn != nil {
		res, err = deps.applyWithCheckFn(ctx, opts, chk)
	} else {
		res, err = deps.applyFn(ctx, opts)
	}
	if err != nil {
		if res.Applied {
			// The binary is already swapped; only a follow-up step failed.
			msg := fmt.Sprintf("opskit %s is installed at %s, but a post-upgrade step failed: %v", res.TargetVersion, res.Location.TargetPath, err)
			return emitUpgradeFailure(env, kind, stderr, chk, syncPreview, msg, 1, true)
		}
		return emitUpgradeError(env, kind, stderr, chk, syncPreview, err.Error(), 1)
	}

	if res.Applied && deps.postSyncPlan != nil {
		postPreview, postErr := deps.postSyncPlan(ctx, res.Location.TargetPath, deps.resolver)
		switch {
		case postErr != nil:
			// The upgrade is already applied, so this cannot abort it; say so loudly
			// rather than silently falling back to the pre-upgrade preview.
			msg := fmt.Sprintf("post-upgrade sync preview unavailable: %v", postErr)
			fmt.Fprintf(stderr, "opskit upgrade: warning: %s\n", msg)
			env.warn(msg)
		case postPreview != nil:
			if len(provenance.FromSyncPlan(*postPreview)) > 0 || syncPreview == nil {
				syncPreview = postPreview
			}
		}
	}

	rep := buildUpgradeJSONReport(res.CheckResult, syncPreview, res.Applied, false, res.DaemonRestarted)
	if *jsonOut {
		env.payload(kind, rep)
		return 0
	}

	fmt.Fprintf(stdout, "upgraded opskit %s -> %s (%s, daemon_restarted=%t)\n",
		res.CurrentVersion, res.TargetVersion, res.Location.TargetPath, res.DaemonRestarted)
	if res.SyncOutput != "" {
		fmt.Fprintf(stdout, "%s\n", res.SyncOutput)
	}
	if rep.Provenance != nil {
		fmt.Fprintf(stdout, "\nProvenance Summary:\n%s\n", provenance.FormatSummary(*rep.Provenance))
	}
	return 0
}

func emitUpgradeError(env *envelopeRun, kind string, stderr io.Writer, chk upgrade.CheckResult, syncPreview *syncer.PlanResult, msg string, exit int) int {
	return emitUpgradeFailure(env, kind, stderr, chk, syncPreview, msg, exit, false)
}

// emitUpgradeFailure reports a failed upgrade; applied says the binary was
// already replaced before the failure.
func emitUpgradeFailure(env *envelopeRun, kind string, stderr io.Writer, chk upgrade.CheckResult, syncPreview *syncer.PlanResult, msg string, exit int, applied bool) int {
	fmt.Fprintf(stderr, "opskit upgrade: %s\n", msg)
	rep := buildUpgradeJSONReport(chk, syncPreview, applied, false, false)
	rep.Error = msg
	rep.Provenance = nil
	env.payload(kind, rep)
	code, hint := errCodeUpgradeFailed, chk.Location.Advice
	if exit == 2 {
		code, hint = errCodeUsage, "pass --yes to apply, or --check / --dry-run to preview"
	}
	return env.fail(exit, code, msg, hint)
}

func confirmPromptYes(r io.Reader) bool {
	if r == nil {
		return false
	}
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func buildUpgradeProvenance(chk upgrade.CheckResult, syncPreview *syncer.PlanResult) *provenance.Report {
	var prov *provenance.Report
	var rel *provenance.ReleaseDelta
	if chk.UpdateAvailable && chk.TargetVersion != "" && !chk.DowngradeBlocked && !chk.PrereleaseBlocked {
		rel = &provenance.ReleaseDelta{
			FromVersion: chk.CurrentVersion,
			ToVersion:   chk.TargetVersion,
			Prerelease:  chk.IsPrerelease,
			Summary:     provenance.SummarizeChangelog(chk.Changelog),
		}
	}
	if rel != nil || syncPreview != nil {
		built := provenance.Build(rel, nil, syncPreview)
		if provenance.HasChanges(built) {
			prov = &built
		}
	}
	return prov
}

func buildUpgradeJSONReport(chk upgrade.CheckResult, syncPreview *syncer.PlanResult, applied, dryRun, daemonRestarted bool) upgradeJSONReport {
	return upgradeJSONReport{
		SchemaVersion:   upgradeJSONSchemaVersion,
		CurrentVersion:  chk.CurrentVersion,
		TargetVersion:   chk.TargetVersion,
		UpdateAvailable: chk.UpdateAvailable,
		IsPrerelease:    chk.IsPrerelease,
		Changelog:       chk.Changelog,
		BinaryPath:      chk.Location.TargetPath,
		ManagedBy:       string(chk.Location.ManagedBy),
		Applied:         applied,
		DryRun:          dryRun,
		SyncPreview:     syncPreview,
		Provenance:      buildUpgradeProvenance(chk, syncPreview),
		DaemonRestarted: daemonRestarted,
		Advice:          chk.Location.Advice,
	}
}

func renderUpgradeCheckText(w io.Writer, chk upgrade.CheckResult) {
	managed := string(chk.Location.ManagedBy)
	if managed == "" {
		managed = "standalone"
	}
	fmt.Fprintf(w, "current=%s target=%s update_available=%t prerelease=%t managed_by=%s\n",
		chk.CurrentVersion, chk.TargetVersion, chk.UpdateAvailable, chk.IsPrerelease, managed)
	if chk.CurrentIsDev {
		fmt.Fprintln(w, "note: running a development/untagged build")
	}
	if chk.Location.Advice != "" {
		fmt.Fprintf(w, "advice: run `%s`\n", chk.Location.Advice)
	}
}

func renderUpgradePreviewText(w io.Writer, chk upgrade.CheckResult, syncPreview *syncer.PlanResult) {
	fmt.Fprintf(w, "opskit upgrade preview: %s -> %s (prerelease=%t, binary=%s)\n",
		chk.CurrentVersion, chk.TargetVersion, chk.IsPrerelease, chk.Location.TargetPath)
	if chk.CurrentIsDev {
		fmt.Fprintln(w, "note: current binary is a development/untagged build")
	}
	if chk.Location.ManagedBy != upgrade.PkgMgrNone {
		fmt.Fprintf(w, "warning: binary is managed by %s; self-overwrite disabled (run `%s`)\n",
			chk.Location.ManagedBy, chk.Location.Advice)
	}
	if notes := strings.TrimSpace(chk.Changelog); notes != "" {
		fmt.Fprintf(w, "\nRelease Notes (%s):\n%s\n", chk.TargetVersion, notes)
	}
	if syncPreview != nil {
		fmt.Fprintln(w, "\nSync Dry-Run Preview:")
		renderPlanText(w, *syncPreview, nil)
	}
	if prov := buildUpgradeProvenance(chk, syncPreview); prov != nil {
		fmt.Fprintf(w, "\nProvenance Summary:\n%s\n", provenance.FormatSummary(*prov))
	}
}
