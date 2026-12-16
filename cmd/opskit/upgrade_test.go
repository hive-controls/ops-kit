package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/syncer"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

func testUpgradeDeps(chk upgrade.CheckResult, applyRes upgrade.ApplyResult, applyCalled *bool, isTTY bool) upgradeDeps {
	return upgradeDeps{
		checkFn: func(context.Context, upgrade.Options) (upgrade.CheckResult, error) {
			return chk, nil
		},
		applyFn: func(context.Context, upgrade.Options) (upgrade.ApplyResult, error) {
			if applyCalled != nil {
				*applyCalled = true
			}
			return applyRes, nil
		},
		syncPlan: func(context.Context, paths.Resolver) (*syncer.PlanResult, error) {
			return &syncer.PlanResult{
				NeedsApply: true,
				Items: []syncer.PlanItem{
					{
						Action:  syncer.ActionCreate,
						Scope:   harness.ScopeMachine,
						LockKey: "claude/CLAUDE.md",
						Reason:  "missing",
					},
				},
			}, nil
		},
		isTTY:    func(io.Reader) bool { return isTTY },
		resolver: paths.Default(),
	}
}

func TestCLIUpgradeCheckJSONAndText(t *testing.T) {
	chk := upgrade.CheckResult{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		IsPrerelease:    false,
		Changelog:       "## Changes\n- Hardened updater",
		Location: upgrade.InstallLocation{
			TargetPath: "/usr/local/bin/opskit",
			ManagedBy:  upgrade.PkgMgrNone,
		},
	}

	var applyCalled bool
	deps := testUpgradeDeps(chk, upgrade.ApplyResult{}, &applyCalled, false)

	var out, errBuf bytes.Buffer
	code := runUpgradeWithDeps([]string{"--check", "--json"}, strings.NewReader(""), &out, &errBuf, deps)
	if code != 0 {
		t.Fatalf("upgrade --check --json exit=%d stderr=%s", code, errBuf.String())
	}
	if applyCalled {
		t.Fatal("applyFn must not be called during --check")
	}

	var rawMap map[string]any
	if err := unmarshalEnvelopeData(out.Bytes(), &rawMap); err != nil {
		t.Fatalf("decode raw JSON: %v\n%s", err, out.String())
	}
	for _, key := range []string{
		"schema_version", "current_version", "target_version", "update_available",
		"is_prerelease", "changelog", "binary_path", "managed_by",
		"applied", "dry_run", "sync_preview", "daemon_restarted",
	} {
		if _, ok := rawMap[key]; !ok {
			t.Fatalf("missing required JSON field %q in %s", key, out.String())
		}
	}

	var rep upgradeJSONReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode upgradeJSONReport: %v", err)
	}
	if rep.SchemaVersion != 1 || rep.CurrentVersion != "v0.1.0" || rep.TargetVersion != "v0.2.0" || !rep.UpdateAvailable || rep.Applied || rep.DryRun {
		t.Fatalf("unexpected --check JSON report: %+v", rep)
	}
	if rep.Provenance == nil || rep.Provenance.Version != 1 || rep.Provenance.OpskitRelease == nil ||
		rep.Provenance.OpskitRelease.FromVersion != "v0.1.0" || rep.Provenance.OpskitRelease.ToVersion != "v0.2.0" ||
		rep.Provenance.OpskitRelease.Summary != "Hardened updater" || len(rep.Provenance.Targets) != 0 {
		t.Fatalf("unexpected --check Provenance: %+v", rep.Provenance)
	}

	out.Reset()
	errBuf.Reset()
	code = runUpgradeWithDeps([]string{"--check"}, strings.NewReader(""), &out, &errBuf, deps)
	if code != 0 || !strings.Contains(out.String(), "target=v0.2.0") || !strings.Contains(out.String(), "update_available=true") {
		t.Fatalf("unexpected --check text exit=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIUpgradeDryRunAndNonInteractiveGuard(t *testing.T) {
	chk := upgrade.CheckResult{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		Changelog:       "- Added new rules",
		Location:        upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
	}

	var applyCalled bool
	deps := testUpgradeDeps(chk, upgrade.ApplyResult{}, &applyCalled, false)

	// --dry-run --json includes sync_preview and changelog without mutating disk.
	var out, errBuf bytes.Buffer
	code := runUpgradeWithDeps([]string{"--dry-run", "--json"}, strings.NewReader(""), &out, &errBuf, deps)
	if code != 0 {
		t.Fatalf("upgrade --dry-run --json exit=%d stderr=%s", code, errBuf.String())
	}
	if applyCalled {
		t.Fatal("applyFn must not be called during --dry-run")
	}
	var rep upgradeJSONReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode --dry-run JSON: %v", err)
	}
	if !rep.DryRun || rep.Applied || rep.SyncPreview == nil || !rep.SyncPreview.NeedsApply || len(rep.SyncPreview.Items) != 1 {
		t.Fatalf("unexpected --dry-run report: %+v", rep)
	}
	if rep.Provenance == nil || rep.Provenance.Version != 1 || rep.Provenance.OpskitRelease == nil ||
		rep.Provenance.OpskitRelease.Summary != "Added new rules" ||
		len(rep.Provenance.Targets) != 1 || rep.Provenance.Targets[0].LockKey != "claude/CLAUDE.md" || rep.Provenance.Targets[0].Action != "create" {
		t.Fatalf("unexpected --dry-run Provenance: %+v", rep.Provenance)
	}

	// --dry-run text output shows changelog, sync preview, and Provenance Summary.
	out.Reset()
	errBuf.Reset()
	code = runUpgradeWithDeps([]string{"--dry-run"}, strings.NewReader(""), &out, &errBuf, deps)
	if code != 0 || !strings.Contains(out.String(), "Added new rules") || !strings.Contains(out.String(), "claude/CLAUDE.md") ||
		!strings.Contains(out.String(), "Provenance Summary:") || !strings.Contains(out.String(), "opskit: v0.1.0 -> v0.2.0: Added new rules") {
		t.Fatalf("unexpected --dry-run text exit=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Non-interactive apply without --yes is refused with exit 2.
	out.Reset()
	errBuf.Reset()
	code = runUpgradeWithDeps(nil, strings.NewReader(""), &out, &errBuf, deps)
	if code != 2 || applyCalled || !strings.Contains(errBuf.String(), "--yes") {
		t.Fatalf("expected non-interactive refusal exit=2, got code=%d applyCalled=%t err=%q", code, applyCalled, errBuf.String())
	}
}

func TestCLIUpgradeInteractiveAndYesApply(t *testing.T) {
	chk := upgrade.CheckResult{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		Changelog:       "- Feature X",
		Location:        upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
	}
	applyRes := upgrade.ApplyResult{
		CheckResult:     chk,
		Applied:         true,
		DaemonRestarted: true,
		SyncOutput:      "sync complete: applied=1",
	}

	// Interactive "n" cancels without applying.
	var applyCalled bool
	depsTTY := testUpgradeDeps(chk, applyRes, &applyCalled, true)
	var out, errBuf bytes.Buffer
	code := runUpgradeWithDeps(nil, strings.NewReader("n\n"), &out, &errBuf, depsTTY)
	if code != 0 || applyCalled || !strings.Contains(out.String(), "Upgrade cancelled") {
		t.Fatalf("expected clean cancellation, got code=%d applyCalled=%t out=%q", code, applyCalled, out.String())
	}

	// Interactive "y" confirms, applies, and renders Provenance Summary.
	out.Reset()
	errBuf.Reset()
	code = runUpgradeWithDeps(nil, strings.NewReader("y\n"), &out, &errBuf, depsTTY)
	if code != 0 || !applyCalled || !strings.Contains(out.String(), "upgraded opskit v0.1.0 -> v0.2.0") ||
		!strings.Contains(out.String(), "Provenance Summary:") || !strings.Contains(out.String(), "opskit: v0.1.0 -> v0.2.0: Feature X") {
		t.Fatalf("expected interactive apply success with provenance summary, got code=%d applyCalled=%t out=%q err=%q", code, applyCalled, out.String(), errBuf.String())
	}

	// Non-interactive --yes --json applies cleanly.
	applyCalled = false
	depsNonTTY := testUpgradeDeps(chk, applyRes, &applyCalled, false)
	out.Reset()
	errBuf.Reset()
	code = runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, depsNonTTY)
	if code != 0 || !applyCalled {
		t.Fatalf("expected --yes --json success, got code=%d applyCalled=%t err=%q", code, applyCalled, errBuf.String())
	}
	var rep upgradeJSONReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode apply JSON: %v", err)
	}
	if !rep.Applied || !rep.DaemonRestarted || rep.DryRun {
		t.Fatalf("unexpected apply JSON report: %+v", rep)
	}
	if rep.Provenance == nil || rep.Provenance.OpskitRelease == nil || rep.Provenance.OpskitRelease.ToVersion != "v0.2.0" || len(rep.Provenance.Targets) != 1 {
		t.Fatalf("unexpected apply Provenance: %+v", rep.Provenance)
	}

	// --yes --json prefers postSyncPlan (newly installed binary's sync preview) over outgoing binary preview when available.
	applyCalled = false
	depsPostPreview := testUpgradeDeps(chk, applyRes, &applyCalled, false)
	depsPostPreview.postSyncPlan = func(_ context.Context, targetBinary string, _ paths.Resolver) (*syncer.PlanResult, error) {
		if targetBinary != "/usr/local/bin/opskit" {
			t.Fatalf("unexpected targetBinary passed to postSyncPlan: %q", targetBinary)
		}
		return &syncer.PlanResult{
			NeedsApply: true,
			Items: []syncer.PlanItem{
				{
					Action:  syncer.ActionHeal,
					Scope:   harness.ScopeMachine,
					LockKey: "codex/AGENTS.md",
					Reason:  "new binary rule update",
				},
			},
		}, nil
	}
	out.Reset()
	errBuf.Reset()
	code = runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, depsPostPreview)
	if code != 0 || !applyCalled {
		t.Fatalf("expected --yes --json with postSyncPlan success, got code=%d applyCalled=%t err=%q", code, applyCalled, errBuf.String())
	}
	var postRep upgradeJSONReport
	if err := unmarshalEnvelopeData(out.Bytes(), &postRep); err != nil {
		t.Fatalf("decode postSyncPlan JSON: %v", err)
	}
	if postRep.Provenance == nil || len(postRep.Provenance.Targets) != 1 || postRep.Provenance.Targets[0].LockKey != "codex/AGENTS.md" || postRep.Provenance.Targets[0].Action != "heal" {
		t.Fatalf("expected Provenance.Targets from newly installed binary postSyncPlan, got %+v", postRep.Provenance)
	}
}

func TestCLIUpgradePackageManagerGuardAndFlags(t *testing.T) {
	chkBrew := upgrade.CheckResult{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		Location: upgrade.InstallLocation{
			TargetPath: "/opt/homebrew/Cellar/opskit/0.1.0/bin/opskit",
			ManagedBy:  upgrade.PkgMgrHomebrew,
			Advice:     "brew upgrade opskit",
		},
	}
	var applyCalled bool
	deps := testUpgradeDeps(chkBrew, upgrade.ApplyResult{}, &applyCalled, false)

	var out, errBuf bytes.Buffer
	code := runUpgradeWithDeps([]string{"--yes"}, strings.NewReader(""), &out, &errBuf, deps)
	if code != 1 || applyCalled || !strings.Contains(errBuf.String(), "brew upgrade opskit") {
		t.Fatalf("expected homebrew refusal with advice, got code=%d applyCalled=%t err=%q", code, applyCalled, errBuf.String())
	}

	// Mutually exclusive flags exit 2.
	out.Reset()
	errBuf.Reset()
	if code := runUpgradeWithDeps([]string{"--check", "--yes"}, strings.NewReader(""), &out, &errBuf, deps); code != 2 {
		t.Fatalf("expected exit 2 for --check --yes, got %d", code)
	}
	if code := runUpgradeWithDeps([]string{"--dry-run", "--yes"}, strings.NewReader(""), &out, &errBuf, deps); code != 2 {
		t.Fatalf("expected exit 2 for --dry-run --yes, got %d", code)
	}

	// Help text includes upgrade command.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "upgrade") {
		t.Fatalf("expected help to list upgrade command, code=%d out=%q", code, out.String())
	}
}

func TestCLIUpgradeSkipsSyncPlanAndEmitsJSONErrors(t *testing.T) {
	// 1. --yes (text) uses applyWithCheckFn (single Check call) and skips deps.syncPlan.
	chk := upgrade.CheckResult{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		Location:        upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
	}
	var checkCalls, applyWithCheckCalls, syncPlanCalls int
	var gotChk upgrade.CheckResult
	deps := upgradeDeps{
		checkFn: func(context.Context, upgrade.Options) (upgrade.CheckResult, error) {
			checkCalls++
			return chk, nil
		},
		applyWithCheckFn: func(_ context.Context, _ upgrade.Options, c upgrade.CheckResult) (upgrade.ApplyResult, error) {
			applyWithCheckCalls++
			gotChk = c
			return upgrade.ApplyResult{CheckResult: c, Applied: true}, nil
		},
		syncPlan: func(context.Context, paths.Resolver) (*syncer.PlanResult, error) {
			syncPlanCalls++
			return &syncer.PlanResult{}, nil
		},
		isTTY:    func(io.Reader) bool { return false },
		resolver: paths.Default(),
	}
	var out, errBuf bytes.Buffer
	code := runUpgradeWithDeps([]string{"--yes"}, strings.NewReader(""), &out, &errBuf, deps)
	if code != 0 || checkCalls != 1 || applyWithCheckCalls != 1 || syncPlanCalls != 0 || gotChk.TargetVersion != "v0.2.0" {
		t.Fatalf("unexpected --yes behavior: code=%d check=%d applyWithCheck=%d syncPlan=%d gotChk=%+v err=%s",
			code, checkCalls, applyWithCheckCalls, syncPlanCalls, gotChk, errBuf.String())
	}

	// 2. --yes --json when managed by Homebrew or Scoop emits JSON error+advice without calling syncPlan or apply.
	for _, tc := range []struct {
		mgr    upgrade.PackageManager
		path   string
		advice string
	}{
		{upgrade.PkgMgrHomebrew, "/opt/homebrew/Cellar/opskit/0.1.0/bin/opskit", "brew upgrade opskit"},
		{upgrade.PkgMgrScoop, `C:\Users\example\scoop\apps\opskit\current\opskit.exe`, "scoop update opskit"},
	} {
		syncPlanCalls = 0
		applyWithCheckCalls = 0
		chkManaged := upgrade.CheckResult{
			CurrentVersion:  "v0.1.0",
			TargetVersion:   "v0.2.0",
			UpdateAvailable: true,
			Location: upgrade.InstallLocation{
				TargetPath: tc.path,
				ManagedBy:  tc.mgr,
				Advice:     tc.advice,
			},
		}
		depsManaged := upgradeDeps{
			checkFn: func(context.Context, upgrade.Options) (upgrade.CheckResult, error) { return chkManaged, nil },
			applyWithCheckFn: func(context.Context, upgrade.Options, upgrade.CheckResult) (upgrade.ApplyResult, error) {
				applyWithCheckCalls++
				return upgrade.ApplyResult{}, nil
			},
			syncPlan: func(context.Context, paths.Resolver) (*syncer.PlanResult, error) {
				syncPlanCalls++
				return &syncer.PlanResult{}, nil
			},
			isTTY:    func(io.Reader) bool { return false },
			resolver: paths.Default(),
		}
		out.Reset()
		errBuf.Reset()
		code = runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, depsManaged)
		if code != 1 || syncPlanCalls != 0 || applyWithCheckCalls != 0 {
			t.Fatalf("%s: expected code=1 syncPlan=0 apply=0, got code=%d syncPlan=%d apply=%d",
				tc.mgr, code, syncPlanCalls, applyWithCheckCalls)
		}
		var rep upgradeJSONReport
		if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
			t.Fatalf("%s: invalid JSON output %q: %v", tc.mgr, out.String(), err)
		}
		if rep.ManagedBy != string(tc.mgr) || rep.Advice != tc.advice || rep.Error == "" || rep.Applied || rep.Provenance != nil {
			t.Fatalf("%s: unexpected JSON error report: %+v", tc.mgr, rep)
		}
	}

	// 3. DowngradeBlocked, PrereleaseBlocked, and up-to-date skip syncPlan and emit structured JSON.
	for _, tc := range []struct {
		name     string
		chk      upgrade.CheckResult
		wantCode int
	}{
		{
			name: "downgrade_blocked",
			chk: upgrade.CheckResult{
				CurrentVersion:   "v0.2.0",
				TargetVersion:    "v0.1.0",
				DowngradeBlocked: true,
				Location:         upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
			},
			wantCode: 1,
		},
		{
			name: "prerelease_blocked",
			chk: upgrade.CheckResult{
				CurrentVersion:    "v0.1.0",
				TargetVersion:     "v0.2.0-rc1",
				IsPrerelease:      true,
				PrereleaseBlocked: true,
				Location:          upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
			},
			wantCode: 1,
		},
		{
			name: "already_up_to_date",
			chk: upgrade.CheckResult{
				CurrentVersion:  "v0.2.0",
				TargetVersion:   "v0.2.0",
				UpdateAvailable: false,
				Location:        upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
			},
			wantCode: 0,
		},
	} {
		syncPlanCalls = 0
		depsCase := upgradeDeps{
			checkFn: func(context.Context, upgrade.Options) (upgrade.CheckResult, error) { return tc.chk, nil },
			syncPlan: func(context.Context, paths.Resolver) (*syncer.PlanResult, error) {
				syncPlanCalls++
				return &syncer.PlanResult{}, nil
			},
			isTTY:    func(io.Reader) bool { return false },
			resolver: paths.Default(),
		}
		out.Reset()
		errBuf.Reset()
		code = runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, depsCase)
		if code != tc.wantCode || syncPlanCalls != 0 {
			t.Fatalf("%s: expected code=%d syncPlan=0, got code=%d syncPlan=%d", tc.name, tc.wantCode, code, syncPlanCalls)
		}
		var rep upgradeJSONReport
		if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
			t.Fatalf("%s: invalid JSON output %q: %v", tc.name, out.String(), err)
		}
		if tc.wantCode == 1 && rep.Error == "" {
			t.Fatalf("%s: expected non-empty JSON error field in %+v", tc.name, rep)
		}
		if rep.Provenance != nil {
			t.Fatalf("%s: expected nil Provenance, got %+v", tc.name, rep.Provenance)
		}
	}
}

func TestCLIUpgradeNamesAnInstalledBinaryWhoseFollowUpFailed(t *testing.T) {
	chk := upgrade.CheckResult{
		CurrentVersion:  "v0.1.0",
		TargetVersion:   "v0.2.0",
		UpdateAvailable: true,
		Location:        upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit"},
	}
	deps := upgradeDeps{
		checkFn: func(context.Context, upgrade.Options) (upgrade.CheckResult, error) { return chk, nil },
		applyWithCheckFn: func(_ context.Context, _ upgrade.Options, c upgrade.CheckResult) (upgrade.ApplyResult, error) {
			// The binary was swapped; the daemon restart that followed failed.
			return upgrade.ApplyResult{CheckResult: c, Applied: true},
				errors.New("post-upgrade `opskit daemon restart --if-installed`: exit status 1 (output: the daemon is not running)")
		},
		syncPlan: func(context.Context, paths.Resolver) (*syncer.PlanResult, error) { return &syncer.PlanResult{}, nil },
		isTTY:    func(io.Reader) bool { return false },
		resolver: paths.Default(),
	}
	var out, errBuf bytes.Buffer
	if code := runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, deps); code != 1 {
		t.Fatalf("a failed daemon restart must fail the upgrade, got code=%d", code)
	}
	var rep upgradeJSONReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output %q: %v", out.String(), err)
	}
	if !rep.Applied || rep.DaemonRestarted || !strings.Contains(rep.Error, "is installed at /usr/local/bin/opskit") || !strings.Contains(rep.Error, "the daemon is not running") {
		t.Fatalf("report does not say the binary is installed and the daemon is down: %+v", rep)
	}
	if !strings.Contains(errBuf.String(), "post-upgrade step failed") {
		t.Fatalf("stderr does not name the failed step: %q", errBuf.String())
	}
}
