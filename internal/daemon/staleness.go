package daemon

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/service"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

const (
	opskitModulePath = "github.com/hive-controls/ops-kit"
	// ReasonDaemonStopped is the canonical StalenessReport reason for an installed but stopped OS service.
	ReasonDaemonStopped = "installed daemon service is not running"
	// ReasonServiceOpensWindow is the StalenessReport reason for a Windows login
	// task written by an older opskit, which starts the daemon in a console window.
	ReasonServiceOpensWindow = "the Windows login task opens a console window, and closing it stops the daemon (an older opskit wrote it); after 'opskit daemon install', run 'opskit daemon restart'"
	// ReasonServiceTaskForAnyUser is the StalenessReport reason for a Windows task
	// file whose logon trigger names no user (opskit 0.1.0). Only an administrator
	// could register it, so the registered task may be another one.
	ReasonServiceTaskForAnyUser = "the Windows task file names no user, so it may not be the task that is registered (opskit 0.1.0 wrote it, and only an administrator could register it); run 'opskit daemon install', then 'opskit daemon restart'"
)

// StalenessInput describes the current CLI binary, running daemon state,
// service manifest binary path, and optional dev-repo HEAD state.
type StalenessInput struct {
	CLIVersion         string
	CLICommit          string
	CLISHA256          string
	CLISHA256Func      func() string
	CLIExecutablePath  string
	ServiceInstalled   bool
	ServiceRunning     bool
	LockHeld           bool
	DaemonState        *DaemonState
	ManifestBinaryPath string
	RepoRoot           string
	FullHeadSHA        string
	TargetOS           string // defaults to runtime.GOOS when empty
	LookPath           func(string) (string, error)

	// ManifestOpensWindow is true when the installed service manifest is a Windows
	// login task that starts the daemon in a console window.
	ManifestOpensWindow bool
	// ManifestTaskForAnyUser is true when the Windows task file's logon trigger
	// names no user.
	ManifestTaskForAnyUser bool
}

// InspectStalenessOptions configures the single shared staleness inspection pipeline
// used across contextbundle, doctor, and daemon status.
type InspectStalenessOptions struct {
	DataDir             string
	ConfigDir           string
	HomeDir             string
	TargetOS            string
	ServiceOptions      *service.Options
	ServiceRunning      bool
	LockHeldOverride    *bool
	DaemonStateOverride *DaemonState
	CLIVersion          string
	CLICommit           string
	CLISHA256           string
	CLISHA256Func       func() string
	CLIExecutablePath   string
	ExecutableFunc      func() (string, error)
	RepoRoot            string
	FullHeadSHA         string
	LookPath            func(string) (string, error)
}

// InspectStaleness gathers local daemon lock/state, installed OS service manifest,
// CLI executable path, and optional dev-repo HEAD state, then evaluates StalenessReport.
func InspectStaleness(ctx context.Context, opts InspectStalenessOptions) StalenessReport {
	var lockHeld bool
	var stPtr *DaemonState
	if opts.LockHeldOverride != nil {
		lockHeld = *opts.LockHeldOverride
		stPtr = opts.DaemonStateOverride
	} else if dataDir := strings.TrimSpace(opts.DataDir); dataDir != "" {
		dPaths := StatePaths(dataDir)
		lockHeld = IsLockHeld(dPaths.Lock)
		if st, err := ReadDaemonState(dataDir); err == nil {
			stPtr = &st
		}
	}

	// The OS service is machine-wide, a data directory is not: a registered unit
	// counts for this data directory only when it names it (or names none, which
	// cannot be told apart from a default install). A unit serving another data
	// directory is another installation's daemon and must not make this one look
	// stopped, shadowed or running.
	svcOpts := service.Options{
		TargetOS: opts.TargetOS,
		HomeDir:  opts.HomeDir,
		Spec: service.ServiceSpec{
			HomeDir:   opts.HomeDir,
			ConfigDir: opts.ConfigDir,
			DataDir:   opts.DataDir,
		},
	}
	haveServiceOpts := opts.ServiceOptions != nil
	if haveServiceOpts {
		svcOpts = *opts.ServiceOptions
	}
	var manifestBinPath string
	var manifestOpensWindow, manifestTaskForAnyUser bool
	var serviceInstalled bool
	if haveServiceOpts || strings.TrimSpace(opts.HomeDir) != "" || strings.TrimSpace(opts.ConfigDir) != "" || strings.TrimSpace(opts.DataDir) != "" {
		if info, err := service.InspectManifest(svcOpts); err == nil && info.Installed {
			thisDir := strings.TrimSpace(opts.DataDir)
			if thisDir == "" {
				thisDir = strings.TrimSpace(svcOpts.Spec.DataDir)
			}
			osName := strings.TrimSpace(svcOpts.TargetOS)
			if osName == "" {
				osName = runtime.GOOS
			}
			if service.RelateDataDir(info.DataDir, thisDir, osName) != service.DataDirOther {
				serviceInstalled = true
				manifestBinPath = info.BinaryPath
				manifestOpensWindow = info.OpensConsoleWindow
				manifestTaskForAnyUser = info.TaskForAnyUser
			}
		}
	}

	cliBin := strings.TrimSpace(opts.CLIExecutablePath)
	if cliBin == "" {
		if opts.ExecutableFunc != nil {
			if exe, err := opts.ExecutableFunc(); err == nil {
				cliBin = strings.TrimSpace(exe)
			}
		} else if !testing.Testing() {
			if exe, err := os.Executable(); err == nil {
				cliBin = strings.TrimSpace(exe)
			}
		}
	}

	fullHeadSHA := strings.TrimSpace(opts.FullHeadSHA)
	if fullHeadSHA == "" && strings.TrimSpace(opts.RepoRoot) != "" {
		fullHeadSHA = ReadOpskitDevHeadSHA(ctx, opts.RepoRoot, opts.CLIVersion, opts.CLICommit)
	}

	targetOS := strings.TrimSpace(opts.TargetOS)
	if targetOS == "" && opts.ServiceOptions != nil {
		targetOS = strings.TrimSpace(opts.ServiceOptions.TargetOS)
	}

	return EvaluateStaleness(StalenessInput{
		CLIVersion:         opts.CLIVersion,
		CLICommit:          opts.CLICommit,
		CLISHA256:          opts.CLISHA256,
		CLISHA256Func:      opts.CLISHA256Func,
		CLIExecutablePath:  cliBin,
		ServiceInstalled:   serviceInstalled,
		ServiceRunning:     opts.ServiceRunning,
		LockHeld:           lockHeld,
		DaemonState:        stPtr,
		ManifestBinaryPath: manifestBinPath,
		RepoRoot:           opts.RepoRoot,
		FullHeadSHA:        fullHeadSHA,
		TargetOS:           targetOS,
		LookPath:           opts.LookPath,

		ManifestOpensWindow:    manifestOpensWindow,
		ManifestTaskForAnyUser: manifestTaskForAnyUser,
	})
}

// StalenessReport summarizes mechanical binary/daemon/repo staleness findings.
type StalenessReport struct {
	Stale              bool     `json:"stale"`
	DaemonStopped      bool     `json:"daemon_stopped,omitempty"`
	DaemonBinaryDrift  bool     `json:"daemon_binary_drift,omitempty"`
	PathShadowed       bool     `json:"path_shadowed,omitempty"`
	ServiceOpensWindow bool     `json:"service_opens_window,omitempty"`
	ServiceTaskStale   bool     `json:"service_task_stale,omitempty"`
	DevRepoBehind      bool     `json:"dev_repo_behind,omitempty"`
	ManifestBinaryPath string   `json:"manifest_binary_path,omitempty"`
	Reasons            []string `json:"reasons,omitempty"`
	Hint               string   `json:"hint,omitempty"`
}

// NonStoppedReasons returns all staleness reasons other than ReasonDaemonStopped.
func (r StalenessReport) NonStoppedReasons() []string {
	var out []string
	for _, reason := range r.Reasons {
		if reason != ReasonDaemonStopped {
			out = append(out, reason)
		}
	}
	return out
}

// EvaluateStaleness checks:
//   - (a0) installed OS daemon service stopped (!LockHeld && !ServiceRunning)
//   - (a) running daemon binary/commit mismatch vs current CLI (only when LockHeld && provenance recorded)
//   - (b) opskit on PATH or running CLI executable shadowing the installed service manifest BinaryPath
//   - (b2) installed Windows login task that starts the daemon in a console window
//   - (c) ops-kit dev-repo HEAD lag (only for a build made from source: commit/version are non-dev, the version is
//     not a release stamp (upgrade.IsReleaseBuild), and repo go.mod is ops-kit). A release build is never behind a
//     clone's HEAD in a way any command fixes, so it gets no reason and no hint for this.
func EvaluateStaleness(in StalenessInput) StalenessReport {
	rep := StalenessReport{
		ManifestBinaryPath: strings.TrimSpace(in.ManifestBinaryPath),
	}
	var hints []string

	// (a0) Installed OS service is stopped.
	if in.ServiceInstalled && !in.LockHeld && !in.ServiceRunning {
		rep.DaemonStopped = true
		rep.Reasons = append(rep.Reasons, ReasonDaemonStopped)
		hints = append(hints, "opskit daemon restart")
	}

	// (a) Running daemon vs current CLI binary.
	if in.LockHeld && in.DaemonState != nil {
		dSHA := strings.TrimSpace(in.DaemonState.BinarySHA256)
		dCommit := strings.TrimSpace(in.DaemonState.Commit)
		cSHA := strings.TrimSpace(in.CLISHA256)
		if dSHA != "" && cSHA == "" && in.CLISHA256Func != nil {
			cSHA = strings.TrimSpace(in.CLISHA256Func())
		}
		cCommit := strings.TrimSpace(in.CLICommit)

		if dSHA != "" && cSHA != "" {
			if !strings.EqualFold(dSHA, cSHA) {
				rep.DaemonBinaryDrift = true
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("running daemon binary (%s) differs from current opskit CLI (%s)", shortDigest(dSHA), shortDigest(cSHA)))
				hints = append(hints, "opskit daemon restart")
			}
		} else if dCommit != "" && dCommit != "none" && cCommit != "" && cCommit != "none" {
			if !strings.EqualFold(dCommit, cCommit) {
				rep.DaemonBinaryDrift = true
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("running daemon commit %s differs from current opskit CLI commit %s", dCommit, cCommit))
				hints = append(hints, "opskit daemon restart")
			}
		}
	}

	// (b) PATH binary or running CLI executable vs service manifest BinaryPath.
	manifestBin := strings.TrimSpace(in.ManifestBinaryPath)
	if manifestBin != "" {
		if in.LookPath != nil {
			if pathBin, err := in.LookPath("opskit"); err == nil && strings.TrimSpace(pathBin) != "" {
				if !sameExecutablePath(pathBin, manifestBin, in.TargetOS) {
					rep.PathShadowed = true
					rep.Reasons = append(rep.Reasons, fmt.Sprintf("opskit on PATH (%s) differs from daemon service binary (%s)", pathBin, manifestBin))
					hints = append(hints, "opskit daemon install")
				}
			}
		}
		if cliBin := strings.TrimSpace(in.CLIExecutablePath); !rep.PathShadowed && cliBin != "" {
			if !sameExecutablePath(cliBin, manifestBin, in.TargetOS) {
				rep.PathShadowed = true
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("running opskit CLI (%s) differs from daemon service binary (%s)", cliBin, manifestBin))
				hints = append(hints, "opskit daemon install")
			}
		}
	}

	// (b2) A login task from an older opskit opens a console window; closing it
	// stops the daemon. Installing again writes the headless task.
	if in.ServiceInstalled && in.ManifestOpensWindow {
		rep.ServiceOpensWindow = true
		rep.Reasons = append(rep.Reasons, ReasonServiceOpensWindow)
		hints = append(hints, "opskit daemon install")
	} else if in.ServiceInstalled && in.ManifestTaskForAnyUser {
		// One fix for both, so one reason: a windowed task also names no user.
		rep.ServiceTaskStale = true
		rep.Reasons = append(rep.Reasons, ReasonServiceTaskForAnyUser)
		hints = append(hints, "opskit daemon install")
	}

	// (c) Dev-repo HEAD lag inside github.com/hive-controls/ops-kit.
	cliCommit := strings.TrimSpace(in.CLICommit)
	cliVersion := strings.TrimSpace(in.CLIVersion)
	fullHead := strings.TrimSpace(in.FullHeadSHA)
	if cliCommit != "" && cliCommit != "none" && cliVersion != "" && cliVersion != "dev" && !upgrade.IsReleaseBuild(cliVersion) && strings.TrimSpace(in.RepoRoot) != "" && fullHead != "" {
		if IsOpskitRepoRoot(in.RepoRoot) {
			if len(cliCommit) > len(fullHead) || !strings.HasPrefix(strings.ToLower(fullHead), strings.ToLower(cliCommit)) {
				rep.DevRepoBehind = true
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("installed opskit CLI (%s) lags ops-kit HEAD (%s)", cliCommit, shortDigest(fullHead)))
				hints = append(hints, "make install")
			}
		}
	}

	rep.Stale = rep.DaemonStopped || rep.DaemonBinaryDrift || rep.PathShadowed || rep.ServiceOpensWindow || rep.ServiceTaskStale || rep.DevRepoBehind
	if len(hints) > 0 {
		rep.Hint = "run '" + strings.Join(dedupeStrings(hints), "' or '") + "'"
	}
	return rep
}

// IsOpskitRepoRoot reports whether repoRoot/go.mod declares module github.com/hive-controls/ops-kit.
func IsOpskitRepoRoot(repoRoot string) bool {
	if strings.TrimSpace(repoRoot) == "" {
		return false
	}
	f, err := os.Open(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			return fields[1] == opskitModulePath
		}
	}
	return false
}

// CurrentBinarySHA256 computes the SHA-256 hex digest of the running executable.
func CurrentBinarySHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	sum, err := ComputeFileSHA256(exe)
	if err != nil {
		return ""
	}
	return sum
}

// ReadOpskitDevHeadSHA returns git HEAD full SHA for repoRoot ONLY when running a build made from source
// (not dev/none, not a release stamp) inside a repository whose go.mod declares github.com/hive-controls/ops-kit.
func ReadOpskitDevHeadSHA(ctx context.Context, repoRoot, cliVersion, cliCommit string) string {
	ver := strings.TrimSpace(cliVersion)
	commit := strings.TrimSpace(cliCommit)
	if ver == "" || ver == "dev" || upgrade.IsReleaseBuild(ver) || commit == "" || commit == "none" || strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	if !IsOpskitRepoRoot(repoRoot) {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(subCtx, "git", "-C", repoRoot, "rev-parse", "HEAD")
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func sameExecutablePath(a, b, targetOS string) bool {
	if infoA, errA := os.Stat(a); errA == nil {
		if infoB, errB := os.Stat(b); errB == nil {
			if os.SameFile(infoA, infoB) {
				return true
			}
		}
	}
	osName := strings.TrimSpace(targetOS)
	if osName == "" {
		osName = runtime.GOOS
	}
	ra := normalizeExePath(a, osName)
	rb := normalizeExePath(b, osName)
	if strings.EqualFold(osName, "windows") {
		return strings.EqualFold(ra, rb)
	}
	return ra == rb
}

func normalizeExePath(p, osName string) string {
	trimmed := strings.TrimSpace(p)
	if strings.EqualFold(osName, "windows") {
		slash := strings.ReplaceAll(trimmed, `\`, `/`)
		return path.Clean(slash)
	}
	clean := filepath.Clean(trimmed)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	return clean
}

func shortDigest(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
