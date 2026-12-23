package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const defaultSelfHealCooldown = 5 * time.Minute

type selfHealState struct {
	LastAttemptAt string `json:"last_attempt_at"`
	Reason        string `json:"reason"`
	BinaryPath    string `json:"binary_path,omitempty"`
}

// SelfHealOptions configures always-on, rate-limited background daemon restart on SessionStart.
type SelfHealOptions struct {
	DataDir        string
	ConfigDir      string
	HomeDir        string
	TargetOS       string
	Staleness      *StalenessReport
	BinaryPath     string
	Cooldown       time.Duration
	Now            func() time.Time
	ExecutableFunc func() (string, error)
	StartFunc      func(bin string, args []string) error
}

// SelfHealResult describes whether a background daemon restart was triggered or skipped.
type SelfHealResult struct {
	Triggered       bool   `json:"triggered"`
	Reason          string `json:"reason,omitempty"`
	SkippedCooldown bool   `json:"skipped_cooldown,omitempty"`
	Error           string `json:"error,omitempty"`
}

// MaybeSelfHeal triggers a detached, rate-limited `opskit daemon restart --if-installed`
// whenever an installed OS daemon service is stopped or running a stale binary compared
// to the already-installed CLI on disk. It never triggers when PathShadowed is set or
// when the resolved CLI binary differs from ManifestBinaryPath (requiring `opskit daemon install`
// rather than a restart), and it never downloads or upgrades releases.
func MaybeSelfHeal(opts SelfHealOptions) SelfHealResult {
	if opts.Staleness == nil || opts.Staleness.PathShadowed {
		return SelfHealResult{}
	}
	var reason string
	switch {
	case opts.Staleness.DaemonStopped:
		reason = "stopped"
	case opts.Staleness.DaemonBinaryDrift:
		reason = "binary_drift"
	default:
		return SelfHealResult{}
	}

	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		return SelfHealResult{}
	}

	bin, err := resolveSelfHealBinary(opts)
	if err != nil {
		return SelfHealResult{
			Reason: reason,
			Error:  err.Error(),
		}
	}

	if manifestBin := strings.TrimSpace(opts.Staleness.ManifestBinaryPath); manifestBin != "" {
		targetOS := strings.TrimSpace(opts.TargetOS)
		if targetOS == "" {
			targetOS = runtime.GOOS
		}
		if !sameExecutablePath(bin, manifestBin, targetOS) {
			return SelfHealResult{}
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	cooldown := opts.Cooldown
	if cooldown <= 0 {
		cooldown = defaultSelfHealCooldown
	}

	if info, lerr := os.Lstat(dataDir); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return SelfHealResult{Reason: reason, Error: fmt.Sprintf("refusing symlink daemon data dir: %s", dataDir)}
		}
		if !info.IsDir() {
			return SelfHealResult{Reason: reason, Error: fmt.Sprintf("daemon data path is not a directory: %s", dataDir)}
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return SelfHealResult{Reason: reason, Error: fmt.Sprintf("stat daemon data dir: %v", lerr)}
	} else if mkErr := os.MkdirAll(dataDir, 0o700); mkErr != nil {
		return SelfHealResult{Reason: reason, Error: fmt.Sprintf("create daemon data dir: %v", mkErr)}
	}

	dPaths := StatePaths(dataDir)
	for _, p := range []struct {
		label string
		path  string
	}{
		{"lock", dPaths.SelfHealLock},
		{"state", dPaths.SelfHealState},
		{"log", dPaths.SelfHealLog},
	} {
		if err := paths.RejectSymlinks(dataDir, p.path); err != nil {
			return SelfHealResult{Reason: reason, Error: fmt.Sprintf("refusing symlink self-heal %s: %v", p.label, err)}
		}
	}

	// Hold exclusive cross-process lock across cooldown check, spawn, and cooldown persistence
	// so concurrent SessionStart hooks never double-spawn and failed starts do not burn cooldown.
	// Nothing probes this lock, so a held one is another hook: skip at once rather than wait.
	lock, err := acquireLock(dPaths.SelfHealLock, 0, wallClock)
	if err != nil {
		if errors.Is(err, ErrDaemonAlreadyRunning) {
			return SelfHealResult{Reason: reason, SkippedCooldown: true}
		}
		return SelfHealResult{Reason: reason, Error: fmt.Sprintf("acquire self-heal lock: %v", err)}
	}
	defer func() { _ = lock.Release() }()

	if err := paths.RejectSymlinks(dataDir, dPaths.SelfHealState); err != nil {
		return SelfHealResult{Reason: reason, Error: fmt.Sprintf("refusing symlink self-heal state: %v", err)}
	}
	inCooldown, err := checkSelfHealCooldown(dPaths.SelfHealState, now, cooldown)
	if err != nil {
		return SelfHealResult{Reason: reason, Error: err.Error()}
	}
	if inCooldown {
		return SelfHealResult{Reason: reason, SkippedCooldown: true}
	}

	startFn := opts.StartFunc
	if startFn == nil {
		if testing.Testing() {
			return SelfHealResult{Reason: reason, Error: "refusing implicit detached self-heal during go test"}
		}
		startFn = func(b string, a []string) error {
			return startDetachedCommand(b, a, detachedCommandEnv(opts, os.Environ()), dPaths.SelfHealLog, dataDir)
		}
	}

	args := []string{"daemon", "restart", "--if-installed"}
	if err := startFn(bin, args); err != nil {
		return SelfHealResult{Reason: reason, Error: err.Error()}
	}

	stBytes, err := json.Marshal(selfHealState{
		LastAttemptAt: now.Format(time.RFC3339),
		Reason:        reason,
		BinaryPath:    bin,
	})
	if err != nil {
		return SelfHealResult{Triggered: true, Reason: reason, Error: fmt.Sprintf("marshal self-heal state: %v", err)}
	}
	stBytes = append(stBytes, '\n')
	if err := atomicfile.WriteAtomic(dPaths.SelfHealState, stBytes, 0o600, atomicfile.WriteOptions{}); err != nil {
		return SelfHealResult{Triggered: true, Reason: reason, Error: fmt.Sprintf("persist self-heal cooldown state: %v", err)}
	}
	return SelfHealResult{
		Triggered: true,
		Reason:    reason,
	}
}

func resolveSelfHealBinary(opts SelfHealOptions) (string, error) {
	if bin := strings.TrimSpace(opts.BinaryPath); bin != "" {
		return bin, nil
	}
	exeFn := opts.ExecutableFunc
	if exeFn == nil {
		exeFn = os.Executable
	}
	resolved, err := exeFn()
	if err != nil || strings.TrimSpace(resolved) == "" {
		return "", fmt.Errorf("resolve opskit binary: %v", err)
	}
	return strings.TrimSpace(resolved), nil
}

func checkSelfHealCooldown(statePath string, now time.Time, cooldown time.Duration) (bool, error) {
	info, err := os.Lstat(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat self-heal state: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing symlink self-heal state: %s", statePath)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("self-heal state is not a regular file: %s", statePath)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return false, fmt.Errorf("read self-heal state: %w", err)
	}
	var st selfHealState
	if err := json.Unmarshal(raw, &st); err != nil {
		// Corrupted state file can be safely rewritten by this attempt.
		return false, nil
	}
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(st.LastAttemptAt))
	if err != nil {
		return false, nil
	}
	elapsed := now.Sub(last)
	return elapsed >= 0 && elapsed < cooldown, nil
}

func detachedCommandEnv(opts SelfHealOptions, baseEnv []string) []string {
	targetOS := strings.TrimSpace(opts.TargetOS)
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	isWin := strings.EqualFold(targetOS, "windows")
	env := envclean.SanitizeForOS(targetOS, baseEnv, nil)

	setEnv := func(k, v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		filtered := make([]string, 0, len(env)+1)
		for _, kv := range env {
			ek, _, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			if (isWin && strings.EqualFold(ek, k)) || (!isWin && ek == k) {
				continue
			}
			filtered = append(filtered, kv)
		}
		filtered = append(filtered, k+"="+v)
		env = filtered
	}

	setEnv("OPSKIT_DATA_DIR", opts.DataDir)
	setEnv("OPSKIT_CONFIG_DIR", opts.ConfigDir)
	setEnv("HOME", opts.HomeDir)
	if isWin {
		setEnv("USERPROFILE", opts.HomeDir)
	}
	return env
}

func startDetachedCommand(bin string, args, env []string, logPath, dataDir string) error {
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	cmd.Stdin = nil

	var logFile *os.File
	if strings.TrimSpace(logPath) != "" && paths.RejectSymlinks(dataDir, logPath) == nil {
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			logFile = f
			cmd.Stdout = f
			cmd.Stderr = f
		}
	}
	configureDetachedProcess(cmd)
	startErr := cmd.Start()
	if logFile != nil {
		_ = logFile.Close()
	}
	if startErr != nil {
		return startErr
	}
	_ = cmd.Process.Release()
	return nil
}
