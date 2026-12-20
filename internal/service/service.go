// Package service renders cross-OS daemon service manifests and manages OS-native
// service installation, uninstallation, and status probing for macOS launchd,
// Linux systemd --user, and Windows Task Scheduler.
package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
)

const (
	// LaunchdLabel is the macOS LaunchAgent job label.
	LaunchdLabel = "com.hive-controls.opskit-daemon"
	// SystemdUnitName is the Linux systemd --user unit filename.
	SystemdUnitName = "opskit-daemon.service"
	// WindowsTaskName is the Windows Task Scheduler task name.
	WindowsTaskName = "opskit-daemon"

	// DefaultPollSeconds is used when ServiceSpec.PollSeconds is unset or <= 0.
	DefaultPollSeconds = 15

	plistDoctype  = "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
	taskXMLNS     = "http://schemas.microsoft.com/windows/2004/02/mit/task"
	taskXMLHeader = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"

	// windowsConsoleHost starts the daemon on Windows. Started with --headless,
	// the system console host gives the daemon a console that has no window, so
	// there is nothing for the user to close by accident. The login task names
	// it, not opskit.exe: a console program started directly by Task Scheduler
	// gets a visible console window, and closing that window stops it.
	windowsConsoleHost = `%SystemRoot%\System32\conhost.exe`
)

// ErrServiceNotInstalled indicates the daemon service manifest or scheduled task is not installed.
var ErrServiceNotInstalled = errors.New("daemon service is not installed")

// ExecFunc executes an external service-control command and returns its combined output.
type ExecFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// ServiceSpec holds the inputs used to render an OS service manifest.
type ServiceSpec struct {
	BinaryPath  string
	DataDir     string
	ConfigDir   string
	HomeDir     string
	PollSeconds int
	EnvFile     string // optional, e.g. %h/.config/ops-kit/daemon.env or absolute path

	// WindowsUserID is the SID of the account whose logon starts the Windows task
	// and that the task runs as. Install fills it with the current user's SID. A
	// logon trigger that names no user fires at the logon of any user, and only
	// an administrator may register that.
	WindowsUserID string
}

// Options configures Manager Install, Uninstall, Restart, and Status operations.
type Options struct {
	TargetOS     string // optional ("darwin", "linux", "windows"); defaults to runtime.GOOS
	Spec         ServiceSpec
	DryRun       bool
	Backup       bool
	Exec         ExecFunc
	UID          int           // optional macOS launchd gui/<uid> override (> 0)
	HomeDir      string        // optional home directory override
	ManifestDir  string        // optional manifest directory override (primarily for tests)
	PollInterval time.Duration // optional restart stop-poll interval (defaults to 100ms)
	Now          func() time.Time
	// DaemonLockHeld optionally reports whether a daemon holds the lock of the data
	// directory the service serves. Restart on Windows uses it to wait, after the
	// task is stopped, until the stopped daemon has released the lock; the next
	// instance exits at once when it starts while the lock is still held. Nil skips
	// the wait.
	DaemonLockHeld func() bool
}

// CommandRecord records an invoked service-control command and its redacted output.
type CommandRecord struct {
	Name   string   `json:"name"`
	Args   []string `json:"args,omitempty"`
	Output string   `json:"output,omitempty"`
}

// LegacyRelayInfo describes detected v6 rooms-relay.sh artifacts that could
// double-poll relay/claim alongside opskit daemon.
type LegacyRelayInfo struct {
	Detected        bool     `json:"detected"`
	LockFile        string   `json:"lock_file,omitempty"`
	LaunchAgentPath string   `json:"launch_agent_path,omitempty"`
	SystemdUnitPath string   `json:"systemd_unit_path,omitempty"`
	FoundPaths      []string `json:"found_paths,omitempty"`
	Warning         string   `json:"warning,omitempty"`
}

// ActionReport summarizes the outcome of Install or Uninstall (including DryRun).
type ActionReport struct {
	TargetOS           string          `json:"target_os"`
	Action             string          `json:"action"`
	ManifestPath       string          `json:"manifest_path"`
	ManifestContent    string          `json:"manifest_content,omitempty"`
	Changed            bool            `json:"changed"`
	DryRun             bool            `json:"dry_run"`
	Commands           []CommandRecord `json:"commands,omitempty"`
	LegacyRelay        LegacyRelayInfo `json:"legacy_relay"`
	LegacyRelayWarning string          `json:"legacy_relay_warning,omitempty"`
}

// StatusReport describes the current OS service registration and runtime status.
type StatusReport struct {
	TargetOS           string          `json:"target_os"`
	ServiceName        string          `json:"service_name"`
	ManifestPath       string          `json:"manifest_path"`
	ManifestInstalled  bool            `json:"manifest_installed"`
	Loaded             bool            `json:"loaded"`
	Running            bool            `json:"running"`
	PID                int             `json:"pid,omitempty"`
	Detail             string          `json:"detail,omitempty"`
	LegacyRelay        LegacyRelayInfo `json:"legacy_relay"`
	LegacyRelayWarning string          `json:"legacy_relay_warning,omitempty"`
	// ManifestDataDir is the data directory the registered unit names (its
	// OPSKIT_DATA_DIR environment entry, else its working directory); empty when
	// no unit is registered or the unit names none.
	ManifestDataDir string `json:"manifest_data_dir,omitempty"`
	// DataDirRelation says whether the registered unit serves the data directory
	// the caller asked about (Options.Spec.DataDir, else the resolved default).
	// The OS service is machine-wide; a data directory is not, so a running unit
	// is evidence about a data directory only when the relation is DataDirThis.
	DataDirRelation DataDirRelation `json:"data_dir_relation"`
}

// Manager installs, uninstalls, restarts, and probes the opskit daemon OS service.
type Manager interface {
	TargetOS() string
	ManifestPath(opts Options) (string, error)
	Install(ctx context.Context, opts Options) (ActionReport, error)
	Uninstall(ctx context.Context, opts Options) (ActionReport, error)
	Restart(ctx context.Context, opts Options) (ActionReport, error)
	Status(ctx context.Context, opts Options) (StatusReport, error)
}

// DefaultManager returns the Manager for the current runtime OS.
func DefaultManager() Manager {
	return platformManager()
}

// NewManagerForOS returns a Manager for the specified OS ("darwin", "linux", "windows").
func NewManagerForOS(targetOS string) (Manager, error) {
	switch strings.ToLower(strings.TrimSpace(targetOS)) {
	case "darwin":
		return &launchdManager{defaultUID: platformUID()}, nil
	case "linux":
		return &systemdManager{}, nil
	case "windows":
		return &taskSchedulerManager{}, nil
	default:
		return nil, fmt.Errorf("service: unsupported target OS %q", targetOS)
	}
}

// Install installs the daemon service for the resolved target OS.
func Install(ctx context.Context, opts Options) (ActionReport, error) {
	mgr, err := resolveManager(opts.TargetOS)
	if err != nil {
		return ActionReport{}, err
	}
	return mgr.Install(ctx, opts)
}

// Uninstall removes the daemon service for the resolved target OS.
func Uninstall(ctx context.Context, opts Options) (ActionReport, error) {
	mgr, err := resolveManager(opts.TargetOS)
	if err != nil {
		return ActionReport{}, err
	}
	return mgr.Uninstall(ctx, opts)
}

// Status probes the daemon service status for the resolved target OS and relates
// the registered unit to Options.Spec.DataDir (or the resolved default data
// directory when that is empty).
func Status(ctx context.Context, opts Options) (StatusReport, error) {
	mgr, err := resolveManager(opts.TargetOS)
	if err != nil {
		return StatusReport{}, err
	}
	rep, err := mgr.Status(ctx, opts)
	if err != nil {
		return rep, err
	}
	rep.DataDirRelation = DataDirNone
	if !rep.ManifestInstalled {
		// The OS knows a unit this installation has no manifest for. On Windows the
		// manifest is written into the data directory it serves, so a task with no
		// manifest in this one was installed from another data directory. On macOS
		// and Linux the manifest lives in the home directory: a unit with none was
		// installed from another home directory or user, and which data directory it
		// serves is not known.
		if rep.Loaded || rep.Running {
			rep.DataDirRelation = DataDirUnknown
			if mgr.TargetOS() == "windows" && strings.TrimSpace(opts.ManifestDir) == "" {
				rep.DataDirRelation = DataDirOther
			}
		}
		return rep, nil
	}
	info, ierr := InspectManifest(opts)
	if ierr != nil || !info.Installed {
		rep.DataDirRelation = DataDirUnknown
		return rep, nil
	}
	rep.ManifestDataDir = info.DataDir
	spec, _, rerr := resolveHomeAndDirs(mgr.TargetOS(), opts)
	if rerr != nil {
		rep.DataDirRelation = DataDirUnknown
		return rep, nil
	}
	rep.DataDirRelation = RelateDataDir(info.DataDir, spec.DataDir, mgr.TargetOS())
	return rep, nil
}

// Restart restarts the installed daemon service for the resolved target OS. A nil
// error means the OS accepted the restart, not that the new daemon is serving;
// the caller confirms that (see daemon.AwaitStart).
func Restart(ctx context.Context, opts Options) (ActionReport, error) {
	mgr, err := resolveManager(opts.TargetOS)
	if err != nil {
		return ActionReport{}, err
	}
	return mgr.Restart(ctx, opts)
}

// ManifestInfo is what an installed service manifest says about itself.
type ManifestInfo struct {
	Path       string
	BinaryPath string
	// DataDir is the data directory the unit names, or "" when it names none.
	DataDir string
	// ConfigDir is the config directory the unit names, or "" when it names none
	// (the daemon then uses the default one).
	ConfigDir string
	Installed bool
	// OpensConsoleWindow is true for a Windows login task that starts opskit.exe
	// directly, as opskit did before it used the headless console host: that task
	// opens a console window, and closing the window stops the daemon.
	OpensConsoleWindow bool
	// TaskForAnyUser is true for a Windows task file whose logon trigger names no
	// user, as opskit 0.1.0 wrote them. Only an administrator could register
	// it, so for anyone else the file may describe a task that was never
	// registered.
	TaskForAnyUser bool
}

// InspectManifest reads the installed service manifest directly from disk (with
// zero subprocess forks) and extracts its binary path and the data directory it
// serves.
func InspectManifest(opts Options) (ManifestInfo, error) {
	mgr, err := resolveManager(opts.TargetOS)
	if err != nil {
		return ManifestInfo{}, err
	}
	manifestPath, err := mgr.ManifestPath(opts)
	if err != nil {
		return ManifestInfo{}, err
	}
	info := ManifestInfo{Path: manifestPath}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return info, nil
		}
		return info, err
	}
	info.Installed = true
	switch mgr.TargetOS() {
	case "darwin":
		var perr error
		info.BinaryPath, perr = parseLaunchdBinaryPath(raw)
		if perr == nil {
			info.DataDir, info.ConfigDir, perr = parseLaunchdDirs(raw)
		}
		return info, perr
	case "linux":
		info.BinaryPath, _ = parseSystemdBinaryPath(raw)
		info.DataDir, info.ConfigDir = parseSystemdDirs(raw)
		return info, nil
	case "windows":
		var doc taskDocument
		if err := xml.Unmarshal(decodeTaskSchedulerXMLBytes(raw), &doc); err != nil {
			return info, fmt.Errorf("parse task scheduler xml: %w", err)
		}
		action := parseTaskExec(doc.Actions.Exec)
		info.BinaryPath = action.Binary
		info.OpensConsoleWindow = !action.Headless
		info.TaskForAnyUser = strings.TrimSpace(doc.Triggers.LogonTrigger.UserID) == ""
		// Only the --data-dir argument decides which data directory the daemon
		// serves; a task without it serves the default one of the user it runs as,
		// which cannot be told from here, so it names none.
		info.DataDir, info.ConfigDir = action.DataDir, action.ConfigDir
		return info, nil
	default:
		return info, fmt.Errorf("service: unsupported target OS %q", mgr.TargetOS())
	}
}

// InspectManifestBinaryPath projects InspectManifest onto the binary path.
func InspectManifestBinaryPath(opts Options) (manifestPath string, binaryPath string, installed bool, err error) {
	info, err := InspectManifest(opts)
	return info.Path, info.BinaryPath, info.Installed, err
}

// DataDirRelation says how a registered OS service relates to one data directory.
type DataDirRelation string

const (
	// DataDirNone: no unit is registered.
	DataDirNone DataDirRelation = "not-registered"
	// DataDirThis: the unit names exactly this data directory.
	DataDirThis DataDirRelation = "this-data-dir"
	// DataDirOther: the unit names a different data directory, so it is another
	// installation's daemon and says nothing about this one.
	DataDirOther DataDirRelation = "other-data-dir"
	// DataDirUnknown: the unit names no data directory, could not be read, or the
	// OS has a unit that no manifest of this installation describes.
	DataDirUnknown DataDirRelation = "unknown-data-dir"
)

// RelateDataDir decides whether a unit that names manifestDataDir serves
// dataDir. It is lexical (no filesystem access, so it is the same on every host)
// and follows the target OS's path rules: Windows paths compare case-insensitively
// and accept either separator.
func RelateDataDir(manifestDataDir, dataDir, targetOS string) DataDirRelation {
	if strings.TrimSpace(manifestDataDir) == "" || strings.TrimSpace(dataDir) == "" {
		return DataDirUnknown
	}
	if normalizeDirForCompare(manifestDataDir, targetOS) == normalizeDirForCompare(dataDir, targetOS) {
		return DataDirThis
	}
	return DataDirOther
}

func normalizeDirForCompare(p, targetOS string) string {
	p = strings.TrimSpace(p)
	if strings.EqualFold(targetOS, "windows") {
		return strings.ToLower(path.Clean(strings.ReplaceAll(p, `\`, "/")))
	}
	return path.Clean(p)
}

func parseLaunchdBinaryPath(raw []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	expectProgramArgsArray := false
	inProgramArgsArray := false
	arrayDepth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", fmt.Errorf("parse launchd plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var keyName string
				if err := dec.DecodeElement(&keyName, &t); err != nil {
					return "", fmt.Errorf("parse launchd plist key: %w", err)
				}
				expectProgramArgsArray = (strings.TrimSpace(keyName) == "ProgramArguments")
			case "array":
				if expectProgramArgsArray && !inProgramArgsArray {
					inProgramArgsArray = true
					arrayDepth = 1
					expectProgramArgsArray = false
				} else if inProgramArgsArray {
					arrayDepth++
				}
			case "string":
				if inProgramArgsArray && arrayDepth == 1 {
					var val string
					if err := dec.DecodeElement(&val, &t); err != nil {
						return "", fmt.Errorf("parse launchd ProgramArguments[0]: %w", err)
					}
					return strings.TrimSpace(val), nil
				}
			default:
				expectProgramArgsArray = false
			}
		case xml.EndElement:
			if inProgramArgsArray && t.Name.Local == "array" {
				arrayDepth--
				if arrayDepth <= 0 {
					return "", nil
				}
			}
		}
	}
	return "", nil
}

// parseLaunchdDirs returns the unit's OPSKIT_DATA_DIR environment entry (else its
// WorkingDirectory) and its OPSKIT_CONFIG_DIR entry. Keys are unique across the
// plist, so a flat key -> string map is enough.
func parseLaunchdDirs(raw []byte) (dataDir, configDir string, err error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	vals := map[string]string{}
	lastKey := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", "", fmt.Errorf("parse launchd plist: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "key":
			var k string
			if err := dec.DecodeElement(&k, &start); err != nil {
				return "", "", fmt.Errorf("parse launchd plist key: %w", err)
			}
			lastKey = strings.TrimSpace(k)
		case "string":
			var v string
			if err := dec.DecodeElement(&v, &start); err != nil {
				return "", "", fmt.Errorf("parse launchd plist value: %w", err)
			}
			if lastKey != "" {
				vals[lastKey] = strings.TrimSpace(v)
			}
			lastKey = ""
		default:
			lastKey = ""
		}
	}
	dataDir = vals["OPSKIT_DATA_DIR"]
	if dataDir == "" {
		dataDir = vals["WorkingDirectory"]
	}
	return dataDir, vals["OPSKIT_CONFIG_DIR"], nil
}

// parseSystemdDirs returns the unit's OPSKIT_DATA_DIR environment entry, else its
// WorkingDirectory ("" when it has neither), and its OPSKIT_CONFIG_DIR entry.
func parseSystemdDirs(raw []byte) (dataDir, configDir string) {
	var envDir, workDir string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "WorkingDirectory="):
			workDir = unquoteSystemd(strings.TrimPrefix(trimmed, "WorkingDirectory="))
		case strings.HasPrefix(trimmed, "Environment="):
			kv := unquoteSystemd(strings.TrimPrefix(trimmed, "Environment="))
			if v, ok := strings.CutPrefix(kv, "OPSKIT_DATA_DIR="); ok {
				envDir = strings.TrimSpace(v)
			}
			if v, ok := strings.CutPrefix(kv, "OPSKIT_CONFIG_DIR="); ok {
				configDir = strings.TrimSpace(v)
			}
		}
	}
	if envDir != "" {
		return envDir, configDir
	}
	return workDir, configDir
}

// unquoteSystemd undoes quoteSystemdDouble when s is double-quoted and returns s otherwise.
func unquoteSystemd(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' {
		return s
	}
	var b strings.Builder
	escaped := false
	for i := 1; i < len(s); i++ {
		ch := s[i]
		switch {
		case escaped:
			b.WriteByte(ch)
			escaped = false
		case ch == '\\':
			escaped = true
		case ch == '"':
			return b.String()
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func parseSystemdBinaryPath(raw []byte) (string, error) {
	var bin string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "ExecStart=") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "ExecStart="))
		if rest == "" {
			// Systemd treats empty ExecStart= as clearing prior ExecStart definitions.
			bin = ""
			continue
		}
		if rest[0] == '"' {
			var b strings.Builder
			escaped := false
			for i := 1; i < len(rest); i++ {
				ch := rest[i]
				if escaped {
					b.WriteByte(ch)
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					break
				}
				b.WriteByte(ch)
			}
			bin = strings.TrimSpace(b.String())
			continue
		}
		if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
			bin = rest[:idx]
		} else {
			bin = rest
		}
	}
	return bin, nil
}

// taskAction is what a login task's action says about the daemon it starts.
type taskAction struct {
	Binary   string
	Headless bool // started through the headless console host
	DataDir  string
	// ConfigDir is "" when the task names none.
	ConfigDir string
}

// parseTaskExec reads a login task's action. A task written before opskit used
// the console host names the binary as its command; one written before opskit
// passed the folders names no --data-dir or --config-dir.
func parseTaskExec(e taskExec) taskAction {
	command := strings.TrimSpace(e.Command)
	args := splitWindowsArgs(e.Arguments)
	out := taskAction{Binary: command}
	if strings.EqualFold(path.Base(strings.ReplaceAll(command, `\`, "/")), "conhost.exe") {
		if len(args) < 2 || args[0] != "--headless" || args[1] == "" {
			return out
		}
		out.Binary, out.Headless, args = args[1], true, args[2:]
	}
	for i := 0; i < len(args); i++ {
		name, value, hasValue := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		if !strings.HasPrefix(args[i], "-") || (name != "data-dir" && name != "config-dir") {
			continue
		}
		if !hasValue && i+1 < len(args) {
			i++
			value = args[i]
		}
		if name == "data-dir" {
			out.DataDir = value
		} else {
			out.ConfigDir = value
		}
	}
	return out
}

// quoteWindowsArg quotes s (which holds no double quote) so that a Windows
// program reads it back as one argument: backslashes before the closing quote
// are doubled, all others are literal.
func quoteWindowsArg(s string) string {
	trailing := len(s) - len(strings.TrimRight(s, `\`))
	return `"` + s + strings.Repeat(`\`, trailing) + `"`
}

// splitWindowsArgs splits a command line the way Windows programs (and Go's
// os.Args) do: spaces separate arguments outside quotes, quotes group, and 2n
// backslashes before a quote are n backslashes, 2n+1 are n and a literal quote.
func splitWindowsArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuotes, inArg := false, false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\':
			n := 1
			for i+n < len(line) && line[i+n] == '\\' {
				n++
			}
			if i+n < len(line) && line[i+n] == '"' {
				cur.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					cur.WriteByte('"')
					i += n
				} else {
					i += n - 1
				}
			} else {
				cur.WriteString(strings.Repeat(`\`, n))
				i += n - 1
			}
			inArg = true
		case c == '"':
			inQuotes, inArg = !inQuotes, true
		case (c == ' ' || c == '\t') && !inQuotes:
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteByte(c)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}

func resolveManager(targetOS string) (Manager, error) {
	if strings.TrimSpace(targetOS) == "" {
		return DefaultManager(), nil
	}
	return NewManagerForOS(targetOS)
}

// ResolveStableBinary selects a stable binary path for OS service registration.
// Preference order: explicit --bin > exec.LookPath("opskit") > os.Executable().
func ResolveStableBinary(explicit string) (string, error) {
	return resolveStableBinary(explicit, exec.LookPath, os.Executable, os.Stat)
}

func resolveStableBinary(
	explicit string,
	lookPath func(string) (string, error),
	executable func() (string, error),
	statFn func(string) (os.FileInfo, error),
) (string, error) {
	if trim := strings.TrimSpace(explicit); trim != "" {
		return validateBinaryPath(trim, statFn)
	}
	if lookPath != nil {
		if found, err := lookPath("opskit"); err == nil && strings.TrimSpace(found) != "" {
			if resolved, err := validateBinaryPath(found, statFn); err == nil {
				return resolved, nil
			}
		}
	}
	if executable != nil {
		exe, err := executable()
		if err != nil {
			return "", fmt.Errorf("service: resolve executable: %w", err)
		}
		return validateBinaryPath(exe, statFn)
	}
	return "", errors.New("service: unable to resolve binary path")
}

func validateBinaryPath(candidate string, statFn func(string) (os.FileInfo, error)) (string, error) {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return "", errors.New("service: binary path is empty")
	}
	if err := validateNoControlChars("BinaryPath", trimmed); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("service: resolve binary path %q: %w", trimmed, err)
	}
	info, err := statFn(abs)
	if err != nil {
		return "", fmt.Errorf("service: binary path %q unavailable: %w", abs, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("service: binary path %q is a directory", abs)
	}
	return abs, nil
}

// DetectLegacyRelay inspects homeDir for v6 rooms-relay.sh state/service files
// and returns an actionable warning if any are present.
func DetectLegacyRelay(homeDir string) LegacyRelayInfo {
	home := strings.TrimSpace(homeDir)
	if home == "" {
		return LegacyRelayInfo{}
	}

	var info LegacyRelayInfo
	lockPath := filepath.Join(home, ".claude", "claude-ops", "state", "rooms-relay", "relay.lock")
	if fileExists(lockPath) {
		info.LockFile = lockPath
		info.FoundPaths = append(info.FoundPaths, lockPath)
	}

	for _, name := range []string{"com.claude-ops.rooms-relay.plist", "com.hive.rooms-relay.plist"} {
		plistPath := filepath.Join(home, "Library", "LaunchAgents", name)
		if fileExists(plistPath) {
			if info.LaunchAgentPath == "" {
				info.LaunchAgentPath = plistPath
			}
			info.FoundPaths = append(info.FoundPaths, plistPath)
		}
	}

	unitPath := filepath.Join(home, ".config", "systemd", "user", "rooms-relay.service")
	if fileExists(unitPath) {
		info.SystemdUnitPath = unitPath
		info.FoundPaths = append(info.FoundPaths, unitPath)
	}

	if len(info.FoundPaths) == 0 {
		return info
	}

	info.Detected = true
	var steps []string
	if info.LaunchAgentPath != "" {
		label := strings.TrimSuffix(filepath.Base(info.LaunchAgentPath), ".plist")
		steps = append(steps, fmt.Sprintf("launchctl bootout gui/$(id -u)/%s && rm -f %q", label, info.LaunchAgentPath))
	}
	if info.SystemdUnitPath != "" {
		steps = append(steps, fmt.Sprintf("systemctl --user disable --now rooms-relay.service && rm -f %q", info.SystemdUnitPath))
	}
	if info.LockFile != "" {
		steps = append(steps, fmt.Sprintf("stop legacy rooms-relay.sh and remove %q", info.LockFile))
	}

	info.Warning = fmt.Sprintf(
		"legacy v6 rooms-relay detected (%s); disable it so rooms-relay.sh and opskit daemon do not double-poll relay/claim: %s",
		strings.Join(info.FoundPaths, ", "),
		strings.Join(steps, "; "),
	)
	return info
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func validateNoControlChars(field, val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("service: %s contains disallowed control characters", field)
	}
	return nil
}

func normalizeSpec(spec ServiceSpec, requireDataDir bool) (ServiceSpec, int, error) {
	spec.BinaryPath = strings.TrimSpace(spec.BinaryPath)
	spec.DataDir = strings.TrimSpace(spec.DataDir)
	spec.ConfigDir = strings.TrimSpace(spec.ConfigDir)
	spec.HomeDir = strings.TrimSpace(spec.HomeDir)
	spec.EnvFile = strings.TrimSpace(spec.EnvFile)

	if spec.BinaryPath == "" {
		return ServiceSpec{}, 0, errors.New("service: BinaryPath is required")
	}
	if requireDataDir && spec.DataDir == "" {
		return ServiceSpec{}, 0, errors.New("service: DataDir is required")
	}

	for _, kv := range []struct {
		name string
		val  string
	}{
		{"BinaryPath", spec.BinaryPath},
		{"DataDir", spec.DataDir},
		{"ConfigDir", spec.ConfigDir},
		{"HomeDir", spec.HomeDir},
		{"EnvFile", spec.EnvFile},
	} {
		if err := validateNoControlChars(kv.name, kv.val); err != nil {
			return ServiceSpec{}, 0, err
		}
	}

	poll := spec.PollSeconds
	if poll <= 0 {
		poll = DefaultPollSeconds
	}
	return spec, poll, nil
}

func posixJoin(elem ...string) string {
	cleaned := make([]string, 0, len(elem))
	for _, e := range elem {
		if e != "" {
			cleaned = append(cleaned, e)
		}
	}
	if len(cleaned) == 0 {
		return ""
	}
	return path.Join(cleaned...)
}

func winJoin(elem ...string) string {
	cleaned := make([]string, 0, len(elem))
	for i, p := range elem {
		s := strings.ReplaceAll(p, "/", `\`)
		for strings.Contains(s, `\\`) && i > 0 {
			s = strings.ReplaceAll(s, `\\`, `\`)
		}
		if i == 0 {
			s = strings.TrimRight(s, `\`)
		} else {
			s = strings.Trim(s, `\`)
		}
		if s != "" {
			cleaned = append(cleaned, s)
		}
	}
	return strings.Join(cleaned, `\`)
}

// --- macOS LaunchAgent Renderer ---

type plistRoot struct {
	XMLName xml.Name  `xml:"plist"`
	Version string    `xml:"version,attr"`
	Dict    plistDict `xml:"dict"`
}

type plistKV struct {
	Key   string
	Value any
}

type plistDict struct {
	Entries []plistKV
}

type plistBool bool

type plistInt int

type plistArray struct {
	Items []string
}

func (d plistDict) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	for _, entry := range d.Entries {
		if err := e.EncodeElement(entry.Key, xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
			return err
		}
		switch v := entry.Value.(type) {
		case string:
			if err := e.EncodeElement(v, xml.StartElement{Name: xml.Name{Local: "string"}}); err != nil {
				return err
			}
		case plistBool:
			tag := "false"
			if bool(v) {
				tag = "true"
			}
			if err := e.EncodeElement(struct{}{}, xml.StartElement{Name: xml.Name{Local: tag}}); err != nil {
				return err
			}
		case plistInt:
			if err := e.EncodeElement(int(v), xml.StartElement{Name: xml.Name{Local: "integer"}}); err != nil {
				return err
			}
		case plistArray:
			if err := e.EncodeElement(v, xml.StartElement{Name: xml.Name{Local: "array"}}); err != nil {
				return err
			}
		case plistDict:
			if err := e.EncodeElement(v, xml.StartElement{Name: xml.Name{Local: "dict"}}); err != nil {
				return err
			}
		default:
			return fmt.Errorf("service: unsupported plist value type %T", entry.Value)
		}
	}
	return e.EncodeToken(start.End())
}

func (a plistArray) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	for _, item := range a.Items {
		if err := e.EncodeElement(item, xml.StartElement{Name: xml.Name{Local: "string"}}); err != nil {
			return err
		}
	}
	return e.EncodeToken(start.End())
}

// RenderLaunchdPlist renders a macOS LaunchAgent property list strictly via encoding/xml.
func RenderLaunchdPlist(spec ServiceSpec) (string, error) {
	norm, poll, err := normalizeSpec(spec, true)
	if err != nil {
		return "", err
	}

	pathParts := []string{"/opt/homebrew/bin", "/usr/local/bin"}
	if norm.HomeDir != "" {
		pathParts = append(pathParts, posixJoin(norm.HomeDir, ".local", "bin"))
	}
	pathParts = append(pathParts, "/usr/bin", "/bin", "/usr/sbin", "/sbin")

	envEntries := []plistKV{
		{Key: "PATH", Value: strings.Join(pathParts, ":")},
	}
	if norm.ConfigDir != "" {
		envEntries = append(envEntries, plistKV{Key: "OPSKIT_CONFIG_DIR", Value: norm.ConfigDir})
	}
	if norm.DataDir != "" {
		envEntries = append(envEntries, plistKV{Key: "OPSKIT_DATA_DIR", Value: norm.DataDir})
	}

	logPath := posixJoin(norm.DataDir, "daemon-service.log")
	root := plistRoot{
		Version: "1.0",
		Dict: plistDict{
			Entries: []plistKV{
				{Key: "Label", Value: LaunchdLabel},
				{Key: "ProgramArguments", Value: plistArray{
					Items: []string{
						norm.BinaryPath,
						"daemon",
						"run",
						"--poll-seconds",
						strconv.Itoa(poll),
					},
				}},
				{Key: "RunAtLoad", Value: plistBool(true)},
				{Key: "KeepAlive", Value: plistBool(true)},
				{Key: "ThrottleInterval", Value: plistInt(5)},
				{Key: "WorkingDirectory", Value: norm.DataDir},
				{Key: "StandardOutPath", Value: logPath},
				{Key: "StandardErrorPath", Value: logPath},
				{Key: "EnvironmentVariables", Value: plistDict{Entries: envEntries}},
			},
		},
	}

	body, err := xml.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", fmt.Errorf("service: marshal launchd plist: %w", err)
	}
	// macOS launchd's strict plist parser rejects Go encoding/xml's <true></true>
	// with error 109 (Invalid property list) and requires self-closing <true/> / <false/>.
	body = bytes.ReplaceAll(body, []byte("<true></true>"), []byte("<true/>"))
	body = bytes.ReplaceAll(body, []byte("<false></false>"), []byte("<false/>"))

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.WriteString(plistDoctype)
	buf.Write(body)
	buf.WriteByte('\n')
	return buf.String(), nil
}

// --- Linux systemd --user Renderer ---

func quoteSystemdDouble(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func quoteSystemdPathIfNeeded(s string) string {
	if strings.ContainsAny(s, " \t\"\\") {
		return quoteSystemdDouble(s)
	}
	return s
}

// RenderSystemdUnit renders a Linux systemd --user unit file with safe path quoting.
func RenderSystemdUnit(spec ServiceSpec) (string, error) {
	norm, poll, err := normalizeSpec(spec, false)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=ops-kit Daemon (Cross-Machine Wake Relay)\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s daemon run --poll-seconds %d\n", quoteSystemdDouble(norm.BinaryPath), poll)
	if norm.DataDir != "" {
		fmt.Fprintf(&b, "WorkingDirectory=%s\n", quoteSystemdPathIfNeeded(norm.DataDir))
	}
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5\n")
	b.WriteString("Environment=\"PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin\"\n")
	if norm.ConfigDir != "" {
		fmt.Fprintf(&b, "Environment=%s\n", quoteSystemdDouble("OPSKIT_CONFIG_DIR="+norm.ConfigDir))
	}
	if norm.DataDir != "" {
		fmt.Fprintf(&b, "Environment=%s\n", quoteSystemdDouble("OPSKIT_DATA_DIR="+norm.DataDir))
	}
	if norm.EnvFile != "" {
		fmt.Fprintf(&b, "EnvironmentFile=-%s\n", quoteSystemdPathIfNeeded(norm.EnvFile))
	}
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

// --- Windows Task Scheduler XML Renderer ---

type taskDocument struct {
	XMLName    xml.Name       `xml:"Task"`
	Version    string         `xml:"version,attr"`
	Xmlns      string         `xml:"xmlns,attr"`
	Triggers   taskTriggers   `xml:"Triggers"`
	Principals taskPrincipals `xml:"Principals"`
	Settings   taskSettings   `xml:"Settings"`
	Actions    taskActions    `xml:"Actions"`
}

type taskTriggers struct {
	LogonTrigger taskLogonTrigger `xml:"LogonTrigger"`
}

type taskLogonTrigger struct {
	Enabled bool   `xml:"Enabled"`
	UserID  string `xml:"UserId,omitempty"`
}

type taskPrincipals struct {
	Principal taskPrincipal `xml:"Principal"`
}

type taskPrincipal struct {
	ID        string `xml:"id,attr"`
	UserID    string `xml:"UserId,omitempty"`
	LogonType string `xml:"LogonType"`
	RunLevel  string `xml:"RunLevel"`
}

type taskSettings struct {
	MultipleInstancesPolicy    string               `xml:"MultipleInstancesPolicy"`
	DisallowStartIfOnBatteries bool                 `xml:"DisallowStartIfOnBatteries"`
	StopIfGoingOnBatteries     bool                 `xml:"StopIfGoingOnBatteries"`
	AllowStartOnDemand         bool                 `xml:"AllowStartOnDemand"`
	StartWhenAvailable         bool                 `xml:"StartWhenAvailable"`
	ExecutionTimeLimit         string               `xml:"ExecutionTimeLimit"`
	RestartOnFailure           taskRestartOnFailure `xml:"RestartOnFailure"`
}

type taskRestartOnFailure struct {
	Interval string `xml:"Interval"`
	Count    int    `xml:"Count"`
}

type taskActions struct {
	Context string   `xml:"Context,attr"`
	Exec    taskExec `xml:"Exec"`
}

type taskExec struct {
	Command          string `xml:"Command"`
	Arguments        string `xml:"Arguments"`
	WorkingDirectory string `xml:"WorkingDirectory,omitempty"`
}

// RenderTaskSchedulerXML renders a Windows Task Scheduler 1.4 XML manifest strictly via encoding/xml.
func RenderTaskSchedulerXML(spec ServiceSpec) (string, error) {
	norm, poll, err := normalizeSpec(spec, false)
	if err != nil {
		return "", err
	}
	// The paths are quoted in the console host's arguments. A Windows file
	// name cannot contain a double quote, so one here is an error, not a path.
	for _, kv := range [][2]string{{"BinaryPath", norm.BinaryPath}, {"DataDir", norm.DataDir}, {"ConfigDir", norm.ConfigDir}} {
		if strings.Contains(kv[1], `"`) {
			return "", fmt.Errorf("service: %s must not contain a double quote: %q", kv[0], kv[1])
		}
	}
	// A task has no environment of its own, so it names the folders as
	// arguments; `daemon run` puts them in its environment, as the launchd and
	// systemd units do.
	args := fmt.Sprintf(`--headless %s daemon run --poll-seconds %d`, quoteWindowsArg(norm.BinaryPath), poll)
	if norm.DataDir != "" {
		args += " --data-dir " + quoteWindowsArg(norm.DataDir)
	}
	if norm.ConfigDir != "" {
		args += " --config-dir " + quoteWindowsArg(norm.ConfigDir)
	}

	doc := taskDocument{
		Version: "1.4",
		Xmlns:   taskXMLNS,
		Triggers: taskTriggers{
			LogonTrigger: taskLogonTrigger{Enabled: true, UserID: norm.WindowsUserID},
		},
		Principals: taskPrincipals{
			Principal: taskPrincipal{
				ID:        "Author",
				UserID:    norm.WindowsUserID,
				LogonType: "InteractiveToken",
				RunLevel:  "LeastPrivilege",
			},
		},
		Settings: taskSettings{
			MultipleInstancesPolicy:    "IgnoreNew",
			DisallowStartIfOnBatteries: false,
			StopIfGoingOnBatteries:     false,
			AllowStartOnDemand:         true,
			StartWhenAvailable:         true,
			ExecutionTimeLimit:         "PT0S",
			RestartOnFailure: taskRestartOnFailure{
				Interval: "PT1M",
				Count:    999,
			},
		},
		Actions: taskActions{
			Context: "Author",
			Exec: taskExec{
				Command:          windowsConsoleHost,
				Arguments:        args,
				WorkingDirectory: norm.DataDir,
			},
		},
	}

	body, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("service: marshal task scheduler xml: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString(taskXMLHeader)
	buf.Write(body)
	buf.WriteByte('\n')
	return buf.String(), nil
}

var reTaskXMLEncoding = regexp.MustCompile(`(?i)(<\?xml[^?>]*encoding\s*=\s*["'])UTF-16(?:LE|BE)?(["'][^?>]*\?>)`)

// encodeTaskSchedulerXMLBytes encodes a rendered Task Scheduler XML document as
// UTF-16LE with BOM, which schtasks.exe /Create /XML requires when the XML declaration
// specifies encoding="UTF-16".
func encodeTaskSchedulerXMLBytes(content string) []byte {
	units := utf16.Encode([]rune(content))
	out := make([]byte, 2+len(units)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+i*2:], u)
	}
	return out
}

// decodeTaskSchedulerXMLBytes converts UTF-16LE/BE Task Scheduler XML manifests (or
// UTF-8 strings declaring encoding="UTF-16") back to UTF-8 XML suitable for Go's
// encoding/xml parser, while accepting legacy UTF-8 manifests unchanged.
func decodeTaskSchedulerXMLBytes(raw []byte) []byte {
	var text string
	switch {
	case len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE:
		payload := raw[2:]
		units := make([]uint16, len(payload)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(payload[i*2:])
		}
		text = string(utf16.Decode(units))
	case len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF:
		payload := raw[2:]
		units := make([]uint16, len(payload)/2)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(payload[i*2:])
		}
		text = string(utf16.Decode(units))
	default:
		text = string(raw)
	}
	return []byte(reTaskXMLEncoding.ReplaceAllString(text, "${1}UTF-8${2}"))
}

// --- Common Manager Helpers ---

func defaultExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func runExec(ctx context.Context, fn ExecFunc, name string, args ...string) (CommandRecord, error) {
	if fn == nil {
		fn = defaultExec
	}
	out, err := fn(ctx, name, args...)
	safeOut := strings.TrimSpace(redact.DLP(string(out)))
	rec := CommandRecord{
		Name:   name,
		Args:   append([]string(nil), args...),
		Output: safeOut,
	}
	if err != nil {
		if safeOut != "" {
			return rec, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, safeOut)
		}
		return rec, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return rec, nil
}

func resolveHomeAndDirs(targetOS string, opts Options) (ServiceSpec, string, error) {
	spec := opts.Spec
	home := strings.TrimSpace(opts.HomeDir)
	if home == "" {
		home = strings.TrimSpace(spec.HomeDir)
	}

	res := paths.Resolver{
		GOOS: targetOS,
		HomeDir: func() (string, error) {
			if home != "" {
				return home, nil
			}
			return os.UserHomeDir()
		},
		LookupEnv: func(k string) (string, bool) {
			if targetOS == runtime.GOOS {
				return os.LookupEnv(k)
			}
			return "", false
		},
	}

	if home == "" {
		h, err := res.Home()
		if err != nil {
			return ServiceSpec{}, "", err
		}
		home = h
	}
	spec.HomeDir = home

	if strings.TrimSpace(spec.ConfigDir) == "" {
		cfgDir, err := res.ConfigDir()
		if err != nil {
			return ServiceSpec{}, "", err
		}
		spec.ConfigDir = cfgDir
	}
	if strings.TrimSpace(spec.DataDir) == "" {
		dataDir, err := res.DataDir()
		if err != nil {
			return ServiceSpec{}, "", err
		}
		spec.DataDir = dataDir
	}
	return spec, home, nil
}

func resolveSpecForInstall(targetOS string, opts Options) (ServiceSpec, string, error) {
	spec, home, err := resolveHomeAndDirs(targetOS, opts)
	if err != nil {
		return ServiceSpec{}, "", err
	}
	if strings.TrimSpace(spec.BinaryPath) == "" {
		bin, err := ResolveStableBinary("")
		if err != nil {
			return ServiceSpec{}, "", err
		}
		spec.BinaryPath = bin
	}
	return spec, home, nil
}

func serviceBackupOpts(opts Options) (string, int) {
	if strings.TrimSpace(opts.Spec.DataDir) == "" {
		return "", 0
	}
	return filepath.Join(opts.Spec.DataDir, "backups"), atomicfile.DefaultMaxBackups
}

func writeManifestIfChanged(manifestPath, content string, perm os.FileMode, opts Options) (bool, error) {
	return writeManifestBytesIfChanged(manifestPath, []byte(content), perm, opts)
}

func writeManifestBytesIfChanged(manifestPath string, content []byte, perm os.FileMode, opts Options) (bool, error) {
	snap, err := atomicfile.ReadSnapshot(manifestPath)
	if err != nil {
		return false, err
	}
	changed := !snap.Exists || snap.SHA256 != atomicfile.SHA256Hex(content)
	if !changed {
		return false, nil
	}
	backupDir, maxBackups := serviceBackupOpts(opts)
	writeOpts := atomicfile.WriteOptions{
		CheckCAS:       snap.Exists,
		ExpectedSHA256: snap.SHA256,
		Backup:         opts.Backup,
		BackupDir:      backupDir,
		MaxBackups:     maxBackups,
		Now:            opts.Now,
	}
	if err := atomicfile.WriteAtomic(manifestPath, content, perm, writeOpts); err != nil {
		return false, err
	}
	return true, nil
}

func removeManifestIfExists(manifestPath string, opts Options) (bool, error) {
	snap, err := atomicfile.ReadSnapshot(manifestPath)
	if err != nil {
		return false, err
	}
	if !snap.Exists {
		return false, nil
	}
	backupDir, maxBackups := serviceBackupOpts(opts)
	writeOpts := atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         opts.Backup,
		BackupDir:      backupDir,
		MaxBackups:     maxBackups,
		Now:            opts.Now,
	}
	if err := atomicfile.RemoveAtomic(manifestPath, writeOpts); err != nil {
		return false, err
	}
	return true, nil
}

// --- macOS Launchd Manager ---

type launchdManager struct {
	defaultUID int
}

func (m *launchdManager) TargetOS() string { return "darwin" }

func (m *launchdManager) effectiveUID(opts Options) int {
	if opts.UID > 0 {
		return opts.UID
	}
	if m.defaultUID > 0 {
		return m.defaultUID
	}
	if uid := os.Getuid(); uid > 0 {
		return uid
	}
	return 0
}

func (m *launchdManager) ManifestPath(opts Options) (string, error) {
	if dir := strings.TrimSpace(opts.ManifestDir); dir != "" {
		return filepath.Join(dir, LaunchdLabel+".plist"), nil
	}
	_, home, err := resolveHomeAndDirs("darwin", opts)
	if err != nil {
		return "", err
	}
	return posixJoin(home, "Library", "LaunchAgents", LaunchdLabel+".plist"), nil
}

func (m *launchdManager) Install(ctx context.Context, opts Options) (ActionReport, error) {
	spec, home, err := resolveSpecForInstall("darwin", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	content, err := RenderLaunchdPlist(spec)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "darwin",
		Action:             "install",
		ManifestPath:       manifestPath,
		ManifestContent:    content,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if opts.DryRun {
		return report, nil
	}

	changed, err := writeManifestIfChanged(manifestPath, content, 0o644, opts)
	if err != nil {
		return report, err
	}
	report.Changed = changed

	uid := m.effectiveUID(opts)
	domainTarget := fmt.Sprintf("gui/%d", uid)
	serviceTarget := fmt.Sprintf("gui/%d/%s", uid, LaunchdLabel)

	rec, _ := runExec(ctx, opts.Exec, "launchctl", "bootout", serviceTarget)
	report.Commands = append(report.Commands, rec)

	rec, err = runExec(ctx, opts.Exec, "launchctl", "bootstrap", domainTarget, manifestPath)
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}
	return report, nil
}

func (m *launchdManager) Uninstall(ctx context.Context, opts Options) (ActionReport, error) {
	_, home, err := resolveHomeAndDirs("darwin", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "darwin",
		Action:             "uninstall",
		ManifestPath:       manifestPath,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if opts.DryRun {
		return report, nil
	}

	uid := m.effectiveUID(opts)
	serviceTarget := fmt.Sprintf("gui/%d/%s", uid, LaunchdLabel)
	rec, _ := runExec(ctx, opts.Exec, "launchctl", "bootout", serviceTarget)
	report.Commands = append(report.Commands, rec)

	changed, err := removeManifestIfExists(manifestPath, opts)
	if err != nil {
		return report, err
	}
	report.Changed = changed
	return report, nil
}

func (m *launchdManager) Restart(ctx context.Context, opts Options) (ActionReport, error) {
	_, home, err := resolveHomeAndDirs("darwin", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "darwin",
		Action:             "restart",
		ManifestPath:       manifestPath,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if !fileExists(manifestPath) {
		return report, fmt.Errorf("%w: %s", ErrServiceNotInstalled, manifestPath)
	}
	if opts.DryRun {
		return report, nil
	}

	uid := m.effectiveUID(opts)
	domainTarget := fmt.Sprintf("gui/%d", uid)
	serviceTarget := fmt.Sprintf("gui/%d/%s", uid, LaunchdLabel)

	rec, printErr := runExec(ctx, opts.Exec, "launchctl", "print", serviceTarget)
	report.Commands = append(report.Commands, rec)
	if printErr == nil {
		rec, err = runExec(ctx, opts.Exec, "launchctl", "kickstart", "-k", serviceTarget)
		report.Commands = append(report.Commands, rec)
		if err != nil {
			return report, err
		}
		report.Changed = true
		return report, nil
	}

	rec, err = runExec(ctx, opts.Exec, "launchctl", "bootstrap", domainTarget, manifestPath)
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}
	report.Changed = true
	return report, nil
}

var (
	reLaunchdPID   = regexp.MustCompile(`(?m)^\s*pid\s*=\s*(\d+)`)
	reLaunchdState = regexp.MustCompile(`(?m)^\s*state\s*=\s*(\S+)`)
)

func (m *launchdManager) Status(ctx context.Context, opts Options) (StatusReport, error) {
	_, home, err := resolveHomeAndDirs("darwin", opts)
	if err != nil {
		return StatusReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return StatusReport{}, err
	}
	relay := DetectLegacyRelay(home)
	status := StatusReport{
		TargetOS:           "darwin",
		ServiceName:        LaunchdLabel,
		ManifestPath:       manifestPath,
		ManifestInstalled:  fileExists(manifestPath),
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}

	uid := m.effectiveUID(opts)
	serviceTarget := fmt.Sprintf("gui/%d/%s", uid, LaunchdLabel)
	rec, err := runExec(ctx, opts.Exec, "launchctl", "print", serviceTarget)
	status.Detail = rec.Output
	if err != nil {
		return status, nil
	}
	status.Loaded = true
	if match := reLaunchdPID.FindStringSubmatch(rec.Output); len(match) == 2 {
		if pid, convErr := strconv.Atoi(match[1]); convErr == nil && pid > 0 {
			status.PID = pid
			status.Running = true
		}
	}
	if match := reLaunchdState.FindStringSubmatch(rec.Output); len(match) == 2 && strings.EqualFold(match[1], "running") {
		status.Running = true
	}
	return status, nil
}

// --- Linux systemd --user Manager ---

type systemdManager struct{}

func (m *systemdManager) TargetOS() string { return "linux" }

func (m *systemdManager) ManifestPath(opts Options) (string, error) {
	if dir := strings.TrimSpace(opts.ManifestDir); dir != "" {
		return filepath.Join(dir, SystemdUnitName), nil
	}
	spec, home, err := resolveHomeAndDirs("linux", opts)
	if err != nil {
		return "", err
	}
	if spec.ConfigDir != "" && path.Base(spec.ConfigDir) == "ops-kit" {
		return posixJoin(path.Dir(spec.ConfigDir), "systemd", "user", SystemdUnitName), nil
	}
	return posixJoin(home, ".config", "systemd", "user", SystemdUnitName), nil
}

func (m *systemdManager) Install(ctx context.Context, opts Options) (ActionReport, error) {
	spec, home, err := resolveSpecForInstall("linux", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	content, err := RenderSystemdUnit(spec)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "linux",
		Action:             "install",
		ManifestPath:       manifestPath,
		ManifestContent:    content,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if opts.DryRun {
		return report, nil
	}

	changed, err := writeManifestIfChanged(manifestPath, content, 0o644, opts)
	if err != nil {
		return report, err
	}
	report.Changed = changed

	rec, err := runExec(ctx, opts.Exec, "systemctl", "--user", "daemon-reload")
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}

	rec, err = runExec(ctx, opts.Exec, "systemctl", "--user", "enable", "--now", SystemdUnitName)
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}

	if changed {
		rec, err = runExec(ctx, opts.Exec, "systemctl", "--user", "restart", SystemdUnitName)
		report.Commands = append(report.Commands, rec)
		if err != nil {
			return report, err
		}
	}
	return report, nil
}

func (m *systemdManager) Uninstall(ctx context.Context, opts Options) (ActionReport, error) {
	_, home, err := resolveHomeAndDirs("linux", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "linux",
		Action:             "uninstall",
		ManifestPath:       manifestPath,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if opts.DryRun {
		return report, nil
	}

	rec, _ := runExec(ctx, opts.Exec, "systemctl", "--user", "disable", "--now", SystemdUnitName)
	report.Commands = append(report.Commands, rec)

	changed, err := removeManifestIfExists(manifestPath, opts)
	if err != nil {
		return report, err
	}
	report.Changed = changed

	rec, err = runExec(ctx, opts.Exec, "systemctl", "--user", "daemon-reload")
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}
	return report, nil
}

func (m *systemdManager) Restart(ctx context.Context, opts Options) (ActionReport, error) {
	_, home, err := resolveHomeAndDirs("linux", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "linux",
		Action:             "restart",
		ManifestPath:       manifestPath,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if !fileExists(manifestPath) {
		return report, fmt.Errorf("%w: %s", ErrServiceNotInstalled, manifestPath)
	}
	if opts.DryRun {
		return report, nil
	}

	rec, err := runExec(ctx, opts.Exec, "systemctl", "--user", "restart", SystemdUnitName)
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}
	report.Changed = true
	return report, nil
}

func (m *systemdManager) Status(ctx context.Context, opts Options) (StatusReport, error) {
	_, home, err := resolveHomeAndDirs("linux", opts)
	if err != nil {
		return StatusReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return StatusReport{}, err
	}
	relay := DetectLegacyRelay(home)
	status := StatusReport{
		TargetOS:           "linux",
		ServiceName:        SystemdUnitName,
		ManifestPath:       manifestPath,
		ManifestInstalled:  fileExists(manifestPath),
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}

	rec, err := runExec(
		ctx, opts.Exec,
		"systemctl", "--user", "show", SystemdUnitName,
		"--property=LoadState,ActiveState,SubState,MainPID", "--no-page",
	)
	status.Detail = rec.Output
	if err != nil {
		return status, nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(rec.Output, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			status.Loaded = (v == "loaded")
		case "ActiveState":
			if v == "active" {
				status.Running = true
			}
		case "SubState":
			if v == "running" {
				status.Running = true
			}
		case "MainPID":
			if pid, convErr := strconv.Atoi(v); convErr == nil && pid > 0 {
				status.PID = pid
			}
		}
	}
	return status, nil
}

// --- Windows Task Scheduler Manager ---

type taskSchedulerManager struct{}

func (m *taskSchedulerManager) TargetOS() string { return "windows" }

func (m *taskSchedulerManager) ManifestPath(opts Options) (string, error) {
	if dir := strings.TrimSpace(opts.ManifestDir); dir != "" {
		return filepath.Join(dir, WindowsTaskName+".xml"), nil
	}
	spec, _, err := resolveHomeAndDirs("windows", opts)
	if err != nil {
		return "", err
	}
	return winJoin(spec.DataDir, WindowsTaskName+".xml"), nil
}

func (m *taskSchedulerManager) Install(ctx context.Context, opts Options) (ActionReport, error) {
	spec, home, err := resolveSpecForInstall("windows", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	if strings.TrimSpace(spec.WindowsUserID) == "" {
		if spec.WindowsUserID, err = currentUserSID(); err != nil {
			return ActionReport{}, fmt.Errorf("service: read the current user's SID for the login task: %w", err)
		}
	}
	content, err := RenderTaskSchedulerXML(spec)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "windows",
		Action:             "install",
		ManifestPath:       manifestPath,
		ManifestContent:    content,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if opts.DryRun {
		return report, nil
	}

	// The file in the data directory is a copy of the registered task, and
	// status, doctor and the staleness check read it. It is replaced only after
	// Task Scheduler accepted the new task; before that, the task is created
	// from a file beside it, which is removed either way.
	body := encodeTaskSchedulerXMLBytes(content)
	pending := manifestPath + ".new"
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o700); err != nil {
		return report, err
	}
	if err := os.WriteFile(pending, body, 0o600); err != nil {
		return report, err
	}
	defer func() { _ = os.Remove(pending) }()
	rec, err := runExec(ctx, opts.Exec, "schtasks.exe", "/Create", "/TN", WindowsTaskName, "/XML", pending, "/F")
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, fmt.Errorf("%w; the registered task and %s are unchanged. If Task Scheduler refuses to replace a task created from an administrator terminal, delete it from an administrator terminal (`schtasks /Delete /TN %s /F`), then run `opskit daemon install` again", err, manifestPath, WindowsTaskName)
	}

	changed, err := writeManifestBytesIfChanged(manifestPath, body, 0o600, opts)
	if err != nil {
		return report, fmt.Errorf("the task is registered, but its copy %s could not be written: %w", manifestPath, err)
	}
	report.Changed = changed

	rec, err = runExec(ctx, opts.Exec, "schtasks.exe", "/Run", "/TN", WindowsTaskName)
	report.Commands = append(report.Commands, rec)
	if err != nil {
		return report, err
	}
	return report, nil
}

func (m *taskSchedulerManager) Uninstall(ctx context.Context, opts Options) (ActionReport, error) {
	_, home, err := resolveHomeAndDirs("windows", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "windows",
		Action:             "uninstall",
		ManifestPath:       manifestPath,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if opts.DryRun {
		return report, nil
	}

	rec, _ := runExec(ctx, opts.Exec, "schtasks.exe", "/End", "/TN", WindowsTaskName)
	report.Commands = append(report.Commands, rec)

	rec, _ = runExec(ctx, opts.Exec, "schtasks.exe", "/Delete", "/TN", WindowsTaskName, "/F")
	report.Commands = append(report.Commands, rec)

	changed, err := removeManifestIfExists(manifestPath, opts)
	if err != nil {
		return report, err
	}
	report.Changed = changed
	return report, nil
}

func (m *taskSchedulerManager) Restart(ctx context.Context, opts Options) (ActionReport, error) {
	_, home, err := resolveHomeAndDirs("windows", opts)
	if err != nil {
		return ActionReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return ActionReport{}, err
	}
	relay := DetectLegacyRelay(home)
	report := ActionReport{
		TargetOS:           "windows",
		Action:             "restart",
		ManifestPath:       manifestPath,
		DryRun:             opts.DryRun,
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}
	if !fileExists(manifestPath) {
		return report, fmt.Errorf("%w: %s", ErrServiceNotInstalled, manifestPath)
	}
	if opts.DryRun {
		return report, nil
	}

	qRec, qErr := runExec(ctx, opts.Exec, "schtasks.exe", "/Query", "/TN", WindowsTaskName, "/FO", "LIST", "/V")
	report.Commands = append(report.Commands, qRec)
	if qErr != nil {
		if ctx.Err() == nil && !errors.Is(qErr, exec.ErrNotFound) && isWindowsTaskNotFound(qRec.Output, qErr) {
			return report, fmt.Errorf("%w: %v", ErrServiceNotInstalled, qErr)
		}
		return report, qErr
	}

	endRec, endErr := runExec(ctx, opts.Exec, "schtasks.exe", "/End", "/TN", WindowsTaskName)
	report.Commands = append(report.Commands, endRec)
	if endErr != nil && !isWindowsTaskNotRunning(endRec.Output, endErr) {
		return report, endErr
	}

	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 100 * time.Millisecond
	}

	// Poll until task reports non-Running (bounded) so IgnoreNew + daemon.lock release cleanly before /Run.
	if taskQueryIsRunning(qRec.Output) {
		const maxStopPolls = 20
		stopped := false
		for i := 0; i < maxStopPolls; i++ {
			pRec, pErr := runExec(ctx, opts.Exec, "schtasks.exe", "/Query", "/TN", WindowsTaskName, "/FO", "LIST", "/V")
			report.Commands = append(report.Commands, pRec)
			if pErr != nil {
				if ctx.Err() != nil {
					return report, ctx.Err()
				}
				return report, pErr
			}
			if !taskQueryIsRunning(pRec.Output) {
				stopped = true
				break
			}
			if i == maxStopPolls-1 {
				break
			}
			timer := time.NewTimer(pollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return report, ctx.Err()
			case <-timer.C:
			}
		}
		if !stopped {
			return report, fmt.Errorf("windows task %s did not stop before restart timeout", WindowsTaskName)
		}
	}

	// The task reports non-Running once the process is terminated, but the lock is
	// released only when the operating system has torn the process down. Starting
	// before that makes the new daemon exit on "daemon already running".
	if opts.DaemonLockHeld != nil {
		const maxLockPolls = 100
		released := false
		for i := 0; i < maxLockPolls; i++ {
			if !opts.DaemonLockHeld() {
				released = true
				break
			}
			if i == maxLockPolls-1 {
				break
			}
			if err := sleepContext(ctx, pollInterval); err != nil {
				return report, err
			}
		}
		if !released {
			return report, fmt.Errorf("daemon.lock is still held after windows task %s was stopped: a daemon this service does not control is running, or the stopped one has not exited; stop it, then run `opskit daemon restart`", WindowsTaskName)
		}
	}

	var runErr error
	for attempt := 0; attempt < 3; attempt++ {
		runRec, err := runExec(ctx, opts.Exec, "schtasks.exe", "/Run", "/TN", WindowsTaskName)
		report.Commands = append(report.Commands, runRec)
		if err == nil && !isWindowsTaskAlreadyRunning(runRec.Output) {
			report.Changed = true
			return report, nil
		}
		if err != nil {
			runErr = err
		} else {
			runErr = fmt.Errorf("schtasks.exe /Run %s ignored while instance running: %s", WindowsTaskName, runRec.Output)
		}
		if attempt < 2 {
			timer := time.NewTimer(pollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return report, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return report, runErr
}

// sleepContext waits d, or returns ctx.Err() when ctx ends first.
func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isWindowsTaskNotFound(output string, err error) bool {
	combined := strings.ToLower(output + " " + err.Error())
	return strings.Contains(combined, "cannot find") ||
		strings.Contains(combined, "does not exist") ||
		strings.Contains(combined, "not found")
}

func isWindowsTaskNotRunning(output string, err error) bool {
	combined := strings.ToLower(output + " " + err.Error())
	return strings.Contains(combined, "not currently running") ||
		strings.Contains(combined, "is not running")
}

func isWindowsTaskAlreadyRunning(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "already running") || strings.Contains(lower, "ignorenew")
}

func taskQueryIsRunning(output string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "Status") && strings.EqualFold(strings.TrimSpace(v), "Running") {
			return true
		}
	}
	return false
}

func (m *taskSchedulerManager) Status(ctx context.Context, opts Options) (StatusReport, error) {
	_, home, err := resolveHomeAndDirs("windows", opts)
	if err != nil {
		return StatusReport{}, err
	}
	manifestPath, err := m.ManifestPath(opts)
	if err != nil {
		return StatusReport{}, err
	}
	relay := DetectLegacyRelay(home)
	status := StatusReport{
		TargetOS:           "windows",
		ServiceName:        WindowsTaskName,
		ManifestPath:       manifestPath,
		ManifestInstalled:  fileExists(manifestPath),
		LegacyRelay:        relay,
		LegacyRelayWarning: relay.Warning,
	}

	rec, err := runExec(ctx, opts.Exec, "schtasks.exe", "/Query", "/TN", WindowsTaskName, "/FO", "LIST", "/V")
	status.Detail = rec.Output
	if err != nil {
		return status, nil
	}
	status.Loaded = true
	status.Running = taskQueryIsRunning(rec.Output)
	return status, nil
}
