package t3

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
)

var (
	_ harness.WakeAdapter     = (*WakeAdapter)(nil)
	_ harness.RichWakeAdapter = (*WakeAdapter)(nil)

	reCmdLauncher = regexp.MustCompile(`(?i)"([^"\r\n]+\.exe)"\s+"([^"\r\n]+)"\s+%\*`)
	reSafeThread  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._:-]|%[0-9A-Fa-f]{2})*$`)
	reSafeMetaID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
)

// maxThreadIDBytes bounds a T3 thread id: the size of a wake address the
// Cockpit server keeps.
const maxThreadIDBytes = 256

// ValidThreadID returns id, trimmed, when this adapter can wake that thread:
// a letter or digit first, then letters, digits, . _ : - and percent escapes
// (%XX) only, at most 256 bytes. A thread T3 starts for a delegated task has
// such an id: thread:delegated-task:command%3Amcp%3A<uuid>%3Adelegate-task%3A<uuid>.
// No T3 command runs through cmd.exe, which would expand %...% (resolveExecTarget).
func ValidThreadID(id string) (string, error) {
	v, err := validateSafeID("thread_id", id, reSafeThread)
	if err != nil {
		return "", err
	}
	if len(v) > maxThreadIDBytes {
		return "", fmt.Errorf("thread_id is %d bytes, more than %d", len(v), maxThreadIDBytes)
	}
	return v, nil
}

// CommandRunner executes the T3 CLI command with message payload supplied on stdin.
type CommandRunner func(ctx context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error)

// EnvCommandRunner executes the T3 CLI command with an explicit child environment and stdin.
type EnvCommandRunner func(ctx context.Context, bin string, args []string, env []string, stdin io.Reader, dir string) ([]byte, error)

// LaunchDesktopFunc launches the T3 Desktop GUI application with an explicit child environment.
type LaunchDesktopFunc func(ctx context.Context, exe string, env []string) error

// WakeAdapter delivers push-wake messages to an active or newly bootstrapped T3 thread.
type WakeAdapter struct {
	HomeDir          string
	GOOS             string
	LookupEnv        func(string) (string, bool)
	LookPath         func(string) (string, error)
	Environ          func() []string
	Runner           CommandRunner
	EnvRunner        EnvCommandRunner
	LaunchDesktopFn  LaunchDesktopFunc
	LaunchRetryDelay time.Duration
}

// NewWakeAdapter constructs a T3 WakeAdapter rooted at homeDir.
func NewWakeAdapter(homeDir string) *WakeAdapter {
	return &WakeAdapter{
		HomeDir:          homeDir,
		GOOS:             runtime.GOOS,
		LookupEnv:        os.LookupEnv,
		LookPath:         exec.LookPath,
		Environ:          os.Environ,
		LaunchRetryDelay: 500 * time.Millisecond,
	}
}

// Kind returns the wake adapter identifier.
func (w *WakeAdapter) Kind() string { return adapterName }

// Available reports whether a T3 CLI binary can be located on the host.
func (w *WakeAdapter) Available(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	return w.resolveBinary() != ""
}

// Wake delivers payload.Message to a T3 thread and maps non-OK results or failures to an error.
func (w *WakeAdapter) Wake(ctx context.Context, payload harness.WakePayload) error {
	res, err := w.wake(ctx, payload, false)
	if err != nil {
		return err
	}
	if !res.OK {
		detail := strings.TrimSpace(res.Reason)
		if detail == "" {
			detail = strings.TrimSpace(res.Status)
		}
		if detail != "" {
			return fmt.Errorf("t3 wake: %s", redact.DLP(detail))
		}
		return fmt.Errorf("t3 wake: turn did not complete")
	}
	return nil
}

// WakeRich delivers payload.Message to an existing or bootstrapped T3 thread and returns structured status.
func (w *WakeAdapter) WakeRich(ctx context.Context, payload harness.WakePayload) (harness.WakeResult, error) {
	return w.wake(ctx, payload, true)
}

func (w *WakeAdapter) wake(ctx context.Context, payload harness.WakePayload, rich bool) (harness.WakeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return harness.WakeResult{}, err
	}
	if payload.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(payload.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	bin := w.resolveBinary()
	if bin == "" {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: t3 binary not found")
	}

	if payload.Message == "" {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: message is required")
	}

	lookupEnv := w.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	threadID := strings.TrimSpace(payload.ThreadID)
	workingDir := strings.TrimSpace(payload.WorkingDir)

	if threadID == "" && workingDir == "" {
		if envTID, ok := lookupEnv("T3CODE_THREAD_ID"); ok {
			threadID = strings.TrimSpace(envTID)
		}
	}

	if threadID != "" {
		validTID, err := ValidThreadID(threadID)
		if err != nil {
			return harness.WakeResult{}, fmt.Errorf("t3 wake: %w", err)
		}
		args := []string{"thread", "send", validTID, "-"}
		if rich {
			args = []string{"thread", "send", "--wait", "--json", validTID, "-"}
		}
		out, err := w.runWithOptionalLaunch(ctx, bin, args, payload.Message, workingDir, payload.LaunchIfDown)
		res := parseT3WakeResult(out, validTID, err)
		if err != nil {
			return res, wrapT3Error(err, out)
		}
		return res, nil
	}

	if workingDir == "" {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: thread_id or working_dir is required")
	}

	info, err := os.Stat(workingDir)
	if err != nil || !info.IsDir() {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: working_dir %q must be an existing directory", workingDir)
	}

	repo, err := validateOptionalID("repo", payload.Repo, reSafeMetaID)
	if err != nil {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: %w", err)
	}
	provider, err := validateOptionalID("provider", payload.Provider, reSafeMetaID)
	if err != nil {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: %w", err)
	}
	model, err := validateOptionalID("model", payload.Model, reSafeMetaID)
	if err != nil {
		return harness.WakeResult{}, fmt.Errorf("t3 wake: %w", err)
	}

	title := repo
	if title == "" {
		title = filepath.Base(filepath.Clean(workingDir))
	}
	if _, err := validateSafeID("title", title, reSafeMetaID); err != nil {
		title = "workspace"
	}

	addArgs := []string{"project", "add", "--title", title, "--", workingDir}
	if out, err := w.runWithOptionalLaunch(ctx, bin, addArgs, "", workingDir, payload.LaunchIfDown); err != nil {
		return harness.WakeResult{OK: false, Status: "failed", Reason: redact.DLP(strings.TrimSpace(string(out)))}, wrapT3Error(err, out)
	}

	startArgs := []string{"thread", "start", "--wait", "--json"}
	if provider != "" {
		startArgs = append(startArgs, "--provider", provider)
	}
	if model != "" {
		startArgs = append(startArgs, "--model", model)
	}
	startArgs = append(startArgs, "--", workingDir, "-")

	out, err := w.runWithOptionalLaunch(ctx, bin, startArgs, payload.Message, workingDir, payload.LaunchIfDown)
	res := parseT3WakeResult(out, "", err)
	if err != nil {
		return res, wrapT3Error(err, out)
	}
	return res, nil
}

func (w *WakeAdapter) runWithOptionalLaunch(ctx context.Context, bin string, args []string, stdinMsg string, dir string, launchIfDown bool) ([]byte, error) {
	execBin, prefixArgs, env, desktopExe, err := w.resolveExecTarget(bin)
	if err != nil {
		return nil, err
	}
	fullArgs := make([]string, 0, len(prefixArgs)+len(args))
	fullArgs = append(fullArgs, prefixArgs...)
	fullArgs = append(fullArgs, args...)

	runOnce := func() ([]byte, error) {
		var stdin io.Reader
		if stdinMsg != "" {
			stdin = strings.NewReader(stdinMsg)
		}
		return w.invokeRunner(ctx, execBin, fullArgs, env, stdin, dir)
	}

	out, err := runOnce()
	if err == nil || !launchIfDown || !isServerDownError(err, out) {
		return out, err
	}

	baseEnv := w.baseEnviron()
	launchEnv := WithoutEnv(baseEnv, "ELECTRON_RUN_AS_NODE")
	launcher := w.LaunchDesktopFn
	if launcher == nil {
		launcher = defaultLaunchDesktop
	}
	if launchErr := launcher(ctx, desktopExe, launchEnv); launchErr != nil {
		return out, fmt.Errorf("%w (desktop launch failed: %v)", err, launchErr)
	}

	if delay := w.LaunchRetryDelay; delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return out, ctx.Err()
		case <-timer.C:
		}
	}

	return runOnce()
}

func (w *WakeAdapter) invokeRunner(ctx context.Context, bin string, args []string, env []string, stdin io.Reader, dir string) ([]byte, error) {
	if w.EnvRunner != nil {
		return w.EnvRunner(ctx, bin, args, env, stdin, dir)
	}
	if w.Runner != nil {
		return w.Runner(ctx, bin, args, stdin, dir)
	}
	return defaultEnvCommandRunner(ctx, bin, args, env, stdin, dir)
}

func (w *WakeAdapter) resolveExecTarget(bin string) (execBin string, prefixArgs []string, env []string, desktopExe string, err error) {
	baseEnv := w.baseEnviron()
	goos := w.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	if goos == "windows" && strings.EqualFold(filepath.Ext(bin), ".cmd") {
		raw, readErr := os.ReadFile(bin)
		if readErr != nil {
			return "", nil, nil, "", fmt.Errorf("read .cmd launcher %q: %w", bin, readErr)
		}
		exe, js, ok := ParseCmdLauncher(string(raw))
		if !ok {
			return "", nil, nil, "", fmt.Errorf("parse .cmd launcher %q: missing expected \"...exe\" \"...js\" %%* invocation", bin)
		}
		cliEnv := withEnvOverrides(baseEnv, map[string]string{
			"ELECTRON_RUN_AS_NODE":        "1",
			"T3CODE_DESKTOP_CLI_LAUNCHER": "1",
			"T3CODE_CLI_PATH":             bin,
		})
		return exe, []string{js}, cliEnv, exe, nil
	}
	if goos == "windows" && strings.EqualFold(filepath.Ext(bin), ".bat") {
		return "", nil, nil, "", fmt.Errorf("t3 at %q is a .bat file, which runs through cmd.exe; opskit runs T3 only as t3.cmd or t3.exe", bin)
	}

	return bin, nil, baseEnv, bin, nil
}

// sessionEnvKeys name the variables of the agent session the daemon may have
// been started from. A T3 process started from opskit (a wake, a start, the
// desktop app) must not inherit them, or the agents it runs would take that
// session for their own.
var sessionEnvKeys = []string{
	"T3CODE_THREAD_ID", "ANTIGRAVITY_AGENT", "CLAUDECODE", "CLAUDE_SESSION_ID",
	"CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT",
	"CODEX_THREAD_ID", "GEMINI_CLI", "OPENCODE", "OPENCODE_SESSION_ID", "KIMI_CODE",
	"KIMI_SESSION_ID", "HERMES_SESSION_ID",
}

// baseEnviron is the environment every T3 process opskit starts gets: this
// process's, without Cockpit tokens and other secrets (envclean) and without
// the variables of an agent session (sessionEnvKeys).
func (w *WakeAdapter) baseEnviron() []string {
	env := os.Environ()
	if w.Environ != nil {
		env = w.Environ()
	}
	goos := w.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	return envclean.SanitizeForOS(goos, env, sessionEnvKeys)
}

func (w *WakeAdapter) resolveBinary() string {
	home := strings.TrimSpace(w.HomeDir)
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	goos := w.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	lookupEnv := w.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	lookPath := w.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	return findT3Binary(home, goos, lookupEnv, lookPath)
}

// ParseCmdLauncher extracts the Electron executable and CLI JS entrypoint from a
// Windows T3 `.cmd` wrapper (`"<exe>" "<js>" %*`) so opskit can invoke the executable
// directly without passing payloads through cmd.exe.
func ParseCmdLauncher(content string) (exe string, js string, ok bool) {
	m := reCmdLauncher.FindStringSubmatch(content)
	if len(m) != 3 {
		return "", "", false
	}
	exe = strings.TrimSpace(m[1])
	js = strings.TrimSpace(m[2])
	if exe == "" || js == "" {
		return "", "", false
	}
	return exe, js, true
}

// WithoutEnv returns a copy of env with any entries matching keys (case-insensitively) removed.
func WithoutEnv(env []string, keys ...string) []string {
	return withoutEnv(env, keys...)
}

func withoutEnv(env []string, keys ...string) []string {
	if len(env) == 0 {
		return nil
	}
	drop := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		drop[strings.ToUpper(strings.TrimSpace(k))] = struct{}{}
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			out = append(out, entry)
			continue
		}
		if _, remove := drop[strings.ToUpper(name)]; remove {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func withEnvOverrides(env []string, overrides map[string]string) []string {
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := withoutEnv(env, keys...)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func defaultEnvCommandRunner(ctx context.Context, bin string, args []string, env []string, stdin io.Reader, dir string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 500 * time.Millisecond
	if len(env) > 0 {
		cmd.Env = env
	}
	cmd.Stdin = stdin
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	return cmd.CombinedOutput()
}

func validateSafeID(field, raw string, pattern *regexp.Regexp) (string, error) {
	return formats.ValidateNamedID(field, raw, pattern)
}

func validateOptionalID(field, raw string, pattern *regexp.Regexp) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return validateSafeID(field, raw, pattern)
}

func isServerDownError(err error, out []byte) bool {
	if err == nil {
		return false
	}
	combined := strings.ToLower(err.Error() + "\n" + string(out))
	markers := []string{
		"econnrefused",
		"connection refused",
		"connectex",
		"failed to connect",
		"could not connect",
		"cannot connect",
		"server not running",
		"server is not running",
		"desktop not running",
		"desktop is not running",
		"not reachable",
	}
	for _, m := range markers {
		if strings.Contains(combined, m) {
			return true
		}
	}
	return false
}

func wrapT3Error(err error, out []byte) error {
	trimmed := strings.TrimSpace(redact.DLP(string(out)))
	if trimmed != "" {
		return fmt.Errorf("t3 wake: %w: %s", err, trimmed)
	}
	return fmt.Errorf("t3 wake: %w", err)
}

type t3JSONBody struct {
	OK            *bool  `json:"ok"`
	Status        string `json:"status"`
	ThreadID      string `json:"threadId"`
	ThreadIDSnake string `json:"thread_id"`
	Reason        string `json:"reason"`
	Error         string `json:"error"`
	Said          string `json:"said"`
	Text          string `json:"text"`
	Thread        *struct {
		ID string `json:"id"`
	} `json:"thread"`
	Result *struct {
		OK            *bool  `json:"ok"`
		Status        string `json:"status"`
		ThreadID      string `json:"threadId"`
		ThreadIDSnake string `json:"thread_id"`
		Reason        string `json:"reason"`
		Said          string `json:"said"`
		Text          string `json:"text"`
		Thread        *struct {
			ID string `json:"id"`
		} `json:"thread"`
	} `json:"result"`
}

func parseT3WakeResult(raw []byte, defaultThreadID string, cmdErr error) harness.WakeResult {
	jsonPayload, ok := extractJSONPayload(raw)
	if !ok {
		status := ""
		reason := ""
		if cmdErr != nil {
			status = "failed"
			reason = redact.DLP(strings.TrimSpace(string(raw)))
		}
		return harness.WakeResult{
			OK:       cmdErr == nil,
			Status:   status,
			ThreadID: defaultThreadID,
			Reason:   reason,
		}
	}

	var body t3JSONBody
	if err := json.Unmarshal(jsonPayload, &body); err != nil {
		var items []t3JSONBody
		if arrErr := json.Unmarshal(jsonPayload, &items); arrErr != nil || len(items) == 0 {
			status := ""
			reason := ""
			if cmdErr != nil {
				status = "failed"
				reason = redact.DLP(strings.TrimSpace(string(raw)))
			}
			return harness.WakeResult{
				OK:       cmdErr == nil,
				Status:   status,
				ThreadID: defaultThreadID,
				Reason:   reason,
			}
		}
		body = items[len(items)-1]
	}

	threadID := firstNonEmpty(
		body.ThreadID,
		body.ThreadIDSnake,
		nestedThreadID(body.Thread),
	)
	if body.Result != nil {
		threadID = firstNonEmpty(
			threadID,
			body.Result.ThreadID,
			body.Result.ThreadIDSnake,
			nestedThreadID(body.Result.Thread),
		)
	}
	if threadID == "" {
		threadID = defaultThreadID
	}

	status := body.Status
	if status == "" && body.Result != nil {
		status = body.Result.Status
	}

	reason := firstNonEmpty(body.Reason, body.Error)
	if reason == "" && body.Result != nil {
		reason = body.Result.Reason
	}
	reason = redact.DLP(strings.TrimSpace(reason))

	said := firstNonEmpty(body.Said, body.Text)
	if said == "" && body.Result != nil {
		said = firstNonEmpty(body.Result.Said, body.Result.Text)
	}
	said = redact.DLP(strings.TrimSpace(said))

	resOK := cmdErr == nil && (status == "completed" || status == "")
	if body.OK != nil && !*body.OK {
		resOK = false
	}
	if body.Result != nil && body.Result.OK != nil && !*body.Result.OK {
		resOK = false
	}

	return harness.WakeResult{
		OK:       resOK,
		Status:   status,
		ThreadID: threadID,
		Reason:   reason,
		Said:     said,
	}
}

// extractJSONPayload skips Electron/Chromium/Node diagnostic lines preceding the
// first valid JSON object or array in raw command output.
func extractJSONPayload(raw []byte) ([]byte, bool) {
	var arrayFallback []byte
	offset := 0
	for offset < len(raw) {
		lineEnd := bytes.IndexByte(raw[offset:], '\n')
		var line []byte
		if lineEnd < 0 {
			line = raw[offset:]
		} else {
			line = raw[offset : offset+lineEnd]
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			dec := json.NewDecoder(bytes.NewReader(raw[offset:]))
			var msg json.RawMessage
			if err := dec.Decode(&msg); err == nil {
				msgTrim := bytes.TrimSpace(msg)
				if len(msgTrim) > 0 && msgTrim[0] == '{' {
					return msg, true
				}
				if len(msgTrim) > 0 && msgTrim[0] == '[' && arrayFallback == nil {
					arrayFallback = msg
				}
			}
		}
		if lineEnd < 0 {
			break
		}
		offset += lineEnd + 1
	}
	if arrayFallback != nil {
		return arrayFallback, true
	}
	return nil, false
}

func nestedThreadID(t *struct {
	ID string `json:"id"`
}) string {
	if t == nil {
		return ""
	}
	return t.ID
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
