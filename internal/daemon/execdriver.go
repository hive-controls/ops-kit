package daemon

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
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
)

const maxDriverArgMessageBytes = 24000

var (
	_ harness.WakeAdapter     = (*ExecWakeAdapter)(nil)
	_ harness.RichWakeAdapter = (*ExecWakeAdapter)(nil)

	reSafeDriverThreadID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	reSafeDriverModelID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,127}$`)
)

// ExecCommandRunner executes one non-interactive CLI turn directly without a shell.
type ExecCommandRunner func(ctx context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error)

// ExecDriverSpec declaratively defines how a CLI harness executes a headless wake turn
// inside the single opskit daemon runner without bespoke per-harness frameworks.
type ExecDriverSpec struct {
	Name          string
	Binary        string
	FallbackPaths func(homeDir string) []string
	BuildCommand  func(payload harness.WakePayload) (args []string, stdin string, err error)
}

// ExecWakeAdapter is the unified, data-driven RichWakeAdapter shared by CLI harnesses.
type ExecWakeAdapter struct {
	Spec     ExecDriverSpec
	HomeDir  string
	LookPath func(string) (string, error)
	Runner   ExecCommandRunner
}

// NewExecWakeAdapter constructs an ExecWakeAdapter for spec rooted at homeDir.
func NewExecWakeAdapter(spec ExecDriverSpec, homeDir string) *ExecWakeAdapter {
	return &ExecWakeAdapter{
		Spec:     spec,
		HomeDir:  homeDir,
		LookPath: exec.LookPath,
		Runner:   defaultExecCommandRunner,
	}
}

// DefaultCLIWakeAdapters returns the empirically verified declarative wake adapters
// for claude, codex, opencode, kimi, and grok sharing one uniform execution engine.
func DefaultCLIWakeAdapters(homeDir string) map[string]harness.WakeAdapter {
	specs := []ExecDriverSpec{
		ClaudeDriverSpec(),
		CodexDriverSpec(),
		OpenCodeDriverSpec(),
		KimiDriverSpec(),
		GrokDriverSpec(),
	}
	out := make(map[string]harness.WakeAdapter, len(specs))
	for _, spec := range specs {
		out[spec.Name] = NewExecWakeAdapter(spec, homeDir)
	}
	return out
}

// ClaudeDriverSpec defines headless wake turns for Claude Code (`claude -p --output-format json`).
func ClaudeDriverSpec() ExecDriverSpec {
	return ExecDriverSpec{
		Name:   "claude",
		Binary: "claude",
		BuildCommand: func(p harness.WakePayload) ([]string, string, error) {
			args := []string{"-p", "--output-format", "json"}
			if tid := strings.TrimSpace(p.ThreadID); tid != "" {
				if _, err := formats.ValidateNamedID("thread_id", tid, reSafeDriverThreadID); err != nil {
					return nil, "", err
				}
				args = append(args, "--resume", tid)
			}
			if m := strings.TrimSpace(p.Model); m != "" {
				if _, err := formats.ValidateNamedID("model", m, reSafeDriverModelID); err != nil {
					return nil, "", err
				}
				args = append(args, "--model", m)
			}
			return args, p.Message, nil
		},
	}
}

// CodexDriverSpec defines headless wake turns for Codex CLI (`codex exec [resume <id>] -`).
func CodexDriverSpec() ExecDriverSpec {
	return ExecDriverSpec{
		Name:   "codex",
		Binary: "codex",
		BuildCommand: func(p harness.WakePayload) ([]string, string, error) {
			if tid := strings.TrimSpace(p.ThreadID); tid != "" {
				if _, err := formats.ValidateNamedID("thread_id", tid, reSafeDriverThreadID); err != nil {
					return nil, "", err
				}
				return []string{"exec", "resume", tid, "-"}, p.Message, nil
			}
			return []string{"exec", "-"}, p.Message, nil
		},
	}
}

// OpenCodeDriverSpec defines headless wake turns for OpenCode (`opencode run [--session <id>] --format json`).
func OpenCodeDriverSpec() ExecDriverSpec {
	return ExecDriverSpec{
		Name:   "opencode",
		Binary: "opencode",
		BuildCommand: func(p harness.WakePayload) ([]string, string, error) {
			if len(p.Message) > maxDriverArgMessageBytes {
				return nil, "", fmt.Errorf("message size %d exceeds %d-byte CLI argument cap", len(p.Message), maxDriverArgMessageBytes)
			}
			args := []string{"run", "--format", "json"}
			if tid := strings.TrimSpace(p.ThreadID); tid != "" {
				if _, err := formats.ValidateNamedID("thread_id", tid, reSafeDriverThreadID); err != nil {
					return nil, "", err
				}
				args = append(args, "--session", tid)
			}
			if m := strings.TrimSpace(p.Model); m != "" {
				if _, err := formats.ValidateNamedID("model", m, reSafeDriverModelID); err != nil {
					return nil, "", err
				}
				args = append(args, "--model", m)
			}
			args = append(args, "--", p.Message)
			return args, "", nil
		},
	}
}

// KimiDriverSpec defines headless wake turns for Kimi Code CLI (`kimi [--session <id>] -p <msg> --output-format stream-json`).
func KimiDriverSpec() ExecDriverSpec {
	return ExecDriverSpec{
		Name:   "kimi",
		Binary: "kimi",
		FallbackPaths: func(homeDir string) []string {
			if strings.TrimSpace(homeDir) == "" {
				return nil
			}
			return []string{filepath.Join(homeDir, ".kimi-code", "bin", "kimi")}
		},
		BuildCommand: func(p harness.WakePayload) ([]string, string, error) {
			if len(p.Message) > maxDriverArgMessageBytes {
				return nil, "", fmt.Errorf("message size %d exceeds %d-byte CLI argument cap", len(p.Message), maxDriverArgMessageBytes)
			}
			args := []string{"--output-format", "stream-json"}
			if tid := strings.TrimSpace(p.ThreadID); tid != "" {
				if _, err := formats.ValidateNamedID("thread_id", tid, reSafeDriverThreadID); err != nil {
					return nil, "", err
				}
				args = append(args, "--session", tid)
			}
			if m := strings.TrimSpace(p.Model); m != "" {
				if _, err := formats.ValidateNamedID("model", m, reSafeDriverModelID); err != nil {
					return nil, "", err
				}
				args = append(args, "--model", m)
			}
			args = append(args, "-p", p.Message)
			return args, "", nil
		},
	}
}

// GrokDriverSpec defines headless wake turns for Grok CLI (`grok [-r <id>] -p <msg> --output-format json`).
func GrokDriverSpec() ExecDriverSpec {
	return ExecDriverSpec{
		Name:   "grok",
		Binary: "grok",
		BuildCommand: func(p harness.WakePayload) ([]string, string, error) {
			if len(p.Message) > maxDriverArgMessageBytes {
				return nil, "", fmt.Errorf("message size %d exceeds %d-byte CLI argument cap", len(p.Message), maxDriverArgMessageBytes)
			}
			args := []string{"--output-format", "json"}
			if tid := strings.TrimSpace(p.ThreadID); tid != "" {
				if _, err := formats.ValidateNamedID("thread_id", tid, reSafeDriverThreadID); err != nil {
					return nil, "", err
				}
				args = append(args, "--resume", tid)
			}
			if m := strings.TrimSpace(p.Model); m != "" {
				if _, err := formats.ValidateNamedID("model", m, reSafeDriverModelID); err != nil {
					return nil, "", err
				}
				args = append(args, "--model", m)
			}
			args = append(args, "-p", p.Message)
			return args, "", nil
		},
	}
}

// Kind returns the runtime identifier for this driver.
func (a *ExecWakeAdapter) Kind() string { return a.Spec.Name }

// Available reports whether the target CLI binary can be located on PATH or fallback paths.
func (a *ExecWakeAdapter) Available(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	return a.resolveBinary() != ""
}

// Wake executes a wake turn and converts non-OK results into an error.
func (a *ExecWakeAdapter) Wake(ctx context.Context, payload harness.WakePayload) error {
	res, err := a.WakeRich(ctx, payload)
	if err != nil {
		return err
	}
	if !res.OK {
		detail := strings.TrimSpace(res.Reason)
		if detail == "" {
			detail = strings.TrimSpace(res.Status)
		}
		if detail != "" {
			return fmt.Errorf("%s wake: %s", a.Spec.Name, redact.DLP(detail))
		}
		return fmt.Errorf("%s wake: turn did not complete", a.Spec.Name)
	}
	return nil
}

// WakeRich executes a headless turn through the uniform declarative CLI runner,
// enforcing timeout, working-directory validation, and DLP redaction on output.
func (a *ExecWakeAdapter) WakeRich(ctx context.Context, payload harness.WakePayload) (harness.WakeResult, error) {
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

	bin := a.resolveBinary()
	if bin == "" {
		return harness.WakeResult{}, fmt.Errorf("%s wake: %s binary not found", a.Spec.Name, a.Spec.Binary)
	}
	if strings.TrimSpace(payload.Message) == "" {
		return harness.WakeResult{}, fmt.Errorf("%s wake: message is required", a.Spec.Name)
	}

	workingDir := strings.TrimSpace(payload.WorkingDir)
	if workingDir != "" {
		info, err := os.Stat(workingDir)
		if err != nil || !info.IsDir() {
			return harness.WakeResult{}, fmt.Errorf("%s wake: working_dir %q must be an existing directory", a.Spec.Name, workingDir)
		}
	}

	args, stdinMsg, err := a.Spec.BuildCommand(payload)
	if err != nil {
		return harness.WakeResult{}, fmt.Errorf("%s wake: %w", a.Spec.Name, err)
	}

	var stdin io.Reader
	if stdinMsg != "" {
		stdin = strings.NewReader(stdinMsg)
	}
	runner := a.Runner
	if runner == nil {
		runner = defaultExecCommandRunner
	}

	out, runErr := runner(ctx, bin, args, stdin, workingDir)
	res := parseExecDriverOutput(out, strings.TrimSpace(payload.ThreadID), runErr)
	if runErr != nil {
		detail := strings.TrimSpace(res.Reason)
		if detail != "" {
			return res, fmt.Errorf("%s wake: %w: %s", a.Spec.Name, runErr, detail)
		}
		return res, fmt.Errorf("%s wake: %w", a.Spec.Name, runErr)
	}
	return res, nil
}

func (a *ExecWakeAdapter) resolveBinary() string {
	lp := a.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	if bin, err := lp(a.Spec.Binary); err == nil && strings.TrimSpace(bin) != "" {
		return strings.TrimSpace(bin)
	}
	if a.Spec.FallbackPaths != nil {
		for _, candidate := range a.Spec.FallbackPaths(a.HomeDir) {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

func defaultExecCommandRunner(ctx context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin = stdin
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	return cmd.CombinedOutput()
}

type driverJSONEnvelope struct {
	OK        *bool  `json:"ok"`
	IsError   bool   `json:"is_error"`
	Status    string `json:"status"`
	SessionID string `json:"session_id"`
	Session   string `json:"sessionId"`
	ThreadID  string `json:"thread_id"`
	Thread    string `json:"threadId"`
	Result    string `json:"result"`
	Said      string `json:"said"`
	Response  string `json:"response"`
	Text      string `json:"text"`
	Content   string `json:"content"`
	Reason    string `json:"reason"`
	Error     string `json:"error"`
}

func parseExecDriverOutput(raw []byte, defaultThreadID string, cmdErr error) harness.WakeResult {
	scrubbed := strings.TrimSpace(redact.DLP(string(raw)))
	if scrubbed == "" {
		res := harness.WakeResult{
			OK:       cmdErr == nil,
			ThreadID: defaultThreadID,
		}
		if cmdErr != nil {
			res.Status = "failed"
		} else {
			res.Status = "completed"
		}
		return res
	}

	// Support both single JSON object output (claude, opencode, grok) and JSONL streams (kimi).
	var lastEnv driverJSONEnvelope
	parsedAny := false
	var lastThread, lastSaid, lastReason string

	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) == 1 || bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		var whole driverJSONEnvelope
		if err := json.Unmarshal(bytes.TrimSpace(raw), &whole); err == nil {
			lastEnv = whole
			parsedAny = true
			lastThread = firstNonEmptyStr(whole.SessionID, whole.Session, whole.ThreadID, whole.Thread)
			lastSaid = firstNonEmptyStr(whole.Result, whole.Said, whole.Response, whole.Text, whole.Content)
			lastReason = firstNonEmptyStr(whole.Reason, whole.Error)
		}
	}
	if !parsedAny {
		for _, line := range lines {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				continue
			}
			var env driverJSONEnvelope
			if err := json.Unmarshal(trimmed, &env); err != nil {
				continue
			}
			parsedAny = true
			lastEnv = env
			if tid := firstNonEmptyStr(env.SessionID, env.Session, env.ThreadID, env.Thread); tid != "" {
				lastThread = tid
			}
			if said := firstNonEmptyStr(env.Result, env.Said, env.Response, env.Text, env.Content); said != "" {
				lastSaid = said
			}
			if reason := firstNonEmptyStr(env.Reason, env.Error); reason != "" {
				lastReason = reason
			}
		}
	}

	if !parsedAny {
		res := harness.WakeResult{
			OK:       cmdErr == nil,
			ThreadID: defaultThreadID,
		}
		if cmdErr != nil {
			res.Status = "failed"
			res.Reason = scrubbed
		} else {
			res.Status = "completed"
			res.Said = scrubbed
		}
		return res
	}

	threadID := firstNonEmptyStr(lastThread, defaultThreadID)
	ok := cmdErr == nil && !lastEnv.IsError
	if lastEnv.OK != nil && !*lastEnv.OK {
		ok = false
	}
	status := strings.TrimSpace(lastEnv.Status)
	if status == "" {
		if ok {
			status = "completed"
		} else {
			status = "failed"
		}
	}
	reason := strings.TrimSpace(redact.DLP(lastReason))
	if !ok && reason == "" {
		reason = scrubbed
	}
	return harness.WakeResult{
		OK:       ok,
		Status:   status,
		ThreadID: threadID,
		Reason:   reason,
		Said:     strings.TrimSpace(redact.DLP(lastSaid)),
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
