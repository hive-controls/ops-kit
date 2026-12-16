package hermes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
)

const maxCLIArgMessageBytes = 24000

var (
	_ harness.WakeAdapter     = (*WakeAdapter)(nil)
	_ harness.RichWakeAdapter = (*WakeAdapter)(nil)
)

// CommandRunner executes the Hermes CLI command with optional stdin and working directory.
type CommandRunner func(ctx context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error)

// WakeAdapter delivers push-wake messages to a local Hermes agent or target channel.
type WakeAdapter struct {
	GOOS      string
	LookPath  func(string) (string, error)
	LookupEnv func(string) (string, bool)
	Runner    CommandRunner
}

// NewWakeAdapter constructs a Hermes WakeAdapter using exec.LookPath and os/exec.
func NewWakeAdapter() *WakeAdapter {
	return &WakeAdapter{
		GOOS:      runtime.GOOS,
		LookPath:  exec.LookPath,
		LookupEnv: os.LookupEnv,
		Runner:    defaultWakeRunner,
	}
}

// Kind returns the wake adapter identifier.
func (w *WakeAdapter) Kind() string { return adapterName }

// Available reports whether the hermes CLI binary is reachable on PATH.
func (w *WakeAdapter) Available(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	return w.resolveBinary() != ""
}

// Wake delivers payload.Message to Hermes and maps non-OK results or failures to an error.
func (w *WakeAdapter) Wake(ctx context.Context, payload harness.WakePayload) error {
	res, err := w.WakeRich(ctx, payload)
	if err != nil {
		return err
	}
	if !res.OK {
		detail := strings.TrimSpace(res.Reason)
		if detail == "" {
			detail = strings.TrimSpace(res.Status)
		}
		if detail != "" {
			return fmt.Errorf("hermes wake: %s", redact.DLP(detail))
		}
		return fmt.Errorf("hermes wake: turn did not complete")
	}
	return nil
}

// WakeRich delivers payload.Message via `hermes send -t <target> -f -` (stdin) when Target is
// specified, or `hermes [-p <profile>] --accept-hooks -z -- <message>` when Target is empty.
func (w *WakeAdapter) WakeRich(ctx context.Context, payload harness.WakePayload) (harness.WakeResult, error) {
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
		return harness.WakeResult{}, fmt.Errorf("hermes wake: hermes binary not found")
	}

	if strings.TrimSpace(payload.Message) == "" {
		return harness.WakeResult{}, fmt.Errorf("hermes wake: message is required")
	}

	if payload.Profile != "" {
		if err := ValidateSafeID("profile", payload.Profile); err != nil {
			return harness.WakeResult{}, fmt.Errorf("hermes wake: %w", err)
		}
	}
	if payload.Target != "" {
		if err := ValidateSafeID("target", payload.Target); err != nil {
			return harness.WakeResult{}, fmt.Errorf("hermes wake: %w", err)
		}
	}

	var args []string
	var stdin io.Reader

	if payload.Target != "" {
		args = []string{"send", "-t", payload.Target, "-f", "-"}
		stdin = strings.NewReader(payload.Message)
	} else {
		if len(payload.Message) > maxCLIArgMessageBytes {
			return harness.WakeResult{}, fmt.Errorf(
				"hermes wake: message size %d bytes exceeds %d-byte CLI argument cap (specify target to stream via stdin -f - or shorten message)",
				len(payload.Message), maxCLIArgMessageBytes,
			)
		}
		if payload.Profile != "" {
			args = append(args, "-p", payload.Profile)
		}
		args = append(args, "--accept-hooks", "-z", "--", payload.Message)
	}

	runner := w.Runner
	if runner == nil {
		runner = defaultWakeRunner
	}

	out, err := runner(ctx, bin, args, stdin, payload.WorkingDir)
	scrubbed := strings.TrimSpace(redact.DLP(string(out)))
	if err != nil {
		res := harness.WakeResult{
			OK:     false,
			Status: "failed",
			Reason: scrubbed,
		}
		if scrubbed != "" {
			return res, fmt.Errorf("hermes wake: %w: %s", err, scrubbed)
		}
		return res, fmt.Errorf("hermes wake: %w", err)
	}

	return parseHermesResult(scrubbed), nil
}

// ValidateSafeID enforces ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ for profile and target names.
func ValidateSafeID(field, val string) error {
	return formats.ValidateStrictSlug(field, val)
}

func (w *WakeAdapter) resolveBinary() string {
	lp := w.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	bin, err := lp("hermes")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(bin)
}

func defaultWakeRunner(ctx context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error) {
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

type hermesJSONOutput struct {
	OK       *bool  `json:"ok"`
	Status   string `json:"status"`
	ThreadID string `json:"thread_id"`
	Thread   string `json:"threadId"`
	Reason   string `json:"reason"`
	Error    string `json:"error"`
	Said     string `json:"said"`
	Response string `json:"response"`
	Text     string `json:"text"`
}

func parseHermesResult(scrubbed string) harness.WakeResult {
	if strings.HasPrefix(scrubbed, "{") {
		var parsed hermesJSONOutput
		if err := json.Unmarshal([]byte(scrubbed), &parsed); err == nil {
			tid := parsed.ThreadID
			if tid == "" {
				tid = parsed.Thread
			}
			said := parsed.Said
			if said == "" {
				said = parsed.Response
			}
			if said == "" {
				said = parsed.Text
			}
			reason := parsed.Reason
			if reason == "" {
				reason = parsed.Error
			}
			status := parsed.Status
			ok := status == "" || status == "completed" || status == "ok"
			if parsed.OK != nil {
				ok = *parsed.OK
			}
			if status == "" && ok {
				status = "completed"
			}
			return harness.WakeResult{
				OK:       ok,
				Status:   status,
				ThreadID: tid,
				Reason:   reason,
				Said:     said,
			}
		}
	}
	return harness.WakeResult{
		OK:     true,
		Status: "completed",
		Said:   scrubbed,
	}
}
