// Package notify implements Tier-2 injection-safe OS desktop notifications
// as a harness.WakeAdapter fallback when no interactive agent runtime is active.
package notify

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
)

const (
	adapterName   = "notify"
	MaxTitleRunes = 80
	MaxBodyRunes  = 200
)

var _ harness.WakeAdapter = (*Adapter)(nil)

// ExecFunc executes an OS notification helper with optional environment overrides.
type ExecFunc func(ctx context.Context, name string, env []string, args ...string) ([]byte, error)

// Adapter delivers sanitized OS desktop notifications without shell or script interpolation.
type Adapter struct {
	Exec     ExecFunc
	LookPath func(string) (string, error)
}

// New constructs a Tier-2 OS notification WakeAdapter.
func New() *Adapter {
	return &Adapter{
		Exec:     defaultExec,
		LookPath: exec.LookPath,
	}
}

// Kind returns the wake adapter identifier ("notify").
func (a *Adapter) Kind() string { return adapterName }

// Available reports whether the host OS notification utility is present.
func (a *Adapter) Available(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	lp := a.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	return platformAvailable(lp)
}

// Wake delivers payload.Message as a sanitized OS desktop notification.
func (a *Adapter) Wake(ctx context.Context, payload harness.WakePayload) error {
	return a.Notify(ctx, deriveTitle(payload), payload.Message)
}

// Notify validates, sanitizes, and dispatches an OS notification with title and body.
func (a *Adapter) Notify(ctx context.Context, title, body string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	cleanTitle, cleanBody, err := Sanitize(title, body)
	if err != nil {
		return err
	}

	execFn := a.Exec
	if execFn == nil {
		execFn = defaultExec
	}
	return platformNotify(ctx, execFn, cleanTitle, cleanBody)
}

// Sanitize scrubs secrets, strips ASCII control characters and newlines, enforces
// rune length caps (80 title / 200 body), and rejects empty notification bodies.
func Sanitize(title, body string) (string, string, error) {
	cleanBody := SanitizeText(body, MaxBodyRunes)
	if cleanBody == "" {
		return "", "", fmt.Errorf("notify: message body is empty")
	}
	cleanTitle := SanitizeText(title, MaxTitleRunes)
	if cleanTitle == "" {
		cleanTitle = "ops-kit"
	}
	return cleanTitle, cleanBody, nil
}

// SanitizeText runs DLP scrubbing, makes the text terminal-safe with
// redact.Terminal (control and format characters and newlines removed or
// replaced), trims surrounding whitespace, and caps output to maxRunes runes.
func SanitizeText(s string, maxRunes int) string {
	return redact.Terminal(redact.DLP(s), redact.TerminalOptions{MaxRunes: maxRunes})
}

func deriveTitle(payload harness.WakePayload) string {
	for _, candidate := range []string{payload.SeatID, payload.Target, payload.Repo} {
		if s := strings.TrimSpace(candidate); s != "" {
			return "ops-kit: " + s
		}
	}
	if s := strings.TrimSpace(payload.Runtime); s != "" && s != adapterName {
		return "ops-kit: " + s
	}
	return "ops-kit"
}

func defaultExec(ctx context.Context, name string, env []string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 500 * time.Millisecond
	if len(env) > 0 {
		cmd.Env = mergeEnv(os.Environ(), env)
	}
	return cmd.CombinedOutput()
}

func mergeEnv(base, overrides []string) []string {
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, entry := range overrides {
		if k, _, ok := strings.Cut(entry, "="); ok {
			overrideKeys[strings.ToUpper(k)] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		if k, _, ok := strings.Cut(entry, "="); ok {
			if _, drop := overrideKeys[strings.ToUpper(k)]; drop {
				continue
			}
		}
		out = append(out, entry)
	}
	out = append(out, overrides...)
	return out
}
