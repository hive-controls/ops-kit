package t3

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
)

var _ harness.SessionStarter = (*WakeAdapter)(nil)

// StartSession starts a new T3 thread in req.WorkingDir with req.Message as its
// first message and returns its id. Unlike a wake it does not wait for the
// thread's turn (no --wait): `t3 thread start` prints the new thread's id at
// once. The folder is added as a T3 project first, as a wake into a new thread
// does; a failure there is not final, because the folder may already be one.
func (w *WakeAdapter) StartSession(ctx context.Context, req harness.StartRequest) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	bin := w.resolveBinary()
	if bin == "" {
		return "", fmt.Errorf("t3 start: T3 Code is not installed on this machine (no t3 command)")
	}
	if strings.TrimSpace(req.Message) == "" {
		return "", fmt.Errorf("t3 start: message is required")
	}
	dir := strings.TrimSpace(req.WorkingDir)
	if info, err := os.Stat(dir); dir == "" || err != nil || !info.IsDir() {
		return "", fmt.Errorf("t3 start: working folder %q is not an existing directory", dir)
	}
	provider, err := validateOptionalID("provider", req.Provider, reSafeMetaID)
	if err != nil {
		return "", fmt.Errorf("t3 start: %w", err)
	}
	model, err := validateOptionalID("model", req.Model, reSafeMetaID)
	if err != nil {
		return "", fmt.Errorf("t3 start: %w", err)
	}
	if (provider == "") != (model == "") {
		return "", fmt.Errorf("t3 start: --provider and --model go together")
	}
	title := redact.OneLine(req.Title)
	project := req.Repo
	if _, err := validateSafeID("title", project, reSafeMetaID); err != nil {
		project = "workspace"
	}
	_, _ = w.runWithOptionalLaunch(ctx, bin, []string{"project", "add", "--title", project, "--", dir}, "", dir, req.LaunchIfDown)

	args := []string{"thread", "start", "--json"}
	if title != "" {
		args = append(args, "--title", title)
	}
	if provider != "" {
		args = append(args, "--provider", provider)
	}
	if model != "" {
		args = append(args, "--model", model)
	}
	args = append(args, "--", dir, "-")
	out, err := w.runWithOptionalLaunch(ctx, bin, args, req.Message, dir, req.LaunchIfDown)
	if err != nil && ctx.Err() != nil {
		return "", fmt.Errorf("t3 start: %w: %v", harness.ErrStartUnknown, ctx.Err())
	}
	if err != nil {
		if detail := strings.TrimSpace(redact.DLP(string(out))); detail != "" {
			return "", fmt.Errorf("t3 start: %w: %s", err, detail)
		}
		return "", fmt.Errorf("t3 start: %w", err)
	}
	id := strings.TrimSpace(parseT3WakeResult(out, "", nil).ThreadID)
	if _, err := ValidThreadID(id); err != nil {
		return "", fmt.Errorf("t3 start: %w: t3 thread start answered without a thread id", harness.ErrStartUnknown)
	}
	return id, nil
}
