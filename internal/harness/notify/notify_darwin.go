//go:build darwin

package notify

import (
	"context"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/internal/redact"
)

func platformAvailable(lookPath func(string) (string, error)) bool {
	_, err := lookPath("osascript")
	return err == nil
}

func platformNotify(ctx context.Context, execFn ExecFunc, title, body string) error {
	out, err := execFn(
		ctx,
		"osascript",
		nil,
		"-e", "on run {ttl, msg}",
		"-e", "display notification msg with title ttl",
		"-e", "end run",
		"--",
		title,
		body,
	)
	if err != nil {
		detail := strings.TrimSpace(redact.DLP(string(out)))
		if detail != "" {
			return fmt.Errorf("notify darwin: %w: %s", err, detail)
		}
		return fmt.Errorf("notify darwin: %w", err)
	}
	return nil
}
