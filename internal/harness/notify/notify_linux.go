//go:build linux

package notify

import (
	"context"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/internal/redact"
)

func platformAvailable(lookPath func(string) (string, error)) bool {
	_, err := lookPath("notify-send")
	return err == nil
}

func platformNotify(ctx context.Context, execFn ExecFunc, title, body string) error {
	out, err := execFn(ctx, "notify-send", nil, "--", title, body)
	if err != nil {
		detail := strings.TrimSpace(redact.DLP(string(out)))
		if detail != "" {
			return fmt.Errorf("notify linux: %w: %s", err, detail)
		}
		return fmt.Errorf("notify linux: %w", err)
	}
	return nil
}
