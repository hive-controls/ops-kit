//go:build !windows

package t3

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

func defaultLaunchDesktop(ctx context.Context, exe string, env []string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if strings.TrimSpace(exe) == "" {
		return fmt.Errorf("t3 desktop launch: executable path is required")
	}
	cmd := exec.Command(exe)
	cmd.Env = withoutEnv(env, "ELECTRON_RUN_AS_NODE")
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("t3 desktop launch: %w", err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
