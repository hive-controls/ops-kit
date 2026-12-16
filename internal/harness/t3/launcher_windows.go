//go:build windows

package t3

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

const (
	winDetachedProcess       = 0x00000008
	winCreateNewProcessGroup = 0x00000200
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
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winDetachedProcess | winCreateNewProcessGroup,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("t3 desktop launch: %w", err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
