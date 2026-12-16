//go:build darwin

package secrets

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func defaultKeychainExec(ctx context.Context, service, account string) ([]byte, error) {
	args := []string{"find-generic-password", "-w", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", args...)
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("macOS security CLI not found")
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			stderrMsg := strings.TrimSpace(string(exitErr.Stderr))
			if exitErr.ExitCode() == 36 || strings.Contains(strings.ToLower(stderrMsg), "interaction is not allowed") {
				return nil, fmt.Errorf("keychain locked or ACL denied for %s (run `security unlock-keychain` or store with `-T /usr/bin/security`)", service)
			}
			if exitErr.ExitCode() == 44 || strings.Contains(strings.ToLower(stderrMsg), "could not be found") {
				return nil, fmt.Errorf("keychain item not found for service %s", service)
			}
		}
		return nil, fmt.Errorf("keychain lookup failed for service %s", service)
	}
	return out, nil
}
