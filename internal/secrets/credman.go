package secrets

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CredmanResolver resolves `credman:<target>` references via Windows Credential Manager.
type CredmanResolver struct {
	Exec    func(ctx context.Context, target string) ([]byte, error)
	Timeout time.Duration
}

// NewCredmanResolver constructs a CredmanResolver with a 3s timeout.
func NewCredmanResolver(execFn func(ctx context.Context, target string) ([]byte, error)) *CredmanResolver {
	if execFn == nil {
		execFn = defaultCredmanExec
	}
	return &CredmanResolver{
		Exec:    execFn,
		Timeout: defaultOSVaultTimeout,
	}
}

func (c *CredmanResolver) Scheme() string { return "credman" }

func parseCredmanRef(ref string) (string, error) {
	target, ok := strings.CutPrefix(ref, "credman:")
	if !ok {
		return "", fmt.Errorf("malformed credman reference")
	}
	target = strings.TrimSpace(target)
	if target == "" || strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\r\n") {
		return "", fmt.Errorf("malformed credman reference (expected credman:<target>)")
	}
	return target, nil
}

func (c *CredmanResolver) Check(ctx context.Context, name, ref string) CheckResult {
	if _, err := c.Resolve(ctx, ref); err != nil {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: err.Error(),
			Hint:   fmt.Sprintf("store the secret in Windows Credential Manager or switch to file:/bws:/env.%s", name),
		}
	}
	return CheckResult{
		Name:  name,
		Ref:   ref,
		State: StateMet,
	}
}

func (c *CredmanResolver) Resolve(ctx context.Context, ref string) (string, error) {
	target, err := parseCredmanRef(ref)
	if err != nil {
		return "", err
	}
	execFn := c.Exec
	if execFn == nil {
		execFn = defaultCredmanExec
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultOSVaultTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := execFn(tctx, target)
	if err != nil {
		if errors.Is(tctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("credman lookup timed out after %s", timeout)
		}
		return "", err
	}
	val := strings.TrimRight(string(out), "\r\n")
	if val == "" {
		return "", fmt.Errorf("credman secret for %s is empty", target)
	}
	return val, nil
}
