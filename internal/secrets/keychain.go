package secrets

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const defaultOSVaultTimeout = 3 * time.Second

// KeychainResolver resolves `keychain:<service>` or `keychain:<service>/<account>` references.
type KeychainResolver struct {
	Exec    func(ctx context.Context, service, account string) ([]byte, error)
	Timeout time.Duration
}

// NewKeychainResolver constructs a KeychainResolver with a 3s timeout.
func NewKeychainResolver(execFn func(ctx context.Context, service, account string) ([]byte, error)) *KeychainResolver {
	if execFn == nil {
		execFn = defaultKeychainExec
	}
	return &KeychainResolver{
		Exec:    execFn,
		Timeout: defaultOSVaultTimeout,
	}
}

func (k *KeychainResolver) Scheme() string { return "keychain" }

func parseKeychainRef(ref string) (service, account string, err error) {
	rest, ok := strings.CutPrefix(ref, "keychain:")
	if !ok {
		return "", "", fmt.Errorf("malformed keychain reference")
	}
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.ContainsAny(rest, " \t\r\n") {
		return "", "", fmt.Errorf("malformed keychain reference (expected keychain:<service>[/<account>])")
	}
	service, account, hasSlash := strings.Cut(rest, "/")
	if hasSlash {
		if strings.TrimSpace(account) == "" || strings.Contains(account, "/") {
			return "", "", fmt.Errorf("malformed keychain account segment")
		}
		if strings.HasPrefix(account, "-") {
			return "", "", fmt.Errorf("invalid keychain account starting with '-'")
		}
	}
	if strings.TrimSpace(service) == "" || strings.HasPrefix(service, "-") {
		return "", "", fmt.Errorf("invalid keychain service name")
	}
	return service, account, nil
}

func (k *KeychainResolver) Check(ctx context.Context, name, ref string) CheckResult {
	if _, err := k.Resolve(ctx, ref); err != nil {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: err.Error(),
			Hint:   fmt.Sprintf("store the secret in macOS Keychain or switch to file:/bws:/env.%s", name),
		}
	}
	return CheckResult{
		Name:  name,
		Ref:   ref,
		State: StateMet,
	}
}

func (k *KeychainResolver) Resolve(ctx context.Context, ref string) (string, error) {
	service, account, err := parseKeychainRef(ref)
	if err != nil {
		return "", err
	}
	execFn := k.Exec
	if execFn == nil {
		execFn = defaultKeychainExec
	}
	timeout := k.Timeout
	if timeout <= 0 {
		timeout = defaultOSVaultTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := execFn(tctx, service, account)
	if err != nil {
		if errors.Is(tctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("keychain lookup timed out after %s", timeout)
		}
		return "", err
	}
	val := strings.TrimRight(string(out), "\r\n")
	if val == "" {
		return "", fmt.Errorf("keychain secret for %s is empty", service)
	}
	return val, nil
}
