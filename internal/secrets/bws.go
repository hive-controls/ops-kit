package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const DefaultBWSTimeout = 3 * time.Second

// BWSResolver resolves `bws:<uuid>` references via Bitwarden Secrets Manager (`bws`).
type BWSResolver struct {
	Exec           func(ctx context.Context, args ...string) ([]byte, error)
	ExecWithEnv    func(ctx context.Context, extraEnv []string, args ...string) ([]byte, error)
	LookupEnv      func(string) (string, bool)
	BootstrapToken func(ctx context.Context) (string, error)
	ResolveBinary  func() string
	Timeout        time.Duration

	mu               sync.Mutex
	cachedBootstrap  string
	bootstrapLoading bool
	bootstrapDone    chan struct{}
}

// NewBWSResolver returns a BWSResolver with a 3s timeout, WaitDelay guard, fallback
// binary probing (for minimal-PATH LaunchAgents/GUI MCP hosts), and injectable command runner.
func NewBWSResolver(execFn func(ctx context.Context, args ...string) ([]byte, error), lookup func(string) (string, bool)) *BWSResolver {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	r := &BWSResolver{
		Exec:          execFn,
		LookupEnv:     lookup,
		ResolveBinary: defaultResolveBWSBinary,
		Timeout:       DefaultBWSTimeout,
	}
	if execFn == nil {
		r.ExecWithEnv = func(ctx context.Context, extraEnv []string, args ...string) ([]byte, error) {
			bin := "bws"
			if r.ResolveBinary != nil {
				if resolved := strings.TrimSpace(r.ResolveBinary()); resolved != "" {
					bin = resolved
				}
			}
			cmd := exec.CommandContext(ctx, bin, args...)
			cmd.WaitDelay = 500 * time.Millisecond
			if len(extraEnv) > 0 {
				cmd.Env = mergeEnv(os.Environ(), extraEnv)
			}
			return cmd.Output()
		}
	}
	return r
}

func defaultResolveBWSBinary() string {
	if found, err := exec.LookPath("bws"); err == nil && strings.TrimSpace(found) != "" {
		return found
	}
	home, _ := os.UserHomeDir()
	var candidates []string
	if runtime.GOOS == "windows" {
		if home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".local", "bin", "bws.exe"),
				filepath.Join(home, "scoop", "shims", "bws.exe"),
			)
		}
	} else {
		if home != "" {
			candidates = append(candidates, filepath.Join(home, ".local", "bin", "bws"))
		}
		candidates = append(candidates, "/opt/homebrew/bin/bws", "/usr/local/bin/bws")
	}
	for _, c := range candidates {
		info, err := os.Stat(c)
		if err == nil && !info.IsDir() {
			return c
		}
	}
	return "bws"
}

func mergeEnv(base, extra []string) []string {
	out := append([]string(nil), base...)
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		prefix := k + "="
		replaced := false
		for i, existing := range out {
			if runtime.GOOS == "windows" {
				if len(existing) >= len(prefix) && strings.EqualFold(existing[:len(prefix)], prefix) {
					out[i] = kv
					replaced = true
					break
				}
			} else if strings.HasPrefix(existing, prefix) {
				out[i] = kv
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, kv)
		}
	}
	return out
}

// Invalidate clears any cached BWS_ACCESS_TOKEN bootstrap value so the next Resolve
// re-fetches from the configured OS vault or secret file.
func (b *BWSResolver) Invalidate(_ string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cachedBootstrap = ""
	b.mu.Unlock()
}

func (b *BWSResolver) Scheme() string { return "bws" }

func (b *BWSResolver) resolveBootstrapToken(ctx context.Context) (string, error) {
	if b.BootstrapToken == nil {
		return "", nil
	}
	for {
		b.mu.Lock()
		if b.cachedBootstrap != "" {
			tok := b.cachedBootstrap
			b.mu.Unlock()
			return tok, nil
		}
		if !b.bootstrapLoading {
			b.bootstrapLoading = true
			done := make(chan struct{})
			b.bootstrapDone = done
			b.mu.Unlock()

			tok, err := b.BootstrapToken(ctx)
			tok = strings.TrimSpace(tok)

			b.mu.Lock()
			if err == nil && tok != "" {
				b.cachedBootstrap = tok
			}
			b.bootstrapLoading = false
			close(done)
			b.bootstrapDone = nil
			b.mu.Unlock()

			if err != nil {
				return "", err
			}
			return tok, nil
		}
		done := b.bootstrapDone
		b.mu.Unlock()

		select {
		case <-done:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

func (b *BWSResolver) Check(ctx context.Context, name, ref string) CheckResult {
	id, ok := strings.CutPrefix(ref, "bws:")
	trimmed := strings.TrimSpace(id)
	if !ok || trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: "malformed bws reference (expected bws:<uuid>)",
			Hint:   fmt.Sprintf("opskit equip secret %s bws:<uuid>", name),
		}
	}
	if _, err := b.Resolve(ctx, ref); err != nil {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: err.Error(),
			Hint:   "ensure bws is installed and BWS_ACCESS_TOKEN is set or configured via keychain:/credman:/file: in equip.yaml",
		}
	}
	return CheckResult{
		Name:  name,
		Ref:   ref,
		State: StateMet,
	}
}

func (b *BWSResolver) Resolve(ctx context.Context, ref string) (string, error) {
	id, ok := strings.CutPrefix(ref, "bws:")
	trimmed := strings.TrimSpace(id)
	if !ok || trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("malformed bws reference")
	}

	var extraEnv []string
	usedBootstrap := false
	token, exists := b.LookupEnv("BWS_ACCESS_TOKEN")
	if !exists || strings.TrimSpace(token) == "" {
		bootTok, bootErr := b.resolveBootstrapToken(ctx)
		if bootErr != nil {
			return "", fmt.Errorf("BWS_ACCESS_TOKEN bootstrap failed: %v", bootErr)
		}
		if strings.TrimSpace(bootTok) == "" {
			return "", fmt.Errorf("BWS_ACCESS_TOKEN is not set (offline/unauthenticated)")
		}
		usedBootstrap = true
		extraEnv = []string{"BWS_ACCESS_TOKEN=" + bootTok}
	}

	timeout := b.Timeout
	if timeout <= 0 {
		timeout = DefaultBWSTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		out []byte
		err error
	)
	if b.ExecWithEnv != nil {
		out, err = b.ExecWithEnv(tctx, extraEnv, "secret", "get", trimmed, "--output", "json")
	} else if b.Exec != nil {
		out, err = b.Exec(tctx, "secret", "get", trimmed, "--output", "json")
	} else {
		return "", fmt.Errorf("bws executor is not configured")
	}
	if err != nil {
		if errors.Is(tctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("bws secret lookup timed out after %s", timeout)
		}
		if errors.Is(err, exec.ErrNotFound) {
			return "", fmt.Errorf("bws CLI not found on PATH")
		}
		if usedBootstrap {
			// Clear cached bootstrap token on non-timeout CLI failure in case it rotated.
			b.Invalidate(ref)
		}
		return "", fmt.Errorf("bws secret lookup failed")
	}

	var payload struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(out, &payload); err != nil {
		return "", fmt.Errorf("bws returned malformed JSON payload")
	}
	if payload.Value == "" {
		return "", fmt.Errorf("bws secret value is empty")
	}
	return payload.Value, nil
}
