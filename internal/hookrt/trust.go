package hookrt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	defaultLifecycleHookTimeoutSeconds = 5
	maxLifecycleHookTimeoutSeconds     = 10
	trustedLifecycleHooksFilename      = "trusted-lifecycle-hooks.json"
)

type trustedLifecycleHooksLedger struct {
	Version int               `json:"version"`
	Repos   map[string]string `json:"repos"`
}

// TrustLedgerPath returns the machine-local 0600 lifecycle hook trust ledger path under dataDir.
func TrustLedgerPath(dataDir string) string {
	return filepath.Join(strings.TrimSpace(dataDir), trustedLifecycleHooksFilename)
}

// HasLifecycleHooks reports whether cfg declares at least one lifecycle hook across any event.
func HasLifecycleHooks(cfg *formats.LifecycleHooksConfig) bool {
	return CountLifecycleHooks(cfg) > 0
}

// CountLifecycleHooks returns the total number of lifecycle hooks declared across all 4 events.
func CountLifecycleHooks(cfg *formats.LifecycleHooksConfig) int {
	if cfg == nil {
		return 0
	}
	return len(cfg.SessionStart) + len(cfg.PreToolUse) + len(cfg.PostToolUse) + len(cfg.Stop)
}

// ValidateLifecycleHooks validates all 4 event lists in cfg, enforcing strict argv
// (non-empty argv[0], no NUL/control bytes), bounded timeout_seconds (1..10),
// valid on_failure (""|"block"|"warn"), and non-empty matcher on pre_tool_use.
func ValidateLifecycleHooks(cfg *formats.LifecycleHooksConfig) error {
	if cfg == nil {
		return nil
	}
	events := []struct {
		field          string
		specs          []formats.LifecycleHookSpec
		requireMatcher bool
	}{
		{field: "session_start", specs: cfg.SessionStart, requireMatcher: false},
		{field: "pre_tool_use", specs: cfg.PreToolUse, requireMatcher: true},
		{field: "post_tool_use", specs: cfg.PostToolUse, requireMatcher: false},
		{field: "stop", specs: cfg.Stop, requireMatcher: false},
	}
	for _, ev := range events {
		for i, spec := range ev.specs {
			name := strings.TrimSpace(spec.Name)
			if name == "" || hasControlChar(name) {
				return fmt.Errorf("%s[%d]: invalid hook name", ev.field, i)
			}
			if len(spec.Argv) == 0 || strings.TrimSpace(spec.Argv[0]) == "" {
				return fmt.Errorf("%s[%d] (%s): argv[0] is required", ev.field, i, name)
			}
			for j, arg := range spec.Argv {
				if arg == "" {
					return fmt.Errorf("%s[%d] (%s): argv[%d] must not be empty", ev.field, i, name, j)
				}
				if hasControlChar(arg) {
					return fmt.Errorf("%s[%d] (%s): argv[%d] contains control characters", ev.field, i, name, j)
				}
			}
			if spec.TimeoutSeconds < 0 || spec.TimeoutSeconds > maxLifecycleHookTimeoutSeconds {
				return fmt.Errorf("%s[%d] (%s): timeout_seconds must be 1..%d", ev.field, i, name, maxLifecycleHookTimeoutSeconds)
			}
			onFailure := strings.TrimSpace(spec.OnFailure)
			switch onFailure {
			case "", "block", "warn":
			default:
				return fmt.Errorf("%s[%d] (%s): invalid on_failure %q (must be block or warn)", ev.field, i, name, spec.OnFailure)
			}
			matcher := strings.TrimSpace(spec.Matcher)
			if hasControlChar(matcher) {
				return fmt.Errorf("%s[%d] (%s): matcher contains control characters", ev.field, i, name)
			}
			if ev.requireMatcher {
				if matcher == "" || !hasValidMatcherToken(matcher) {
					return fmt.Errorf("%s[%d] (%s): matcher is required", ev.field, i, name)
				}
			}
		}
	}
	return nil
}

// LifecycleHooksDigest computes the deterministic canonical SHA-256 digest of cfg.
func LifecycleHooksDigest(cfg *formats.LifecycleHooksConfig) (string, error) {
	if err := ValidateLifecycleHooks(cfg); err != nil {
		return "", err
	}
	var norm formats.LifecycleHooksConfig
	if cfg != nil {
		norm.SessionStart = normalizeLifecycleSpecs(cfg.SessionStart)
		norm.PreToolUse = normalizeLifecycleSpecs(cfg.PreToolUse)
		norm.PostToolUse = normalizeLifecycleSpecs(cfg.PostToolUse)
		norm.Stop = normalizeLifecycleSpecs(cfg.Stop)
	}
	return formats.CanonicalHash(norm)
}

func normalizeLifecycleSpecs(specs []formats.LifecycleHookSpec) []formats.LifecycleHookSpec {
	if len(specs) == 0 {
		return nil
	}
	out := make([]formats.LifecycleHookSpec, len(specs))
	for i, s := range specs {
		timeout := s.TimeoutSeconds
		if timeout <= 0 {
			timeout = defaultLifecycleHookTimeoutSeconds
		}
		onFailure := strings.TrimSpace(s.OnFailure)
		if onFailure == "" {
			onFailure = "warn"
		}
		argv := make([]string, len(s.Argv))
		copy(argv, s.Argv)
		out[i] = formats.LifecycleHookSpec{
			Name:           strings.TrimSpace(s.Name),
			Argv:           argv,
			Matcher:        strings.TrimSpace(s.Matcher),
			TimeoutSeconds: timeout,
			OnFailure:      onFailure,
		}
	}
	return out
}

func canonicalRepoKey(repoRoot string) (string, error) {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return "", fmt.Errorf("repo root is required")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	if resolved, err := paths.EvalExistingPrefix(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

// RecordTrustedLifecycleHooks pins the canonical SHA-256 digest of repoRoot's lifecycle_hooks
// in <dataDir>/trusted-lifecycle-hooks.json (0600, atomic CAS write, symlinks rejected).
func RecordTrustedLifecycleHooks(dataDir, repoRoot string, cfg *formats.LifecycleHooksConfig) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", fmt.Errorf("trust ledger data dir is required")
	}
	digest, err := LifecycleHooksDigest(cfg)
	if err != nil {
		return "", err
	}
	repoKey, err := canonicalRepoKey(repoRoot)
	if err != nil {
		return "", err
	}
	ledgerPath := TrustLedgerPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, ledgerPath); err != nil {
		return "", fmt.Errorf("trust ledger %s: %w", ledgerPath, err)
	}
	snap, err := atomicfile.ReadSnapshot(ledgerPath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", ledgerPath, err)
	}
	ledger := trustedLifecycleHooksLedger{Version: 1, Repos: map[string]string{}}
	if snap.Exists && len(strings.TrimSpace(string(snap.Bytes))) > 0 {
		if err := json.Unmarshal(snap.Bytes, &ledger); err != nil {
			return "", fmt.Errorf("parse %s: %w", ledgerPath, err)
		}
		if ledger.Version != 1 {
			return "", fmt.Errorf("unsupported lifecycle hook trust ledger version %d in %s", ledger.Version, ledgerPath)
		}
		if ledger.Repos == nil {
			ledger.Repos = map[string]string{}
		}
	}
	if !HasLifecycleHooks(cfg) {
		delete(ledger.Repos, repoKey)
	} else {
		ledger.Repos[repoKey] = digest
	}
	out, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	if err := atomicfile.WriteAtomic(ledgerPath, out, 0o600, atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
	}); err != nil {
		return "", fmt.Errorf("write %s: %w", ledgerPath, err)
	}
	return digest, nil
}

// VerifyTrustedLifecycleHooks checks whether repoRoot's effective lifecycle_hooks match
// the pinned digest in <dataDir>/trusted-lifecycle-hooks.json, failing closed on missing,
// tampered, version-mismatched, or symlinked ledger files.
func VerifyTrustedLifecycleHooks(dataDir, repoRoot string, cfg *formats.LifecycleHooksConfig) (bool, string, error) {
	digest, err := LifecycleHooksDigest(cfg)
	if err != nil {
		return false, "", err
	}
	if !HasLifecycleHooks(cfg) {
		return true, digest, nil
	}
	if strings.TrimSpace(dataDir) == "" {
		return false, digest, nil
	}
	repoKey, err := canonicalRepoKey(repoRoot)
	if err != nil {
		return false, digest, err
	}
	ledgerPath := TrustLedgerPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, ledgerPath); err != nil {
		return false, digest, fmt.Errorf("trust ledger %s: %w", ledgerPath, err)
	}
	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, digest, nil
		}
		return false, digest, fmt.Errorf("read trust ledger: %w", err)
	}
	var ledger trustedLifecycleHooksLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return false, digest, fmt.Errorf("parse trust ledger: %w", err)
	}
	if ledger.Version != 1 {
		return false, digest, fmt.Errorf("unsupported lifecycle hook trust ledger version %d", ledger.Version)
	}
	pinned := strings.TrimSpace(ledger.Repos[repoKey])
	return pinned != "" && pinned == digest, digest, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasValidMatcherToken(matcher string) bool {
	for _, part := range strings.Split(matcher, "|") {
		if strings.TrimSpace(part) != "" {
			return true
		}
	}
	return false
}
