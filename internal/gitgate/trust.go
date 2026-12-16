package gitgate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const (
	defaultPreCommitCmdTimeoutSeconds = 60
	maxPreCommitCmdTimeoutSeconds     = 600
	trustedHooksFilename              = "trusted-hooks.json"

	// PhasePreCommit identifies policy.pre_commit_commands in the trust ledger.
	PhasePreCommit = "pre_commit"
	// PhasePrePush identifies policy.pre_push_commands in the trust ledger.
	PhasePrePush = "pre_push"
)

type trustedPhaseDigests struct {
	PreCommit string `json:"pre_commit,omitempty"`
	PrePush   string `json:"pre_push,omitempty"`
}

type trustedHooksLedger struct {
	Version int                            `json:"version"`
	Repos   map[string]string              `json:"repos,omitempty"`
	Phases  map[string]trustedPhaseDigests `json:"phases,omitempty"`
	// PolicyWeakenings holds, per repository, the weakening items (policy.Weakenings) a human approved.
	PolicyWeakenings map[string][]string `json:"policy_weakenings,omitempty"`
}

// TrustLedgerPath returns the machine-local 0600 trust ledger path under dataDir.
func TrustLedgerPath(dataDir string) string {
	return filepath.Join(strings.TrimSpace(dataDir), trustedHooksFilename)
}

// ValidatePreCommitCommands validates strict argv command specs (no empty argv, no NUL/control bytes).
func ValidatePreCommitCommands(cmds []formats.PreCommitCommandSpec) error {
	return validateHookCommands("pre_commit_commands", cmds)
}

func validateHookCommands(fieldName string, cmds []formats.PreCommitCommandSpec) error {
	for i, c := range cmds {
		name := strings.TrimSpace(c.Name)
		if name == "" || hasControlChar(name) {
			return fmt.Errorf("%s[%d]: invalid command name", fieldName, i)
		}
		if len(c.Argv) == 0 || strings.TrimSpace(c.Argv[0]) == "" {
			return fmt.Errorf("%s[%d] (%s): argv[0] is required", fieldName, i, name)
		}
		for j, a := range c.Argv {
			if hasControlChar(a) {
				return fmt.Errorf("%s[%d] (%s): argv[%d] contains control characters", fieldName, i, name, j)
			}
		}
		if c.TimeoutSeconds < 0 || c.TimeoutSeconds > maxPreCommitCmdTimeoutSeconds {
			return fmt.Errorf("%s[%d] (%s): timeout_seconds must be 1..%d", fieldName, i, name, maxPreCommitCmdTimeoutSeconds)
		}
	}
	return nil
}

func normalizeHookCommands(cmds []formats.PreCommitCommandSpec) []formats.PreCommitCommandSpec {
	norm := make([]formats.PreCommitCommandSpec, len(cmds))
	for i, c := range cmds {
		timeout := c.TimeoutSeconds
		if timeout <= 0 {
			timeout = defaultPreCommitCmdTimeoutSeconds
		}
		argv := make([]string, len(c.Argv))
		copy(argv, c.Argv)
		norm[i] = formats.PreCommitCommandSpec{
			Name:           strings.TrimSpace(c.Name),
			Argv:           argv,
			TimeoutSeconds: timeout,
		}
	}
	return norm
}

// PreCommitCommandsDigest computes the deterministic canonical SHA-256 digest of cmds.
func PreCommitCommandsDigest(cmds []formats.PreCommitCommandSpec) (string, error) {
	if err := ValidatePreCommitCommands(cmds); err != nil {
		return "", err
	}
	return formats.CanonicalHash(normalizeHookCommands(cmds))
}

type trustedHooksPayloadV2 struct {
	Version           int                            `json:"version"`
	PreCommitCommands []formats.PreCommitCommandSpec `json:"pre_commit_commands"`
	PrePushCommands   []formats.PreCommitCommandSpec `json:"pre_push_commands"`
}

// TrustedHooksDigest computes the deterministic canonical SHA-256 digest of preCommit and prePush.
// When prePush is empty, it returns PreCommitCommandsDigest(preCommit) so existing v1 trust
// ledger entries remain valid after upgrade.
func TrustedHooksDigest(preCommit, prePush []formats.PreCommitCommandSpec) (string, error) {
	if len(prePush) == 0 {
		return PreCommitCommandsDigest(preCommit)
	}
	if err := validateHookCommands("pre_commit_commands", preCommit); err != nil {
		return "", err
	}
	if err := validateHookCommands("pre_push_commands", prePush); err != nil {
		return "", err
	}
	return formats.CanonicalHash(trustedHooksPayloadV2{
		Version:           2,
		PreCommitCommands: normalizeHookCommands(preCommit),
		PrePushCommands:   normalizeHookCommands(prePush),
	})
}

func canonicalRepoKey(repoRoot string) (string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

// canonicalTrustKeys returns the shared repository trust key (derived from the common git dir
// so linked git worktrees inherit trust for identical .opskit.yaml command digests) plus an
// optional legacy per-worktree key for backward compatibility with older trust ledgers.
func canonicalTrustKeys(repoRoot string) (primary, legacy string, err error) {
	repoKey, err := canonicalRepoKey(repoRoot)
	if err != nil {
		return "", "", err
	}
	commonDir, ok, cerr := repos.ResolveGitCommonDir(repoRoot)
	if cerr != nil || !ok || strings.TrimSpace(commonDir) == "" {
		return repoKey, "", nil
	}
	commonCanon, err := canonicalRepoKey(commonDir)
	if err != nil {
		return repoKey, "", nil
	}
	primary = commonCanon
	if filepath.Base(commonCanon) == ".git" {
		primary = filepath.Dir(commonCanon)
	}
	if primary != repoKey {
		legacy = repoKey
	}
	return primary, legacy, nil
}

type trustedHookPhasePayload struct {
	Version  int                            `json:"version"`
	Phase    string                         `json:"phase"`
	Commands []formats.PreCommitCommandSpec `json:"commands"`
}

// HookPhaseDigest computes the deterministic canonical SHA-256 digest for one hook phase.
func HookPhaseDigest(phase string, cmds []formats.PreCommitCommandSpec) (string, error) {
	switch phase {
	case PhasePreCommit:
		return PreCommitCommandsDigest(cmds)
	case PhasePrePush:
		if err := validateHookCommands("pre_push_commands", cmds); err != nil {
			return "", err
		}
		return formats.CanonicalHash(trustedHookPhasePayload{
			Version:  1,
			Phase:    PhasePrePush,
			Commands: normalizeHookCommands(cmds),
		})
	default:
		return "", fmt.Errorf("unknown hook trust phase %q", phase)
	}
}

// RecordTrustedHooks records the canonical SHA-256 digest of repoRoot's pre_commit_commands
// into <dataDir>/trusted-hooks.json (0600).
func RecordTrustedHooks(dataDir, repoRoot string, cmds []formats.PreCommitCommandSpec) (string, error) {
	return RecordTrustedHooksAll(dataDir, repoRoot, cmds, nil)
}

// RecordTrustedHooksAll records the canonical SHA-256 digests of repoRoot's pre_commit_commands
// and pre_push_commands into <dataDir>/trusted-hooks.json (0600).
func RecordTrustedHooksAll(dataDir, repoRoot string, preCommit, prePush []formats.PreCommitCommandSpec) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", fmt.Errorf("trust ledger data dir is required")
	}
	digest, err := TrustedHooksDigest(preCommit, prePush)
	if err != nil {
		return "", err
	}
	var preCommitDigest, prePushDigest string
	if len(preCommit) > 0 {
		preCommitDigest, err = HookPhaseDigest(PhasePreCommit, preCommit)
		if err != nil {
			return "", err
		}
	}
	if len(prePush) > 0 {
		prePushDigest, err = HookPhaseDigest(PhasePrePush, prePush)
		if err != nil {
			return "", err
		}
	}
	repoKey, _, err := canonicalTrustKeys(repoRoot)
	if err != nil {
		return "", err
	}
	err = updateTrustLedger(dataDir, func(ledger *trustedHooksLedger) {
		if len(preCommit) == 0 && len(prePush) == 0 {
			delete(ledger.Repos, repoKey)
			delete(ledger.Phases, repoKey)
			return
		}
		ledger.Repos[repoKey] = digest
		ledger.Phases[repoKey] = trustedPhaseDigests{
			PreCommit: preCommitDigest,
			PrePush:   prePushDigest,
		}
	})
	if err != nil {
		return "", err
	}
	return digest, nil
}

// updateTrustLedger applies change to the trust ledger under dataDir and writes it back atomically (0600, compare
// and swap, symlinks rejected). A ledger that cannot be parsed is an error, never silently replaced.
func updateTrustLedger(dataDir string, change func(*trustedHooksLedger)) error {
	if strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("trust ledger data dir is required")
	}
	ledgerPath := TrustLedgerPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, ledgerPath); err != nil {
		return fmt.Errorf("trust ledger %s: %w", ledgerPath, err)
	}
	snap, err := atomicfile.ReadSnapshot(ledgerPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", ledgerPath, err)
	}
	var ledger trustedHooksLedger
	if snap.Exists && len(strings.TrimSpace(string(snap.Bytes))) > 0 {
		if err := json.Unmarshal(snap.Bytes, &ledger); err != nil {
			return fmt.Errorf("parse %s: %w", ledgerPath, err)
		}
	}
	if ledger.Repos == nil {
		ledger.Repos = map[string]string{}
	}
	if ledger.Phases == nil {
		ledger.Phases = map[string]trustedPhaseDigests{}
	}
	if ledger.PolicyWeakenings == nil {
		ledger.PolicyWeakenings = map[string][]string{}
	}
	ledger.Version = 2
	change(&ledger)
	out, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if err := atomicfile.WriteAtomic(ledgerPath, out, 0o600, atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
	}); err != nil {
		return fmt.Errorf("write %s: %w", ledgerPath, err)
	}
	return nil
}

// readTrustLedger reads the trust ledger under dataDir; exists is false when there is none.
func readTrustLedger(dataDir string) (ledger trustedHooksLedger, exists bool, err error) {
	ledgerPath := TrustLedgerPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, ledgerPath); err != nil {
		return ledger, false, fmt.Errorf("trust ledger %s: %w", ledgerPath, err)
	}
	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		if os.IsNotExist(err) {
			return ledger, false, nil
		}
		return ledger, false, fmt.Errorf("read trust ledger: %w", err)
	}
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return ledger, false, fmt.Errorf("parse trust ledger %s: %w", ledgerPath, err)
	}
	return ledger, true, nil
}

// VerifyTrustedHookPhase checks trust independently for a single git hook phase
// (PhasePreCommit or PhasePrePush), preserving backward compatibility with legacy v1/v2 ledgers.
func VerifyTrustedHookPhase(dataDir, repoRoot, phase string, cmds, counterpartCmds []formats.PreCommitCommandSpec) (bool, string, error) {
	digest, err := HookPhaseDigest(phase, cmds)
	if err != nil {
		return false, "", err
	}
	if len(cmds) == 0 {
		return true, "", nil
	}
	if strings.TrimSpace(dataDir) == "" {
		return false, digest, nil
	}
	primaryKey, legacyKey, err := canonicalTrustKeys(repoRoot)
	if err != nil {
		return false, digest, err
	}
	ledger, exists, err := readTrustLedger(dataDir)
	if err != nil || !exists {
		return false, digest, err
	}

	keysToTry := []string{primaryKey}
	if legacyKey != "" {
		keysToTry = append(keysToTry, legacyKey)
	}
	for _, repoKey := range keysToTry {
		if ok, match := matchLedgerTrustKey(ledger, repoKey, phase, digest, cmds, counterpartCmds); ok {
			return true, match, nil
		}
	}
	return false, digest, nil
}

func matchLedgerTrustKey(ledger trustedHooksLedger, repoKey, phase, digest string, cmds, counterpartCmds []formats.PreCommitCommandSpec) (bool, string) {
	if phaseEntry, ok := ledger.Phases[repoKey]; ok {
		var pinnedPhase string
		if phase == PhasePreCommit {
			pinnedPhase = strings.TrimSpace(phaseEntry.PreCommit)
		} else {
			pinnedPhase = strings.TrimSpace(phaseEntry.PrePush)
		}
		if pinnedPhase != "" {
			return pinnedPhase == digest, digest
		}
	}

	pinnedRepo := strings.TrimSpace(ledger.Repos[repoKey])
	if pinnedRepo == "" {
		return false, digest
	}
	switch phase {
	case PhasePreCommit:
		if pinnedRepo == digest {
			return true, digest
		}
		if len(counterpartCmds) > 0 {
			if v2, err := TrustedHooksDigest(cmds, counterpartCmds); err == nil && pinnedRepo == v2 {
				return true, digest
			}
		}
	case PhasePrePush:
		if v2, err := TrustedHooksDigest(counterpartCmds, cmds); err == nil && pinnedRepo == v2 {
			return true, digest
		}
	}
	return false, digest
}

// VerifyTrustedHooks reports whether repoRoot's pre_commit_commands match the machine-local trust ledger.
func VerifyTrustedHooks(dataDir, repoRoot string, cmds []formats.PreCommitCommandSpec) (bool, string, error) {
	return VerifyTrustedHooksAll(dataDir, repoRoot, cmds, nil)
}

// VerifyTrustedHooksAll reports whether repoRoot's pre_commit_commands and pre_push_commands
// match the machine-local trust ledger.
func VerifyTrustedHooksAll(dataDir, repoRoot string, preCommit, prePush []formats.PreCommitCommandSpec) (bool, string, error) {
	digest, err := TrustedHooksDigest(preCommit, prePush)
	if err != nil {
		return false, "", err
	}
	if len(preCommit) == 0 && len(prePush) == 0 {
		return true, digest, nil
	}
	if len(preCommit) > 0 {
		ok, _, err := VerifyTrustedHookPhase(dataDir, repoRoot, PhasePreCommit, preCommit, prePush)
		if err != nil || !ok {
			return false, digest, err
		}
	}
	if len(prePush) > 0 {
		ok, _, err := VerifyTrustedHookPhase(dataDir, repoRoot, PhasePrePush, prePush, preCommit)
		if err != nil || !ok {
			return false, digest, err
		}
	}
	return true, digest, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
