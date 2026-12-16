// Package gitgate implements Layer 2 local git hook enforcement for
// pre-commit (staged-only secrets/symlinks/blobs), commit-msg, and pre-push.
package gitgate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

const (
	// MaxStagedBlobBytes limits single staged blob size to 5 MiB.
	MaxStagedBlobBytes = 5 * 1024 * 1024
	zeroSHA            = "0000000000000000000000000000000000000000"
	rulePreCommit      = policy.RuleGitGatePreCommit
	rulePrePush        = policy.RuleGitGatePrePush
)

// PreCommitOptions configures trust-ledger resolution, environment sanitization,
// and repo-scoped skill lock prefixes for RunPreCommitWithOptions.
type PreCommitOptions struct {
	DataDir           string
	ExtraStripEnvKeys []string
	SkillPrefixes     []string
}

// RunPreCommit validates staged index entries, optional protected-branch commit guard,
// and trusted strict-argv policy.pre_commit_commands using the default machine data directory.
func RunPreCommit(repoRoot, overridesDir string) error {
	dataDir, _ := paths.Default().DataDir()
	return RunPreCommitWithOptions(repoRoot, overridesDir, PreCommitOptions{DataDir: dataDir})
}

// RunPreCommitWithOptions runs pre-commit enforcement with explicit trust-ledger,
// env-sanitization, and repo skill-prefix options.
func RunPreCommitWithOptions(repoRoot, overridesDir string, opts PreCommitOptions) error {
	cfg, err := loadRepoConfig(repoRoot)
	if err != nil {
		return err
	}
	pol, approval := repoPolicy(opts.DataDir, repoRoot, cfg)
	if pol.GitGate != nil && !*pol.GitGate {
		return nil
	}
	if err := runPreCommit(repoRoot, overridesDir, cfg, pol, approval, opts); err != nil {
		return fmt.Errorf("%w%s", err, gateApprovalNote(approval, policy.WeakenGitGateOff))
	}
	return nil
}

// repoPolicy is the repository's policy with every weakening no human approved removed (see ApplyPolicyApproval).
func repoPolicy(dataDir, repoRoot string, cfg formats.OpskitConfig) (formats.PolicyConfig, PolicyApproval) {
	var pol formats.PolicyConfig
	if cfg.Policy != nil {
		pol = *cfg.Policy
	}
	return ApplyPolicyApproval(dataDir, repoRoot, pol)
}

func runPreCommit(repoRoot, overridesDir string, cfg formats.OpskitConfig, pol formats.PolicyConfig, approval PolicyApproval, opts PreCommitOptions) error {
	// Optional protected-branch commit guard runs BEFORE len(staged)==0 so `git commit --allow-empty`
	// on main/master is blocked cleanly as well. Its override is checked here and consumed only after every
	// other check below has passed, so a commit blocked later never spends it.
	var pending policy.Pending
	if pol.BlockCommitOnProtected && !pol.AllowDirectMain {
		if branch, ok := currentBranchName(repoRoot); ok && isProtectedBranch(branch, pol) {
			actionKey := "commit:" + branch
			p, missing := checkGateOverrides(overridesDir, []policy.OverrideNeed{{RuleID: rulePreCommit, ActionKey: actionKey, ScopeRoot: repoRoot}})
			if len(missing) > 0 {
				return fmt.Errorf("git-gate pre-commit blocked direct commit on protected branch %q (create a feature branch; %s)%s",
					branch, policy.OverrideInstruction(rulePreCommit, actionKey, repoRoot), gateApprovalNote(approval, policy.WeakenAllowDirectMain))
			}
			pending = p
		}
	}
	if err := runPreCommitChecks(repoRoot, cfg, pol, opts); err != nil {
		return err
	}
	return commitGateOverrides("pre-commit", pending)
}

// checkGateOverrides reports which overrides a hook run needs are present, consuming nothing.
func checkGateOverrides(overridesDir string, needs []policy.OverrideNeed) (policy.Pending, []policy.OverrideNeed) {
	if strings.TrimSpace(overridesDir) == "" {
		return policy.Pending{}, needs
	}
	return policy.CheckOverrides(overridesDir, needs)
}

// commitGateOverrides consumes the overrides a hook run relied on, all or none, once every other check passed.
func commitGateOverrides(hook string, p policy.Pending) error {
	if _, err := p.Commit(); err != nil {
		return fmt.Errorf("git-gate %s: the override could not be used: %w", hook, err)
	}
	return nil
}

func runPreCommitChecks(repoRoot string, cfg formats.OpskitConfig, pol formats.PolicyConfig, opts PreCommitOptions) error {
	staged, totalStaged, err := listStagedChanges(repoRoot)
	if err != nil {
		return err
	}
	if totalStaged == 0 {
		return nil
	}

	if len(staged) > 0 {
		modes, err := listStagedModes(repoRoot)
		if err != nil {
			return err
		}

		terms, _, err := ResolveTerms(paths.Default(), repoRoot, cfg.PublicRepo)
		if err != nil {
			return fmt.Errorf("git-gate pre-commit refused: private terms list unavailable: %w", err)
		}

		var ignorePatterns []string
		if !cfg.PublicRepo && len(pol.DenylistIgnore) > 0 {
			ignorePatterns = denylist.ExpandLocalSkillIgnorePatterns(pol.DenylistIgnore, opts.SkillPrefixes)
		}

		for i, rel := range staged {
			if terms.Match(rel) {
				return fmt.Errorf("git-gate pre-commit blocked staged path #%d [literal]: path matches a private term (path withheld)", i+1)
			}
			if modes[rel] == "120000" {
				return fmt.Errorf("git-gate pre-commit blocked staged symlink %q (git symlinks are prohibited)", rel)
			}
			if isBlockedSecretPath(rel, pol.ExtraSecretPaths) {
				return fmt.Errorf("git-gate pre-commit blocked secret-bearing path %q", rel)
			}

			size, err := stagedBlobSize(repoRoot, rel)
			if err != nil {
				return err
			}
			if size > MaxStagedBlobBytes {
				return fmt.Errorf("git-gate pre-commit blocked oversized staged file %q (%d bytes > %d cap)", rel, size, MaxStagedBlobBytes)
			}

			raw, err := readStagedBlob(repoRoot, rel)
			if err != nil {
				return err
			}
			if bytes.IndexByte(raw, 0) >= 0 && terms.MatchBinary(raw) {
				// Files with a NUL byte get private terms only, as in the push scan.
				return fmt.Errorf("git-gate pre-commit blocked %s [literal]: binary or UTF-16 file matches a private term (value withheld)", rel)
			}
			findings := denylist.ScanBytesWithOptions(rel, raw, denylist.Options{
				StrictCredentials:  true,
				AllowAIAttribution: pol.AllowAIAttribution,
				Terms:              terms,
			})
			ignored := len(ignorePatterns) > 0 && denylist.MatchIgnorePath(rel, ignorePatterns)
			for _, f := range findings {
				if !ignored || denylist.IsCredentialScrub(f.Scrub) {
					return fmt.Errorf("git-gate pre-commit blocked %s:%d [%s]: %s", f.File, f.Line, f.Scrub, f.Message)
				}
			}
		}
	}

	if len(pol.PreCommitCommands) == 0 {
		return nil
	}
	if err := verifyRepoHookPhaseTrust("pre-commit", PhasePreCommit, opts.DataDir, repoRoot, pol.PreCommitCommands, pol.PrePushCommands); err != nil {
		return err
	}
	return runTrustedHookCommands("pre-commit", repoRoot, pol.PreCommitCommands, opts.ExtraStripEnvKeys)
}

func verifyRepoHookPhaseTrust(hookName, phase, dataDir, repoRoot string, cmds, counterpartCmds []formats.PreCommitCommandSpec) error {
	if len(cmds) == 0 {
		return nil
	}
	trusted, _, err := VerifyTrustedHookPhase(dataDir, repoRoot, phase, cmds, counterpartCmds)
	if err != nil {
		return fmt.Errorf("git-gate %s: verify trusted commands: %w", hookName, err)
	}
	if trusted {
		return nil
	}
	section := "policy.pre_commit_commands"
	if phase == PhasePrePush {
		section = "policy.pre_push_commands"
	}
	var preview []string
	for _, c := range cmds {
		preview = append(preview, fmt.Sprintf("  - [%s] %s: %q", phase, c.Name, c.Argv))
	}
	return fmt.Errorf("git-gate %s blocked untrusted %s in .opskit.yaml:\n%s\nInspect .opskit.yaml and run `opskit git-gate trust` from an interactive terminal to approve",
		hookName, section, strings.Join(preview, "\n"))
}

func runTrustedHookCommands(hookName, repoRoot string, cmds []formats.PreCommitCommandSpec, extraStripEnvKeys []string) error {
	if len(cmds) == 0 {
		return nil
	}
	childEnv := envclean.Sanitize(os.Environ(), extraStripEnvKeys)
	for _, spec := range cmds {
		timeoutSec := spec.TimeoutSeconds
		if timeoutSec <= 0 {
			timeoutSec = defaultPreCommitCmdTimeoutSeconds
		} else if timeoutSec > maxPreCommitCmdTimeoutSeconds {
			timeoutSec = maxPreCommitCmdTimeoutSeconds
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
		cmd := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
		cmd.Dir = repoRoot
		cmd.Env = childEnv
		cmd.WaitDelay = 500 * time.Millisecond
		out, runErr := cmd.CombinedOutput()
		cancel()
		if runErr != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return fmt.Errorf("git-gate %s command %q timed out after %ds", hookName, spec.Name, timeoutSec)
			}
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return fmt.Errorf("git-gate %s command %q failed: %v\n%s", hookName, spec.Name, runErr, msg)
			}
			return fmt.Errorf("git-gate %s command %q failed: %v", hookName, spec.Name, runErr)
		}
	}
	return nil
}

func currentBranchName(repoRoot string) (string, bool) {
	cmd := exec.Command("git", "-C", repoRoot, "symbolic-ref", "--short", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	branch := strings.TrimSpace(string(out))
	if branch == "" {
		return "", false
	}
	return branch, true
}

func isProtectedBranch(branch string, pol formats.PolicyConfig) bool {
	if branch == "main" || branch == "master" {
		return true
	}
	for _, b := range pol.ProtectedBranches {
		if strings.TrimPrefix(strings.TrimSpace(b), "refs/heads/") == branch {
			return true
		}
	}
	return false
}

// RunCommitMsg checks the staged commit message file for prohibited AI trailers and credentials.
func RunCommitMsg(repoRoot, msgPath string) error {
	cfg, err := loadRepoConfig(repoRoot)
	if err != nil {
		return err
	}
	dataDir, _ := paths.Default().DataDir()
	pol, approval := repoPolicy(dataDir, repoRoot, cfg)
	if pol.GitGate != nil && !*pol.GitGate {
		return nil
	}
	if err := runCommitMsg(repoRoot, msgPath, cfg, pol); err != nil {
		return fmt.Errorf("%w%s", err, gateApprovalNote(approval, policy.WeakenGitGateOff))
	}
	return nil
}

func runCommitMsg(repoRoot, msgPath string, cfg formats.OpskitConfig, pol formats.PolicyConfig) error {
	if strings.TrimSpace(msgPath) == "" {
		return fmt.Errorf("git-gate commit-msg: commit message file path is required")
	}
	raw, err := os.ReadFile(msgPath)
	if err != nil {
		return fmt.Errorf("read commit message %s: %w", msgPath, err)
	}
	terms, _, err := ResolveTerms(paths.Default(), repoRoot, cfg.PublicRepo)
	if err != nil {
		return fmt.Errorf("git-gate commit-msg refused: private terms list unavailable: %w", err)
	}
	if findings := denylist.ScanBytesWithOptions("COMMIT_EDITMSG", raw, denylist.Options{
		StrictCredentials:  true,
		AllowAIAttribution: pol.AllowAIAttribution,
		Terms:              terms,
		IgnoreMarker:       true,
	}); len(findings) > 0 {
		return fmt.Errorf("git-gate commit-msg blocked line %d [%s]: %s", findings[0].Line, findings[0].Scrub, findings[0].Message)
	}
	return nil
}

// PrePushOptions configures trust-ledger resolution and environment sanitization for RunPrePushWithOptions.
type PrePushOptions struct {
	DataDir           string
	ExtraStripEnvKeys []string
	RemoteName        string   // the remote name the hook received (its local tracking refs hint at a public default branch)
	RemoteURL         string   // the URL the hook received; asked (ls-remote) which commits the remote already has, only when a scan runs
	SkillPrefixes     []string // repo-scoped skill lock prefixes for policy.denylist_ignore expansion
}

// RunPrePush inspects git pre-push stdin updates using the default machine data directory.
func RunPrePush(repoRoot, overridesDir string, stdin io.Reader) error {
	dataDir, _ := paths.Default().DataDir()
	return RunPrePushWithOptions(repoRoot, overridesDir, stdin, PrePushOptions{DataDir: dataDir})
}

// RunPrePushWithOptions inspects git pre-push stdin updates, blocks protected branch deletion
// and direct pushes when allow_direct_main is false unless a single-use override exists,
// and runs trusted strict-argv policy.pre_push_commands once per push when at least one ref
// update is present on stdin.
func RunPrePushWithOptions(repoRoot, overridesDir string, stdin io.Reader, opts PrePushOptions) error {
	cfg, err := loadRepoConfig(repoRoot)
	if err != nil {
		return err
	}
	pol, approval := repoPolicy(opts.DataDir, repoRoot, cfg)
	if err := runPrePush(repoRoot, overridesDir, stdin, cfg, pol, approval, opts); err != nil {
		return fmt.Errorf("%w%s", err, gateApprovalNote(approval, policy.WeakenGitGateOff))
	}
	return nil
}

func runPrePush(repoRoot, overridesDir string, stdin io.Reader, cfg formats.OpskitConfig, pol formats.PolicyConfig, approval PolicyApproval, opts PrePushOptions) error {
	// Read the pushed refs once: the protected-branch loop and the privacy scan both need them.
	var updates []PushUpdate
	if stdin != nil {
		rawUpdates, err := io.ReadAll(stdin)
		if err != nil {
			return err
		}
		updates = parsePushUpdates(rawUpdates)
		stdin = bytes.NewReader(rawUpdates)
	}
	if pol.GitGate != nil && !*pol.GitGate {
		// The repository can opt out of the other checks, not out of the private list.
		return scanPushPrivacy(repoRoot, cfg, updates, opts, true)
	}

	protected := map[string]bool{
		"main":   true,
		"master": true,
	}
	for _, b := range pol.ProtectedBranches {
		norm := strings.TrimPrefix(strings.TrimSpace(b), "refs/heads/")
		if norm != "" {
			protected[norm] = true
		}
	}

	hasRefUpdate := false
	var needs []policy.OverrideNeed
	blocked := map[policy.OverrideNeed]string{}
	if stdin != nil {
		scanner := bufio.NewScanner(stdin)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			hasRefUpdate = true
			localSHA := fields[1]
			remoteRef := fields[2]
			if !strings.HasPrefix(remoteRef, "refs/heads/") {
				continue
			}
			branch := strings.TrimPrefix(remoteRef, "refs/heads/")
			if !protected[branch] {
				continue
			}

			actionKind := "push"
			if localSHA == zeroSHA {
				actionKind = "delete"
			} else if pol.AllowDirectMain {
				continue
			}

			actionKey := actionKind + ":" + branch
			what := "direct push to"
			if actionKind == "delete" {
				what = "deleting"
			}
			need := policy.OverrideNeed{RuleID: rulePrePush, ActionKey: actionKey, ScopeRoot: repoRoot}
			if _, dup := blocked[need]; !dup {
				needs = append(needs, need)
			}
			note := ""
			if actionKind == "push" {
				note = gateApprovalNote(approval, policy.WeakenAllowDirectMain)
			}
			blocked[need] = fmt.Sprintf("git-gate pre-push blocked %s protected branch %q (%s)%s",
				what, branch, policy.OverrideInstruction(rulePrePush, actionKey, repoRoot), note)
		}
		if err := scanner.Err(); err != nil {
			return err
		}
	}

	// Every protected ref needs its own override; all are checked before anything runs and consumed only after
	// the privacy scan and the trusted pre_push_commands pass, so a push blocked by a later ref, by what it
	// publishes, or by a failing command spends none.
	pending, missing := checkGateOverrides(overridesDir, needs)
	if len(missing) > 0 {
		msgs := make([]string, len(missing))
		for i, need := range missing {
			msgs[i] = blocked[need]
		}
		return errors.New(strings.Join(msgs, "\n"))
	}
	if err := scanPushPrivacy(repoRoot, cfg, updates, opts, false); err != nil {
		return err
	}
	if hasRefUpdate && len(pol.PrePushCommands) > 0 {
		if err := verifyRepoHookPhaseTrust("pre-push", PhasePrePush, opts.DataDir, repoRoot, pol.PrePushCommands, pol.PreCommitCommands); err != nil {
			return err
		}
		if err := runTrustedHookCommands("pre-push", repoRoot, pol.PrePushCommands, opts.ExtraStripEnvKeys); err != nil {
			return err
		}
	}
	return commitGateOverrides("pre-push", pending)
}

func loadRepoConfig(repoRoot string) (formats.OpskitConfig, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return formats.OpskitConfig{}, nil
	}
	p := filepath.Join(repoRoot, ".opskit.yaml")
	if err := paths.RejectSymlinks(repoRoot, p); err != nil {
		return formats.OpskitConfig{}, fmt.Errorf("read %s: %w", p, err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return formats.OpskitConfig{}, nil
		}
		return formats.OpskitConfig{}, fmt.Errorf("read %s: %w", p, err)
	}
	cfg, err := formats.LoadOpskitYAML(raw)
	if err != nil {
		return formats.OpskitConfig{}, fmt.Errorf("load %s: %w", p, err)
	}
	return cfg, nil
}

// IsCanonicalHooksPath reports whether git core.hooksPath resolves to <repoRoot>/.githooks.
func IsCanonicalHooksPath(repoRoot, rawHooksPath string) bool {
	trimmed := strings.TrimSpace(rawHooksPath)
	if trimmed == "" || strings.TrimSpace(repoRoot) == "" {
		return false
	}
	norm := filepath.FromSlash(strings.ReplaceAll(trimmed, `\`, `/`))
	if filepath.Clean(norm) == ".githooks" {
		return true
	}
	target := norm
	if !filepath.IsAbs(target) {
		target = filepath.Join(repoRoot, target)
	}
	expected := filepath.Join(repoRoot, ".githooks")
	return pathsEqualCanonical(target, expected)
}

func pathsEqualCanonical(a, b string) bool {
	absA, err := filepath.Abs(a)
	if err != nil {
		absA = filepath.Clean(a)
	}
	absB, err := filepath.Abs(b)
	if err != nil {
		absB = filepath.Clean(b)
	}
	ca, err := paths.EvalExistingPrefix(absA)
	if err != nil {
		ca = absA
	}
	cb, err := paths.EvalExistingPrefix(absB)
	if err != nil {
		cb = absB
	}
	return strings.EqualFold(filepath.Clean(ca), filepath.Clean(cb))
}

func isBlockedSecretPath(rel string, extra []string) bool {
	if paths.IsSecretPath(rel) {
		return true
	}
	norm := strings.ToLower(path.Clean(filepath.ToSlash(rel)))
	for _, pat := range extra {
		pNorm := strings.ToLower(path.Clean(strings.ReplaceAll(strings.TrimSpace(pat), `\`, `/`)))
		if pNorm == "" {
			continue
		}
		if norm == pNorm || strings.HasSuffix(norm, "/"+pNorm) {
			return true
		}
		if ok, _ := path.Match(pNorm, path.Base(norm)); ok {
			return true
		}
	}
	return false
}

func listStagedChanges(repoRoot string) (nonDeleted []string, total int, err error) {
	out, err := exec.Command("git", "-C", repoRoot, "diff", "--cached", "--name-status", "--no-renames", "-z").Output()
	if err != nil {
		return nil, 0, fmt.Errorf("git diff --cached: %w", err)
	}
	tokens := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(tokens); i += 2 {
		status := string(tokens[i])
		file := string(tokens[i+1])
		if status == "" || file == "" {
			continue
		}
		total++
		if strings.HasPrefix(status, "D") {
			continue
		}
		nonDeleted = append(nonDeleted, file)
	}
	return nonDeleted, total, nil
}

func listStagedModes(repoRoot string) (map[string]string, error) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "--stage", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files --stage: %w", err)
	}
	modes := map[string]string{}
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		meta, file, ok := strings.Cut(string(entry), "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) >= 1 {
			modes[file] = fields[0]
		}
	}
	return modes, nil
}

func stagedBlobSize(repoRoot, rel string) (int64, error) {
	out, err := exec.Command("git", "-C", repoRoot, "cat-file", "-s", ":"+rel).Output()
	if err != nil {
		return 0, fmt.Errorf("git cat-file -s :%s: %w", rel, err)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse staged blob size for %s: %w", rel, err)
	}
	return n, nil
}

func readStagedBlob(repoRoot, rel string) ([]byte, error) {
	out, err := exec.Command("git", "-C", repoRoot, "show", ":"+rel).Output()
	if err != nil {
		return nil, fmt.Errorf("git show :%s: %w", rel, err)
	}
	return out, nil
}
