package gitgate

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// ManagedHooks lists the git hook scripts installed under .githooks/.
var ManagedHooks = []string{"pre-commit", "commit-msg", "pre-push"}

// InstallOptions controls non-clobbering behavior for git-gate hook installation.
type InstallOptions struct {
	Force         bool   // overwrite modified custom hooks (still writes 0600 backup first)
	Stage         bool   // explicitly git-add / update-index --chmod=+x tracked shims
	ChainExisting bool   // preserve custom pre-commit/pre-push hooks as .githooks/<hook>.legacy and register argv in .opskit.yaml
	BackupDir     string // optional centralized backup directory (<data-dir>/backups)
}

// ChainedHook describes an existing custom hook preserved for execution via policy commands.
type ChainedHook struct {
	Hook       string
	Name       string
	LegacyPath string
	Argv       []string
}

// InstallReport summarizes what InstallWithOptions inspected and changed.
type InstallReport struct {
	PreviousHooksPath string
	ExistingGitHooks  []string // non-sample hooks found in .git/hooks/
	WrittenHooks      []string
	UnchangedHooks    []string
	StagedHooks       []string
	ChainedHooks      []ChainedHook
	OpskitYAMLUpdated bool
	MissingOpskitYAML bool
}

// RenderHookShim returns the canonical opskit POSIX shim script for hookName.
func RenderHookShim(opskitBin, hookName string) string {
	bin := strings.TrimSpace(opskitBin)
	if bin == "" {
		bin = "opskit"
	}
	if bin == "opskit" {
		return fmt.Sprintf("#!/bin/sh\nPATH=\"$PATH:$HOME/.local/bin:$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin\"\nexec \"opskit\" git-gate %s \"$@\"\n", hookName)
	}
	return fmt.Sprintf("#!/bin/sh\nexec %q git-gate %s \"$@\"\n", bin, hookName)
}

// IsManagedShimContent reports whether raw matches opskit's standard shim for hookName
// (with zero extra custom repo commands appended or prepended).
func IsManagedShimContent(raw []byte, opskitBin, hookName string) bool {
	norm := strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	expectedDefault := strings.TrimSpace(RenderHookShim("opskit", hookName))
	if norm == expectedDefault {
		return true
	}
	if strings.TrimSpace(opskitBin) != "" && opskitBin != "opskit" {
		if norm == strings.TrimSpace(RenderHookShim(opskitBin, hookName)) {
			return true
		}
	}
	return false
}

// Install writes POSIX shell shims into <repoRoot>/.githooks/{pre-commit,commit-msg,pre-push}
// refusing to clobber modified custom hooks by default, configures core.hooksPath=.githooks,
// and updates tracked index exec bits when present.
func Install(repoRoot, opskitBin string) error {
	_, err := InstallWithOptions(repoRoot, opskitBin, InstallOptions{Stage: true})
	return err
}

// InstallWithOptions installs opskit git-gate shims with non-clobbering safety,
// pre-flight inspection of core.hooksPath and .git/hooks/*, and opt-in staging.
func InstallWithOptions(repoRoot, opskitBin string, opts InstallOptions) (InstallReport, error) {
	var rep InstallReport
	if strings.TrimSpace(repoRoot) == "" {
		return rep, fmt.Errorf("git-gate install: repository root is required")
	}
	bin := strings.TrimSpace(opskitBin)
	if bin == "" {
		bin = "opskit"
	}

	if prevCmd := exec.Command("git", "-C", repoRoot, "config", "--get", "core.hooksPath"); prevCmd != nil {
		if out, err := prevCmd.Output(); err == nil {
			rep.PreviousHooksPath = strings.TrimSpace(string(out))
		}
	}
	if commonDir, ok, cerr := repos.ResolveGitCommonDir(repoRoot); cerr == nil && ok {
		for _, h := range ManagedHooks {
			gitHookPath := filepath.Join(commonDir, "hooks", h)
			if info, err := os.Lstat(gitHookPath); err == nil && !info.IsDir() {
				rep.ExistingGitHooks = append(rep.ExistingGitHooks, ".git/hooks/"+h)
			}
		}
	}

	hooksDir := filepath.Join(repoRoot, ".githooks")
	if err := paths.RejectSymlinks(repoRoot, hooksDir); err != nil {
		return rep, fmt.Errorf("git-gate install: %w", err)
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return rep, fmt.Errorf("create .githooks dir: %w", err)
	}

	// Pre-flight check: refuse symlinks and refuse to overwrite modified/custom hooks unless --force or --chain-existing is set.
	type hookToChain struct {
		hook       string
		legacyPath string
		legacyRel  string
		raw        []byte
		argv       []string
	}
	var customHooks []string
	var pendingChains []hookToChain
	for _, h := range ManagedHooks {
		p := filepath.Join(hooksDir, h)
		if err := paths.RejectSymlinks(repoRoot, p); err != nil {
			return rep, fmt.Errorf("git-gate install: %w", err)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return rep, fmt.Errorf("read %s: %w", p, err)
		}
		if len(bytes.TrimSpace(raw)) > 0 && !IsManagedShimContent(raw, bin, h) {
			if opts.ChainExisting && (h == "pre-commit" || h == "pre-push") {
				legacyRel := filepath.ToSlash(filepath.Join(".githooks", h+".legacy"))
				legacyPath := filepath.Join(hooksDir, h+".legacy")
				if err := paths.RejectSymlinks(repoRoot, legacyPath); err != nil {
					return rep, fmt.Errorf("git-gate install: %w", err)
				}
				if _, lerr := os.Lstat(legacyPath); lerr == nil && !opts.Force {
					return rep, fmt.Errorf("refusing to overwrite existing chained hook %s (pass --force to replace)", legacyRel)
				}
				trimmedRaw := bytes.TrimLeft(raw, "\xef\xbb\xbf")
				argv := []string{"sh", "./" + legacyRel}
				if bytes.HasPrefix(trimmedRaw, []byte("#!")) {
					argv = []string{"./" + legacyRel}
				}
				pendingChains = append(pendingChains, hookToChain{
					hook:       h,
					legacyPath: legacyPath,
					legacyRel:  legacyRel,
					raw:        raw,
					argv:       argv,
				})
				continue
			}
			customHooks = append(customHooks, fmt.Sprintf(".githooks/%s", h))
		}
	}
	if len(customHooks) > 0 && !opts.Force {
		return rep, fmt.Errorf("refusing to overwrite modified hook(s) %s; migrate custom commands into .opskit.yaml `policy.pre_commit_commands` / `policy.pre_push_commands` (or pass `--chain-existing` / run `opskit adopt`), or pass `--force` to overwrite with a 0600 backup", strings.Join(customHooks, ", "))
	}

	var managedRel []string
	for _, ch := range pendingChains {
		legacySnap, err := atomicfile.ReadSnapshot(ch.legacyPath)
		if err != nil {
			return rep, fmt.Errorf("snapshot %s: %w", ch.legacyPath, err)
		}
		if err := atomicfile.WriteAtomic(ch.legacyPath, ch.raw, 0o755, atomicfile.WriteOptions{
			CheckCAS:       true,
			ExpectedSHA256: legacySnap.SHA256,
			Backup:         legacySnap.Exists,
			BackupDir:      opts.BackupDir,
		}); err != nil {
			return rep, fmt.Errorf("write %s: %w", ch.legacyPath, err)
		}
		if err := os.Chmod(ch.legacyPath, 0o755); err != nil {
			return rep, fmt.Errorf("chmod %s: %w", ch.legacyPath, err)
		}
		managedRel = append(managedRel, ch.legacyRel)
		rep.ChainedHooks = append(rep.ChainedHooks, ChainedHook{
			Hook:       ch.hook,
			Name:       "legacy-" + ch.hook,
			LegacyPath: ch.legacyRel,
			Argv:       append([]string(nil), ch.argv...),
		})
	}
	if len(rep.ChainedHooks) > 0 {
		updated, missing, err := registerChainedHooksInOpskitYAML(repoRoot, rep.ChainedHooks, opts.BackupDir)
		if err != nil {
			return rep, err
		}
		rep.OpskitYAMLUpdated = updated
		rep.MissingOpskitYAML = missing
	}

	for _, h := range ManagedHooks {
		p := filepath.Join(hooksDir, h)
		if err := paths.RejectSymlinks(repoRoot, p); err != nil {
			return rep, fmt.Errorf("git-gate install: %w", err)
		}
		shim := RenderHookShim(bin, h)
		snap, err := atomicfile.ReadSnapshot(p)
		if err != nil {
			return rep, fmt.Errorf("snapshot %s: %w", p, err)
		}
		rel := filepath.ToSlash(filepath.Join(".githooks", h))
		if snap.Exists && bytes.Equal(atomicfile.NormalizeLF(snap.Bytes), atomicfile.NormalizeLF([]byte(shim))) {
			rep.UnchangedHooks = append(rep.UnchangedHooks, rel)
		} else {
			writeOpts := atomicfile.WriteOptions{
				CheckCAS:       true,
				ExpectedSHA256: snap.SHA256,
				Backup:         snap.Exists && len(bytes.TrimSpace(snap.Bytes)) > 0 && !hookWasChained(rep.ChainedHooks, h),
				BackupDir:      opts.BackupDir,
			}
			if err := atomicfile.WriteAtomic(p, []byte(shim), 0o755, writeOpts); err != nil {
				return rep, fmt.Errorf("write %s: %w", p, err)
			}
			rep.WrittenHooks = append(rep.WrittenHooks, rel)
		}
		if err := os.Chmod(p, 0o755); err != nil {
			return rep, fmt.Errorf("chmod %s: %w", p, err)
		}
		managedRel = append(managedRel, rel)
	}

	cmd := exec.Command("git", "-C", repoRoot, "config", "core.hooksPath", ".githooks")
	if out, err := cmd.CombinedOutput(); err != nil {
		return rep, fmt.Errorf("git config core.hooksPath: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	if opts.Stage {
		for _, rel := range managedRel {
			addCmd := exec.Command("git", "-C", repoRoot, "add", "--", rel)
			if out, err := addCmd.CombinedOutput(); err != nil {
				return rep, fmt.Errorf("git add -- %s: %w (%s)", rel, err, strings.TrimSpace(string(out)))
			}
			chmodCmd := exec.Command("git", "-C", repoRoot, "update-index", "--chmod=+x", rel)
			if out, err := chmodCmd.CombinedOutput(); err != nil {
				return rep, fmt.Errorf("git update-index --chmod=+x %s: %w (%s)", rel, err, strings.TrimSpace(string(out)))
			}
			rep.StagedHooks = append(rep.StagedHooks, rel)
		}
	}
	return rep, nil
}

func hookWasChained(chained []ChainedHook, hook string) bool {
	for _, c := range chained {
		if c.Hook == hook {
			return true
		}
	}
	return false
}

func registerChainedHooksInOpskitYAML(repoRoot string, chained []ChainedHook, backupDir string) (updated bool, missing bool, err error) {
	opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
	if rerr := paths.RejectSymlinks(repoRoot, opskitPath); rerr != nil {
		return false, false, fmt.Errorf("git-gate install: %w", rerr)
	}
	snap, err := atomicfile.ReadSnapshot(opskitPath)
	if err != nil {
		return false, false, fmt.Errorf("read %s: %w", opskitPath, err)
	}
	if !snap.Exists {
		return false, true, nil
	}
	cfg, err := formats.LoadOpskitYAML(snap.Bytes)
	if err != nil {
		return false, false, fmt.Errorf("parse %s: %w", opskitPath, err)
	}
	nextBytes := snap.Bytes
	for _, ch := range chained {
		seqKey := "pre_commit_commands"
		var existing []formats.PreCommitCommandSpec
		if ch.Hook == "pre-push" {
			seqKey = "pre_push_commands"
			if cfg.Policy != nil {
				existing = cfg.Policy.PrePushCommands
			}
		} else if cfg.Policy != nil {
			existing = cfg.Policy.PreCommitCommands
		}
		already := false
		for _, spec := range existing {
			if spec.Name == ch.Name || equalStringSlices(spec.Argv, ch.Argv) {
				already = true
				break
			}
		}
		if already {
			continue
		}
		patched, err := formats.UpsertYAMLSequenceItemByKey(
			nextBytes,
			[]string{"policy"},
			seqKey,
			"name",
			ch.Name,
			formats.PreCommitCommandSpec{Name: ch.Name, Argv: ch.Argv},
			[]string{"name", "argv"},
		)
		if err != nil {
			return false, false, fmt.Errorf("patch %s (%s): %w", opskitPath, seqKey, err)
		}
		nextBytes = patched
		updated = true
	}
	if !updated {
		return false, false, nil
	}
	if _, err := formats.LoadOpskitYAML(nextBytes); err != nil {
		return false, false, fmt.Errorf("validate patched %s: %w", opskitPath, err)
	}
	if err := atomicfile.WriteAtomic(opskitPath, nextBytes, 0o600, atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         true,
		BackupDir:      backupDir,
	}); err != nil {
		return false, false, fmt.Errorf("write %s: %w", opskitPath, err)
	}
	return true, false, nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
