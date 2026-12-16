package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

func runGitGate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit git-gate <install|trust|pre-commit|commit-msg|pre-push|scan-commits|scan-text> [args]")
		return 2
	}
	sub := args[0]
	if sub == "help" || sub == "-h" || sub == "--help" {
		fmt.Fprintln(stdout, "usage: opskit git-gate <install|trust [--policy]|pre-commit|commit-msg|pre-push|scan-commits|scan-text> [flags]")
		return 0
	}
	switch sub {
	case "scan-commits":
		return runGitGateScanCommits(args[1:], stdout, stderr)
	case "scan-text":
		return runGitGateScanText(args[1:], stdin, stdout, stderr)
	}

	fs := flag.NewFlagSet("git-gate "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root (defaults to detected git repo root)")
	forceFlag := fs.Bool("force", false, "overwrite modified .githooks/* files with a 0600 backup (install only)")
	stageFlag := fs.Bool("stage", false, "update tracked git index exec bits for .githooks/* (install only)")
	chainExistingFlag := fs.Bool("chain-existing", false, "preserve custom .githooks/{pre-commit,pre-push} as .legacy and register argv in .opskit.yaml (install only)")
	policyFlag := fs.Bool("policy", false, "approve the settings of the repository's .opskit.yaml that switch part of the policy floor off (trust only)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *policyFlag && sub != "trust" {
		fmt.Fprintln(stderr, "opskit git-gate: --policy is a flag of 'git-gate trust'")
		return 2
	}

	repoRoot := strings.TrimSpace(*repoFlag)
	if repoRoot == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit git-gate: %v\n", err)
			return 1
		}
		found, ok := findRepoRoot(wd)
		if !ok {
			found = wd
		}
		repoRoot = found
	}

	resolver := paths.Default()
	homeDir, _ := resolver.Home()
	dataDir, _ := resolver.DataDir()
	overridesDir := ""
	if homeDir != "" {
		overridesDir = filepath.Join(homeDir, ".opskit")
	}

	switch sub {
	case "install":
		backupDir := ""
		if dataDir != "" {
			backupDir = filepath.Join(dataDir, "backups")
		}
		rep, err := gitgate.InstallWithOptions(repoRoot, "opskit", gitgate.InstallOptions{
			Force:         *forceFlag,
			Stage:         *stageFlag,
			ChainExisting: *chainExistingFlag,
			BackupDir:     backupDir,
		})
		if err != nil {
			fmt.Fprintf(stderr, "opskit git-gate install: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "installed .githooks and core.hooksPath=.githooks in %s (written=%d unchanged=%d)\n",
			repoRoot, len(rep.WrittenHooks), len(rep.UnchangedHooks))
		if len(rep.ChainedHooks) > 0 {
			for _, ch := range rep.ChainedHooks {
				fmt.Fprintf(stdout, "chained: %s -> %s (argv=%q)\n", ch.Hook, ch.LegacyPath, ch.Argv)
			}
			if rep.MissingOpskitYAML {
				fmt.Fprintln(stdout, "note: .opskit.yaml not found; run 'opskit enroll' and register the chained legacy hook commands under policy")
			} else if rep.OpskitYAMLUpdated {
				fmt.Fprintln(stdout, "next: run interactive 'opskit git-gate trust' from a terminal before committing so the newly registered chained hooks are trusted")
			}
		}
		if rep.PreviousHooksPath != "" && rep.PreviousHooksPath != ".githooks" {
			fmt.Fprintf(stdout, "note: replaced previous core.hooksPath=%q\n", rep.PreviousHooksPath)
		}
		if len(rep.ExistingGitHooks) > 0 {
			fmt.Fprintf(stdout, "note: existing hooks in %s are now bypassed by core.hooksPath=.githooks\n", strings.Join(rep.ExistingGitHooks, ", "))
		}
		if !*stageFlag && len(rep.WrittenHooks) > 0 {
			fmt.Fprintln(stdout, "next: review and stage with `git add .githooks` (and ensure `opskit` is on PATH on all machines committing to this repo)")
		}
		return 0

	case "trust":
		if *policyFlag {
			return runGitGateTrustPolicyWithDeps(repoRoot, dataDir, stdinGate(stdin), stdout, stderr)
		}
		return runGitGateTrustWithDeps(repoRoot, dataDir, stdinGate(stdin), stdout, stderr)

	case "pre-commit":
		stripKeys, err := loadEquipSecretNames(resolver)
		if err != nil {
			fmt.Fprintf(stderr, "opskit git-gate pre-commit: %v\n", err)
			return 1
		}
		if err := gitgate.RunPreCommitWithOptions(repoRoot, overridesDir, gitgate.PreCommitOptions{
			DataDir:           dataDir,
			ExtraStripEnvKeys: stripKeys,
			SkillPrefixes:     harness.RepoSkillLockPrefixes(defaultAdapters()),
		}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		return 0

	case "commit-msg":
		rest := fs.Args()
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "usage: opskit git-gate commit-msg <msg-file>")
			return 2
		}
		if err := gitgate.RunCommitMsg(repoRoot, rest[0]); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		return 0

	case "pre-push":
		stripKeys, err := loadEquipSecretNames(resolver)
		if err != nil {
			fmt.Fprintf(stderr, "opskit git-gate pre-push: %v\n", err)
			return 1
		}
		var remoteName, remoteURL string
		if rest := fs.Args(); len(rest) > 1 {
			remoteName, remoteURL = rest[0], rest[1] // the hook receives <remote-name> <remote-url>
		}
		if err := gitgate.RunPrePushWithOptions(repoRoot, overridesDir, stdin, gitgate.PrePushOptions{
			DataDir:           dataDir,
			ExtraStripEnvKeys: stripKeys,
			RemoteName:        remoteName,
			RemoteURL:         remoteURL,
			SkillPrefixes:     harness.RepoSkillLockPrefixes(defaultAdapters()),
		}); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		return 0

	default:
		fmt.Fprintf(stderr, "opskit git-gate: unknown subcommand %q\n", sub)
		return 2
	}
}

func runGitGateTrustWithDeps(
	repoRoot, dataDir string,
	gate humanGate,
	stdout, stderr io.Writer,
) int {
	if !gate.admit("git-gate trust", stderr) {
		return 1
	}

	opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
	if err := paths.RejectSymlinks(repoRoot, opskitPath); err != nil {
		fmt.Fprintf(stderr, "opskit git-gate trust: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(opskitPath)
	if err != nil {
		fmt.Fprintf(stderr, "opskit git-gate trust: read .opskit.yaml: %v\n", err)
		return 1
	}
	cfg, err := formats.LoadOpskitYAML(raw)
	if err != nil {
		fmt.Fprintf(stderr, "opskit git-gate trust: parse .opskit.yaml: %v\n", err)
		return 1
	}
	var preCommitCmds, prePushCmds []formats.PreCommitCommandSpec
	if cfg.Policy != nil {
		preCommitCmds = cfg.Policy.PreCommitCommands
		prePushCmds = cfg.Policy.PrePushCommands
	}
	grant := []string{fmt.Sprintf("trust for %d pre_commit_command(s) and %d pre_push_command(s) of %s; git-gate runs them at commit and push:", len(preCommitCmds), len(prePushCmds), repoRoot)}
	for _, c := range preCommitCmds {
		grant = append(grant, fmt.Sprintf("- pre_commit %s: %q", c.Name, c.Argv))
	}
	for _, c := range prePushCmds {
		grant = append(grant, fmt.Sprintf("- pre_push %s: %q", c.Name, c.Argv))
	}
	if !gate.confirm("git-gate trust", grant, stderr) {
		return 1
	}
	digest, err := gitgate.RecordTrustedHooksAll(dataDir, repoRoot, preCommitCmds, prePushCmds)
	if err != nil {
		fmt.Fprintf(stderr, "opskit git-gate trust: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "trusted %d pre_commit_command(s) and %d pre_push_command(s) for %s (sha256=%s)\n",
		len(preCommitCmds), len(prePushCmds), repoRoot, digest)
	for _, c := range preCommitCmds {
		fmt.Fprintf(stdout, "  - pre_commit %s: %q\n", c.Name, c.Argv)
	}
	for _, c := range prePushCmds {
		fmt.Fprintf(stdout, "  - pre_push %s: %q\n", c.Name, c.Argv)
	}
	return 0
}

// runGitGateTrustPolicyWithDeps approves, for the repository at repoRoot, every setting of its .opskit.yaml that
// switches part of the policy floor off (policy.Weakenings), replacing the earlier approval. It runs only for a human
// at a terminal and records the items only after the person typed yes to the list of what each switches off and the
// repository it applies to (humanGate). The approval is pinned to the enclosing git repository (gitgate.PolicyApprovalRoot) and covers exactly the items listed.
// With no item, any earlier approval is removed without asking.
func runGitGateTrustPolicyWithDeps(
	repoRoot, dataDir string,
	gate humanGate,
	stdout, stderr io.Writer,
) int {
	if !gate.admit("git-gate trust --policy", stderr) {
		return 1
	}
	root := gitgate.PolicyApprovalRoot(repoRoot)
	opskitPath := filepath.Join(root, ".opskit.yaml")
	var pol formats.PolicyConfig
	if err := paths.RejectSymlinks(root, opskitPath); err != nil {
		fmt.Fprintf(stderr, "opskit git-gate trust --policy: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(opskitPath)
	switch {
	case err == nil:
		cfg, perr := formats.LoadOpskitYAML(raw)
		if perr != nil {
			fmt.Fprintf(stderr, "opskit git-gate trust --policy: parse .opskit.yaml: %v\n", perr)
			return 1
		}
		if cfg.Policy != nil {
			pol = *cfg.Policy
		}
	case !os.IsNotExist(err):
		fmt.Fprintf(stderr, "opskit git-gate trust --policy: read .opskit.yaml: %v\n", err)
		return 1
	}
	items := policy.Weakenings(pol)
	if len(items) == 0 {
		if err := gitgate.RecordPolicyApproval(dataDir, root, nil); err != nil {
			fmt.Fprintf(stderr, "opskit git-gate trust --policy: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s asks for no setting that switches part of the policy floor off; any earlier approval is removed\n", opskitPath)
		return 0
	}
	grant := []string{fmt.Sprintf("approval of these settings of %s, which switch part of the policy floor off for %s and its git worktrees:", opskitPath, root)}
	for _, it := range items {
		grant = append(grant, fmt.Sprintf("- %s: %s", it, policy.WeakeningDescription(it)))
	}
	if !gate.confirm("git-gate trust --policy", grant, stderr) {
		return 1
	}
	if err := gitgate.RecordPolicyApproval(dataDir, root, items); err != nil {
		fmt.Fprintf(stderr, "opskit git-gate trust --policy: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "approved for %s: %s\n", root, strings.Join(items, ", "))
	fmt.Fprintln(stdout, "a setting added later to .opskit.yaml takes effect only after you run this command again; an approved setting that is removed and later comes back takes effect again without asking (run this command again to drop approvals the file no longer asks for)")
	return 0
}

func loadEquipSecretNames(resolver paths.Resolver) ([]string, error) {
	equipPath, err := resolver.EquipPath()
	if err != nil {
		return nil, fmt.Errorf("resolve equip.yaml path: %w", err)
	}
	return envclean.EquipSecretKeys(equipPath)
}
