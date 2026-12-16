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
	"github.com/hive-controls/ops-kit/internal/proctree"
)

func runGitGate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit git-gate <install|trust|pre-commit|commit-msg|pre-push|scan-commits|scan-text> [args]")
		return 2
	}
	sub := args[0]
	if sub == "help" || sub == "-h" || sub == "--help" {
		fmt.Fprintln(stdout, "usage: opskit git-gate <install|trust|pre-commit|commit-msg|pre-push|scan-commits|scan-text> [flags]")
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
	if err := fs.Parse(args[1:]); err != nil {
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
		return runGitGateTrustWithDeps(repoRoot, dataDir, func() bool { return isStdinTTY(stdin) }, proctree.InspectAncestry, stdout, stderr)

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
	isTTYFn func() bool,
	inspectAncestry func() ([]proctree.Ancestor, error),
	stdout, stderr io.Writer,
) int {
	if isTTYFn == nil || !isTTYFn() {
		fmt.Fprintln(stderr, "opskit git-gate trust: interactive terminal (TTY) required; autonomous non-interactive trust approval is denied")
		return 1
	}
	if inspectAncestry != nil {
		chain, err := inspectAncestry()
		if err != nil {
			fmt.Fprintf(stderr, "opskit git-gate trust: process ancestry check failed: %v\n", err)
			return 1
		}
		if isAgent, who := proctree.IsAgentAncestor(chain); isAgent {
			fmt.Fprintf(stderr, "opskit git-gate trust: refused invocation under autonomous harness ancestor %q\n", who)
			return 1
		}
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

func loadEquipSecretNames(resolver paths.Resolver) ([]string, error) {
	equipPath, err := resolver.EquipPath()
	if err != nil {
		return nil, fmt.Errorf("resolve equip.yaml path: %w", err)
	}
	return envclean.EquipSecretKeys(equipPath)
}
