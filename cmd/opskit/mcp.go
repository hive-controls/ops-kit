package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func runMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root (defaults to detected repo root)")
	runtimeFlag := fs.String("runtime", "", "harness runtime identifier override")
	proxyFlag := fs.Bool("proxy", false, "run as policy-enforcing stdio proxy in front of '-- <upstream-cmd> [args...]'")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	repoRoot, err := resolveOptionalRepo(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit mcp: %v\n", err)
		return 1
	}

	resolver := paths.Default()
	if *proxyFlag {
		upArgs := fs.Args()
		if len(upArgs) == 0 {
			fmt.Fprintln(stderr, "usage: opskit mcp --proxy [--repo <dir>] -- <upstream-cmd> [args...]")
			return 2
		}
		var pol formats.PolicyConfig
		var approval gitgate.PolicyApproval
		dataDir, _ := resolver.DataDir()
		if repoRoot != "" {
			if raw, err := os.ReadFile(filepath.Join(repoRoot, ".opskit.yaml")); err == nil {
				if cfg, err := formats.LoadOpskitYAML(raw); err == nil && cfg.Policy != nil {
					pol, approval = gitgate.ApplyPolicyApproval(dataDir, repoRoot, *cfg.Policy)
				}
			}
		}
		overDir := ""
		if homeDir, err := resolver.Home(); err == nil && homeDir != "" {
			overDir = filepath.Join(homeDir, ".opskit")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := mcp.ServeProxy(ctx, mcp.ProxyOptions{
			Command:      upArgs[0],
			Args:         upArgs[1:],
			RepoRoot:     repoRoot,
			OverridesDir: overDir,
			Policy:       pol,
			Unapproved:   approval.Unapproved,
			ApprovalRoot: approval.Root,
			ApprovalErr:  approval.Err,
			DataDir:      dataDir,
		}, stdin, stdout, stderr); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(stderr, "opskit mcp --proxy: %v\n", err)
			return 1
		}
		return 0
	}
	cpClient, cpCfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
	if err != nil {
		fmt.Fprintf(stderr, "opskit mcp: %v\n", err)
		return 1
	}

	memStore, msgStore, err := openDataStores(resolver)
	if err != nil {
		fmt.Fprintf(stderr, "opskit mcp: %v\n", err)
		return 1
	}
	defer func() { _ = memStore.Close() }()
	defer func() { _ = msgStore.Close() }()

	srv := mcp.NewConfiguredServer(&mcp.ServerDeps{
		Version:        version,
		Commit:         commit,
		CLISHA256Func:  daemon.CurrentBinarySHA256,
		LookPath:       exec.LookPath,
		RepoRoot:       repoRoot,
		Runtime:        strings.TrimSpace(*runtimeFlag),
		MachineID:      cpCfg.MachineID,
		Resolver:       resolver,
		Memory:         memStore,
		Messages:       msgStore,
		Cockpit:        cpClient,
		SecretRegistry: loadSecretRegistry(resolver, ""),
		HarnessIDs:     knownHarnessNames(),
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx, stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "opskit mcp: %v\n", err)
		return 1
	}
	return 0
}
