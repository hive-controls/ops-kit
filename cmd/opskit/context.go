package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os/exec"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/contextbundle"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func runContext(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindContextBundle, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("context", flag.ContinueOnError)
	fs.SetOutput(stderr)
	deltaMode := fs.Bool("delta", false, "compact delta orientation mode (default)")
	fullMode := fs.Bool("full", false, "full orientation bundle including top memories")
	jsonOut := fs.Bool("json", false, "output structured JSON")
	repoFlag := fs.String("repo", "", "repository root (defaults to detected repo root)")
	commitsFlag := fs.Int("commits", 0, "maximum recent git commits to include")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	if *deltaMode && *fullMode {
		fmt.Fprintln(stderr, "opskit context: --delta and --full are mutually exclusive")
		return 2
	}
	mode := "delta"
	if *fullMode {
		mode = "full"
	}

	repoRoot, err := resolveOptionalRepo(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit context: %v\n", err)
		return 1
	}

	resolver := paths.Default()
	cpClient, _, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver})
	if err != nil {
		fmt.Fprintf(stderr, "opskit context: %v\n", err)
		return 1
	}

	memStore, msgStore, err := openDataStores(resolver)
	if err != nil {
		fmt.Fprintf(stderr, "opskit context: %v\n", err)
		return 1
	}
	defer func() { _ = memStore.Close() }()
	defer func() { _ = msgStore.Close() }()

	bundle, err := contextbundle.Build(context.Background(), contextbundle.Options{
		Version:       version,
		Commit:        commit,
		CLISHA256Func: daemon.CurrentBinarySHA256,
		LookPath:      exec.LookPath,
		RepoRoot:      repoRoot,
		Mode:          mode,
		CommitLimit:   *commitsFlag,
		Resolver:      resolver,
		Memory:        memStore,
		Messages:      msgStore,
		Cockpit:       cpClient,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit context: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindContextBundle, bundle)
		return 0
	}
	_, _ = io.WriteString(stdout, bundle.FormatText())
	return 0
}
