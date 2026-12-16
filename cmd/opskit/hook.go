package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

func runHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit hook <claude|gemini|antigravity> [event]")
		fmt.Fprintln(stderr, "       opskit hook trust [--repo <dir>] [--json]")
		return 2
	}
	if strings.TrimSpace(args[0]) == "trust" {
		return runHookTrust(args[1:], stdin, stdout, stderr)
	}
	harnessName := strings.TrimSpace(args[0])
	eventName := ""
	if len(args) >= 2 && !strings.HasPrefix(args[1], "-") {
		eventName = args[1]
	}
	return hookrt.Run(hookrt.Options{
		Harness:       harnessName,
		Event:         eventName,
		Version:       version,
		Commit:        commit,
		CLISHA256Func: daemon.CurrentBinarySHA256,
		LookPath:      exec.LookPath,
	}, stdin, stdout, stderr)
}

func runHookTrust(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	res := paths.Default()
	dataDir, err := res.DataDir()
	if err != nil {
		return failBeforeStart(args, kindHookTrust, stdout, stderr, 1, errCodeResolveFailed, fmt.Sprintf("opskit hook trust: resolve data dir: %v", err))
	}
	return runHookTrustWithDeps(args, res, dataDir, func() bool { return isStdinTTY(stdin) }, proctree.InspectAncestry, stdout, stderr)
}

func runHookTrustWithDeps(
	args []string,
	resolver paths.Resolver,
	dataDir string,
	isTTY func() bool,
	inspectAncestry func() ([]proctree.Ancestor, error),
	stdout, stderr io.Writer,
) (code int) {
	env, stderr := beginEnvelope(args, kindHookTrust, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("hook trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "target repository directory (defaults to current repo root)")
	jsonOut := fs.Bool("json", false, "output JSON trust metadata")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	if !requireInteractiveHumanTTY("hook trust", isTTY, inspectAncestry, stderr) {
		return 1
	}

	repoRoot := strings.TrimSpace(*repoFlag)
	if repoRoot != "" {
		info, err := os.Stat(repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "opskit hook trust: invalid --repo %q: %v\n", repoRoot, err)
			return 2
		}
		if !info.IsDir() {
			fmt.Fprintf(stderr, "opskit hook trust: invalid --repo %q: not a directory\n", repoRoot)
			return 2
		}
		abs, err := filepath.Abs(repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "opskit hook trust: resolve --repo %q: %v\n", repoRoot, err)
			return 1
		}
		if err := paths.RejectSymlinks(filepath.Dir(abs), abs); err != nil {
			fmt.Fprintf(stderr, "opskit hook trust: invalid --repo %q: %v\n", repoRoot, err)
			return 2
		}
		repoRoot = abs
	} else {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit hook trust: %v\n", err)
			return 1
		}
		if found, ok := findRepoRoot(wd); ok {
			repoRoot = found
		} else {
			repoRoot = wd
		}
	}

	cfg, err := hookrt.LoadEffectiveLifecycleHooks(context.Background(), resolver, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook trust: %v\n", err)
		return 1
	}
	digest, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoRoot, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook trust: %v\n", err)
		return 1
	}

	hookCount := hookrt.CountLifecycleHooks(cfg)
	if *jsonOut {
		env.payload(kindHookTrust, map[string]any{
			"repo_root":       repoRoot,
			"digest":          digest,
			"ledger_path":     hookrt.TrustLedgerPath(dataDir),
			"hook_count":      hookCount,
			"lifecycle_hooks": cfg,
		})
		return 0
	}

	fmt.Fprintf(stdout, "trusted %d lifecycle hook(s) for %s (sha256=%s)\n", hookCount, repoRoot, digest)
	if cfg != nil {
		printApprovedHooks(stdout, "session_start", cfg.SessionStart)
		printApprovedHooks(stdout, "pre_tool_use", cfg.PreToolUse)
		printApprovedHooks(stdout, "post_tool_use", cfg.PostToolUse)
		printApprovedHooks(stdout, "stop", cfg.Stop)
	}
	return 0
}

func printApprovedHooks(stdout io.Writer, event string, specs []formats.LifecycleHookSpec) {
	for _, s := range specs {
		if strings.TrimSpace(s.Matcher) != "" {
			fmt.Fprintf(stdout, "  - [%s] %s (matcher=%s): %q\n", event, s.Name, s.Matcher, s.Argv)
		} else {
			fmt.Fprintf(stdout, "  - [%s] %s: %q\n", event, s.Name, s.Argv)
		}
	}
}

func requireInteractiveHumanTTY(
	cmdName string,
	isTTY func() bool,
	inspectAncestry func() ([]proctree.Ancestor, error),
	stderr io.Writer,
) bool {
	if isTTY == nil || !isTTY() {
		fmt.Fprintf(stderr, "opskit %s: interactive terminal (TTY) required; autonomous non-interactive approval is denied\n", cmdName)
		return false
	}
	if inspectAncestry != nil {
		chain, err := inspectAncestry()
		if err != nil {
			fmt.Fprintf(stderr, "opskit %s: process ancestry check failed: %v\n", cmdName, err)
			return false
		}
		if isAgent, who := proctree.IsAgentAncestor(chain); isAgent {
			fmt.Fprintf(stderr, "opskit %s: refused invocation under autonomous harness ancestor %q\n", cmdName, who)
			return false
		}
	}
	return true
}

func runOverride(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	homeDir, err := paths.Default().Home()
	if err != nil {
		return failBeforeStart(args, kindOverrideMint, stdout, stderr, 1, errCodeResolveFailed, fmt.Sprintf("opskit override: resolve home: %v", err))
	}
	return runOverrideWithDeps(args, func() bool { return isStdinTTY(stdin) }, proctree.InspectAncestry, filepath.Join(homeDir, ".opskit"), stdout, stderr)
}

func runOverrideWithDeps(
	args []string,
	isTTY func() bool,
	inspectAncestry func() ([]proctree.Ancestor, error),
	overridesDir string,
	stdout, stderr io.Writer,
) (code int) {
	env, stderr := beginEnvelope(args, kindOverrideMint, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("override", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ruleFlag := fs.String("rule", "", "guardrail rule ID to override once")
	actionFlag := fs.String("action", "", "exact action key returned by the guardrail denial")
	reasonFlag := fs.String("reason", "", "explicit audit reason for granting this override")
	cwdFlag := fs.String("cwd", "", "target repository/working directory (defaults to current directory)")
	ttlFlag := fs.Duration("ttl", 10*time.Minute, "override token time-to-live (e.g. 10m; maximum 1h)")
	jsonOut := fs.Bool("json", false, "output JSON token metadata")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	ruleID := strings.TrimSpace(*ruleFlag)
	actionKey := strings.TrimSpace(*actionFlag)
	reason := strings.TrimSpace(*reasonFlag)
	if ruleID == "" || actionKey == "" || reason == "" {
		fmt.Fprintln(stderr, "usage: opskit override --rule <id> --action <key> --reason <text> [--cwd <dir>] [--ttl 10m] [--json]")
		return 2
	}

	if !requireInteractiveHumanTTY("override", isTTY, inspectAncestry, stderr) {
		return 1
	}

	scopeRoot := strings.TrimSpace(*cwdFlag)
	if scopeRoot == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "opskit override: %v\n", err)
			return 1
		}
		scopeRoot = wd
	}

	tok, path, err := policy.CreateOverride(overridesDir, ruleID, actionKey, scopeRoot, reason, *ttlFlag, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "opskit override: %v\n", err)
		return 1
	}

	if *jsonOut {
		env.payload(kindOverrideMint, map[string]any{"token": tok, "path": path})
		return 0
	}
	fmt.Fprintf(stdout, "granted single-use override %s for rule=%s (expires %s) at %s\n", tok.ID, tok.RuleID, tok.ExpiresAt, path)
	return 0
}
