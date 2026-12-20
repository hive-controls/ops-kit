// Command opskit is the single-binary agent-ops kernel CLI.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/store"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func defaultAdapters() []harness.HarnessAdapter {
	return []harness.HarnessAdapter{
		antigravity.New(),
		claude.New(),
		codex.New(),
		gemini.New(),
		grok.New(),
		hermes.New(),
		kimi.New(),
		opencode.New(),
		t3.New(),
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithStdin(args, os.Stdin, stdout, stderr)
}

func runWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return 0
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "opskit %s (%s %s)\n", version, commit, date)
		return 0
	case "help", "--help", "-h":
		printHelp(stdout)
		return 0
	case "adopt":
		return runAdopt(args[1:], stdin, stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "sync":
		return runSync(args[1:], stdout, stderr)
	case "enroll":
		return runEnroll(args[1:], stdout, stderr)
	case "profile":
		return runProfile(args[1:], stdout, stderr)
	case "cockpit":
		return runCockpit(args[1:], stdout, stderr)
	case "equip":
		return runEquip(args[1:], stdout, stderr)
	case "exec-env":
		return runExecEnv(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdin, stdout, stderr)
	case "bus":
		return runBus(args[1:], stdin, stdout, stderr)
	case "memory":
		return runMemory(args[1:], stdout, stderr)
	case "outbox":
		return runOutbox(args[1:], stdout, stderr)
	case "context":
		return runContext(args[1:], stdout, stderr)
	case "daemon":
		return runDaemon(args[1:], stdout, stderr)
	case "wait":
		return runWait(args[1:], stdout, stderr)
	case "room":
		return runRoom(args[1:], stdout, stderr)
	case "hook":
		return runHook(args[1:], stdin, stdout, stderr)
	case "override":
		return runOverride(args[1:], stdin, stdout, stderr)
	case "approvals":
		return runApprovals(args[1:], stdin, stdout, stderr)
	case "git-gate":
		return runGitGate(args[1:], stdin, stdout, stderr)
	case "docs":
		return runDocs(args[1:], stdout, stderr)
	case "fleet":
		return runFleet(args[1:], stdout, stderr)
	case "local":
		return runLocal(args[1:], stdout, stderr)
	case "pack":
		return runPack(args[1:], stdout, stderr)
	case "upgrade":
		return runUpgrade(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "opskit: unknown command %q\n", args[0])
		printHelp(stderr)
		return 2
	}
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, `opskit — vendor-neutral single-binary agent-ops kernel

Usage:
  opskit <command> [flags]

Commands:
  adopt      Discover, consolidate, and reversibly quarantine existing AI strata (CLI + Cockpit JSON plan)
  version    Print version metadata
  doctor     Run budget, schema, denylist, canary, harness, daemon, and sync-drift checks
  sync       Sync rules, skills, and MCP configs across installed harnesses
  enroll     Initialize .opskit.yaml in a repository (non-interactive greenfield initializer)
  profile    Initialize or update machine-global profile.yaml (--env-ref KEY=REF on set-mcp)
  cockpit    Point this machine at a Cockpit server, show the connection, or remove it (connect|status|disconnect)
  equip      Check or set secret references declared in equip.yaml (check|secret)
  exec-env   Resolve secret refs into child-process memory and exec a command
  mcp        Run multiplexed JSON-RPC 2.0 MCP server (or --proxy) over stdio
  bus        Send or inspect Bus v2 coordination messages (send|inbox|get)
  memory     Search or read curated memory entries (search|show)
  outbox     List rows the Cockpit refused (--pending: rows waiting to be sent) or requeue them (list|requeue)
  context    Build deterministic orientation bundle (delta|full, text or --json)
  daemon     Manage or run background wake relay service (run|install|uninstall|restart|status)
  wait       Block cleanly until a room seat receives a local daemon or Cockpit wake
  room       Read a Cockpit's rooms as a person watching them (list|read|requests); moves no read cursor
  hook       Evaluate harness hook event from stdin via Go shell AST policy engine
  override   Mint a single-use human-TTY override token for a blocked guardrail rule
  approvals  Phone approval of refused commands, off by default and not yet able to approve (status|list|show|deny|wait|trust)
  git-gate   Install, trust, or run local git hooks (install|trust|pre-commit|commit-msg|pre-push)
  docs       Lint doc contracts & [[wikilinks]], generate llms.txt, scaffold, catchup, graph, or score
  fleet      Manage private fleet overlay repositories (init|status|join|update|trust); fleet nodes lists the machines a Cockpit knows
  local      Scaffold a repo-local or --fleet rule/skill/agent and sync across harnesses
  pack       List or inspect available embedded, overlay, and local packs (list|show)
  upgrade    Check for or apply checksum-verified self-upgrades (--check|--dry-run|--yes|--json)`)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func knownHarnessNames() []string {
	adapters := defaultAdapters()
	names := make([]string, 0, len(adapters))
	for _, a := range adapters {
		names = append(names, a.Name())
	}
	sort.Strings(names)
	return names
}

func isKnownHarnessName(name string) bool {
	for _, n := range knownHarnessNames() {
		if n == name {
			return true
		}
	}
	return false
}

func findRepoRoot(start string) (string, bool) {
	dir := start
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, true
		}
		if _, err := os.Stat(filepath.Join(dir, ".opskit.yaml")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	dir = start
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func openDataStores(resolver paths.Resolver) (*store.MemoryStore, *store.MessageStore, error) {
	memPath, err := resolver.MemoryDBPath()
	if err != nil {
		return nil, nil, err
	}
	msgPath, err := resolver.MessagesDBPath()
	if err != nil {
		return nil, nil, err
	}
	memStore, err := store.OpenMemoryStore(memPath)
	if err != nil {
		return nil, nil, err
	}
	msgStore, err := store.OpenMessageStore(msgPath)
	if err != nil {
		_ = memStore.Close()
		return nil, nil, err
	}
	return memStore, msgStore, nil
}

func loadSecretRegistry(resolver paths.Resolver, explicitEquipPath string) *secrets.Registry {
	var (
		reg *secrets.Registry
		err error
	)
	if equipPath := strings.TrimSpace(explicitEquipPath); equipPath != "" {
		reg, _, err = secrets.LoadRegistryFromPath(equipPath, nil)
	} else {
		reg, _, err = secrets.LoadRegistryFromResolver(&resolver, nil)
	}
	if err != nil {
		return secrets.NewDefaultRegistry()
	}
	return reg
}

// isStdinTTY reports whether r is an interactive terminal (proctree.IsTerminal). Every command that only a person
// may run (override, hook trust, git-gate trust, fleet trust, interactive adopt and fleet approvals) gates on it.
func isStdinTTY(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && proctree.IsTerminal(f)
}

func resolveOptionalRepo(repoFlag string) (string, error) {
	root := strings.TrimSpace(repoFlag)
	if root != "" {
		info, err := os.Stat(root)
		if err != nil {
			return "", fmt.Errorf("invalid --repo %q: %w", root, err)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("invalid --repo %q: not a directory", root)
		}
		return root, nil
	}
	if wd, err := os.Getwd(); err == nil {
		if found, ok := findRepoRoot(wd); ok {
			return found, nil
		}
	}
	return "", nil
}
