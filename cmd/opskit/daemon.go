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
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/notify"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/service"
	"github.com/hive-controls/ops-kit/internal/store"
)

func runDaemon(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printDaemonUsage(stderr)
		return 2
	}

	sub := args[0]
	rest := args[1:]
	if strings.HasPrefix(sub, "-") {
		// Allow shorthand forms such as `opskit daemon --check` or `opskit daemon --once`.
		sub = "run"
		rest = args
	}

	switch sub {
	case "run":
		return runDaemonRun(rest, stdout, stderr)
	case "install":
		return runDaemonInstall(rest, stdout, stderr)
	case "uninstall":
		return runDaemonUninstall(rest, stdout, stderr)
	case "restart":
		return runDaemonRestart(rest, stdout, stderr)
	case "status":
		return runDaemonStatus(rest, stdout, stderr)
	case "help", "-h", "--help":
		printDaemonUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "opskit daemon: unknown subcommand %q\n", sub)
		printDaemonUsage(stderr)
		return 2
	}
}

func printDaemonUsage(w io.Writer) {
	fmt.Fprintln(w, `usage: opskit daemon <subcommand> [flags]

Subcommands:
  run        Start the foreground wake relay & maintenance daemon (--poll-seconds N, --once, --check, --json, --data-dir DIR, --config-dir DIR)
  install    Render and install the OS background service (--dry-run, --bin PATH, --poll-seconds N, --json)
  uninstall  Remove the OS background service (--dry-run, --json)
  restart    Restart the installed OS background service (--dry-run, --if-installed, --json)
  status     Inspect OS service, runtime daemon, and staleness status (--json)`)
}

func runDaemonRun(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDaemonCheck, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("daemon run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pollSeconds := fs.Int("poll-seconds", 0, "relay poll interval in seconds")
	once := fs.Bool("once", false, "run one claim/dispatch/janitor cycle and exit")
	checkOnly := fs.Bool("check", false, "read-only health check (never acquires lock or calls relay/claim)")
	jsonOut := fs.Bool("json", false, "output JSON summary (--check mode)")
	dataDirFlag := fs.String("data-dir", "", "data directory to serve, as OPSKIT_DATA_DIR (the Windows login task passes it)")
	configDirFlag := fs.String("config-dir", "", "config directory to read, as OPSKIT_CONFIG_DIR (the Windows login task passes it)")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	// --json only shapes the --check summary; a running daemon prints no envelope.
	env.bind(*jsonOut && *checkOnly)

	for _, kv := range daemonEnvironment(*dataDirFlag, *configDirFlag) {
		if err := os.Setenv(kv[0], kv[1]); err != nil {
			fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
			return 1
		}
	}

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}
	dataDir, err := resolver.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}
	cfgDir, err := resolver.ConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}

	cpClient, cpCfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}

	if *checkOnly {
		snap, err := daemon.CheckStatus(context.Background(), dataDir, homeDir, cpClient)
		if err != nil {
			fmt.Fprintf(stderr, "opskit daemon --check: %v\n", err)
			return 1
		}
		if *jsonOut {
			env.payload(kindDaemonCheck, snap)
			return 0
		}
		fmt.Fprintf(stdout, "daemon check: lock_held=%t pending_spool=%d deadletter=%d legacy_relay=%t cockpit=%t stream=%t\n",
			snap.LockHeld, snap.PendingSpool, snap.DeadLetterSpool, snap.LegacyRelayActive, snap.CockpitConfigured, snap.StreamEnabled)
		return 0
	}

	memStore, msgStore, err := openDataStores(resolver)
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}
	defer func() { _ = memStore.Close() }()
	defer func() { _ = msgStore.Close() }()

	adapters := daemon.DefaultCLIWakeAdapters(homeDir)
	adapters["t3"] = t3.NewWakeAdapter(homeDir)
	adapters["hermes"] = hermes.NewWakeAdapter()
	binPath, _ := os.Executable()
	binSHA := daemon.CurrentBinarySHA256()
	updateCheckDisabled := loadDaemonUpdateCheckDisabled(resolver)

	opts, _ := shippedDaemonOptions(shippedDaemonInput{
		DataDir: dataDir, HomeDir: homeDir, ConfigDir: cfgDir, MachineID: cpCfg.MachineID, Label: cpCfg.Label,
		BinaryPath: binPath, BinarySHA256: binSHA, Cockpit: cpClient, Memory: memStore, Messages: msgStore,
		PollSeconds: *pollSeconds, UpdateCheckDisabled: updateCheckDisabled,
		DoctorSummary: machineDoctorSummary(homeDir, resolver), Adapters: adapters, Notify: notify.New(),
	})
	d, err := daemon.New(opts)
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, stopFollowing := daemon.FollowConsoleHost(ctx)
	defer stopFollowing()

	if err := d.Run(ctx, *once); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "opskit daemon: %v\n", err)
		return 1
	}
	return 0
}

// daemonEnvironment is what `opskit daemon run` puts into its own environment before it starts anything, in order;
// every process it starts inherits it.
//   - A Windows task has no environment of its own, so it names the folders as flags. They go into this process's
//     environment, where the launchd and systemd units put them, so everything the daemon starts sees them too.
//   - The session mark: every harness session the daemon launches (a session start or a relay turn) inherits it.
//     Phone approval is offered in such a session like any other, and its request records the mark (ADR-0008,
//     owner decision O4; SECURITY.md says what the mark does not cover).
func daemonEnvironment(dataDirFlag, configDirFlag string) [][2]string {
	var out [][2]string
	for _, kv := range [][2]string{{"OPSKIT_DATA_DIR", dataDirFlag}, {"OPSKIT_CONFIG_DIR", configDirFlag}} {
		if strings.TrimSpace(kv[1]) != "" {
			out = append(out, kv)
		}
	}
	return append(out, [2]string{approvals.DaemonSessionEnv, "1"})
}

func runDaemonInstall(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDaemonInstall, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("daemon install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "render service manifest without installing or mutating system state")
	binFlag := fs.String("bin", "", "explicit opskit executable path for the service manifest")
	pollSeconds := fs.Int("poll-seconds", service.DefaultPollSeconds, "daemon poll interval in seconds")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	// The service runs `daemon run --poll-seconds N`, which refuses the same values: refuse them before installing.
	if err := daemon.CheckPollSeconds(*pollSeconds); err != nil {
		fmt.Fprintf(stderr, "opskit daemon install: %v\n", err)
		return 1
	}

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon install: %v\n", err)
		return 1
	}
	dataDir, err := resolver.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon install: %v\n", err)
		return 1
	}
	cfgDir, err := resolver.ConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon install: %v\n", err)
		return 1
	}
	binPath, err := service.ResolveStableBinary(*binFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon install: %v\n", err)
		return 1
	}

	rep, err := service.Install(context.Background(), service.Options{
		DryRun:  *dryRun,
		Backup:  true,
		HomeDir: homeDir,
		Spec: service.ServiceSpec{
			BinaryPath:  binPath,
			DataDir:     dataDir,
			ConfigDir:   cfgDir,
			HomeDir:     homeDir,
			PollSeconds: *pollSeconds,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon install: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDaemonInstall, rep)
		return 0
	}
	if rep.LegacyRelayWarning != "" {
		fmt.Fprintf(stderr, "warning: %s\n", rep.LegacyRelayWarning)
	}
	if rep.DryRun {
		fmt.Fprintf(stdout, "# target=%s path=%s (dry-run)\n%s\n", rep.TargetOS, rep.ManifestPath, strings.TrimRight(rep.ManifestContent, "\n"))
		return 0
	}
	fmt.Fprintf(stdout, "Installed daemon service (%s): %s (changed=%t)\n", rep.TargetOS, rep.ManifestPath, rep.Changed)
	return 0
}

func runDaemonUninstall(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDaemonUninstall, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("daemon uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "plan removal without modifying OS service state")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon uninstall: %v\n", err)
		return 1
	}

	dataDir, _ := resolver.DataDir()
	rep, err := service.Uninstall(context.Background(), service.Options{
		DryRun:  *dryRun,
		Backup:  true,
		HomeDir: homeDir,
		Spec: service.ServiceSpec{
			DataDir: dataDir,
			HomeDir: homeDir,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon uninstall: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDaemonUninstall, rep)
		return 0
	}
	fmt.Fprintf(stdout, "Uninstalled daemon service (%s): %s (dry_run=%t, changed=%t)\n", rep.TargetOS, rep.ManifestPath, rep.DryRun, rep.Changed)
	return 0
}

func runDaemonRestart(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDaemonRestart, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("daemon restart", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "plan restart without modifying OS service state")
	ifInstalled := fs.Bool("if-installed", false, "exit 0 cleanly if no daemon service is installed")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon restart: %v\n", err)
		return 1
	}
	dataDir, err := resolver.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon restart: %v\n", err)
		return 1
	}
	cfgDir, err := resolver.ConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon restart: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), daemonRestartBudget)
	defer cancel()

	rep, err := restartAndAwaitDaemon(ctx, service.Restart, daemonStartTimeout, 0, dataDir, service.Options{
		DryRun:  *dryRun,
		HomeDir: homeDir,
		Spec: service.ServiceSpec{
			DataDir:   dataDir,
			ConfigDir: cfgDir,
			HomeDir:   homeDir,
		},
	})
	if err != nil {
		if *ifInstalled && errors.Is(err, service.ErrServiceNotInstalled) {
			if *jsonOut {
				env.payload(kindDaemonRestart, rep)
				return 0
			}
			fmt.Fprintln(stdout, "Daemon service not installed; skipping restart (--if-installed).")
			return 0
		}
		fmt.Fprintf(stderr, "opskit daemon restart: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDaemonRestart, rep)
		return 0
	}
	if rep.LegacyRelayWarning != "" {
		fmt.Fprintf(stderr, "warning: %s\n", rep.LegacyRelayWarning)
	}
	fmt.Fprintf(stdout, "Restarted daemon service (%s): %s (dry_run=%t, changed=%t)\n", rep.TargetOS, rep.ManifestPath, rep.DryRun, rep.Changed)
	return 0
}

const (
	// daemonRestartBudget bounds the whole restart: the service stop, the lock
	// release wait, the start, and the wait for the new daemon.
	daemonRestartBudget = 60 * time.Second
	// daemonStartTimeout bounds the wait for the new daemon after the OS accepted the restart.
	daemonStartTimeout = 20 * time.Second
)

// restartAndAwaitDaemon restarts the service and returns nil only once a new
// daemon is serving: the OS accepting the restart says nothing about the process
// it starts, which exits at once when it cannot take the daemon lock. The wait
// watches the data directory the registered unit serves, which is not always the
// caller's. A dry run only plans.
func restartAndAwaitDaemon(ctx context.Context, restart func(context.Context, service.Options) (service.ActionReport, error), startTimeout, poll time.Duration, dataDir string, opts service.Options) (service.ActionReport, error) {
	if info, err := service.InspectManifest(opts); err == nil && info.Installed && strings.TrimSpace(info.DataDir) != "" {
		dataDir = info.DataDir
	}
	var prev *daemon.DaemonState
	if st, err := daemon.ReadDaemonState(dataDir); err == nil {
		prev = &st
	}
	opts.DaemonLockHeld = func() bool { return daemon.IsLockHeld(daemon.StatePaths(dataDir).Lock) }

	rep, err := restart(ctx, opts)
	if err != nil || opts.DryRun {
		return rep, err
	}
	if _, err := daemon.AwaitStart(ctx, dataDir, prev, startTimeout, poll); err != nil {
		rep.Changed = false
		return rep, fmt.Errorf("the service accepted the restart but the daemon is not running: %w; run `opskit daemon run` in a terminal to see why it exits, then `opskit daemon restart`", err)
	}
	return rep, nil
}

func runDaemonStatus(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDaemonStatus, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("daemon status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	resolver := paths.Default()
	homeDir, err := resolver.Home()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon status: %v\n", err)
		return 1
	}
	dataDir, err := resolver.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon status: %v\n", err)
		return 1
	}
	cfgDir, err := resolver.ConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon status: %v\n", err)
		return 1
	}

	cpClient, _, cpErr := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
	if cpErr != nil {
		fmt.Fprintf(stderr, "opskit daemon status: %v\n", cpErr)
		return 1
	}

	svcOpts := service.Options{
		HomeDir: homeDir,
		Spec: service.ServiceSpec{
			DataDir:   dataDir,
			ConfigDir: cfgDir,
			HomeDir:   homeDir,
		},
	}
	svcStatus, err := service.Status(context.Background(), svcOpts)
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon status: %v\n", err)
		return 1
	}
	health, err := daemon.CheckStatus(context.Background(), dataDir, homeDir, cpClient)
	if err != nil {
		fmt.Fprintf(stderr, "opskit daemon status: %v\n", err)
		return 1
	}

	repoRoot, _ := resolveOptionalRepo("")
	staleness := daemon.InspectStaleness(context.Background(), daemon.InspectStalenessOptions{
		DataDir:             dataDir,
		ConfigDir:           cfgDir,
		HomeDir:             homeDir,
		ServiceOptions:      &svcOpts,
		ServiceRunning:      svcStatus.Running,
		LockHeldOverride:    &health.LockHeld,
		DaemonStateOverride: health.DaemonState,
		CLIVersion:          version,
		CLICommit:           commit,
		CLISHA256Func:       daemon.CurrentBinarySHA256,
		RepoRoot:            repoRoot,
		LookPath:            exec.LookPath,
	})

	payload := struct {
		Service   service.StatusReport   `json:"service"`
		Runtime   daemon.HealthSnapshot  `json:"runtime"`
		Staleness daemon.StalenessReport `json:"staleness"`
	}{
		Service:   svcStatus,
		Runtime:   health,
		Staleness: staleness,
	}

	if *jsonOut {
		env.payload(kindDaemonStatus, payload)
		return 0
	}
	fmt.Fprintf(stdout, "Service: %s (%s) installed=%t loaded=%t running=%t%s\n", svcStatus.ServiceName, svcStatus.TargetOS, svcStatus.ManifestInstalled, svcStatus.Loaded, svcStatus.Running, daemonServicePIDText(svcStatus.PID))
	if line := daemonServiceServesLine(svcStatus); line != "" {
		fmt.Fprintln(stdout, line)
	}
	fmt.Fprintf(stdout, "Runtime (this data directory): lock_held=%t pending_spool=%d deadletter=%d legacy_relay=%t\n",
		health.LockHeld, health.PendingSpool, health.DeadLetterSpool, health.LegacyRelayActive)
	if svcStatus.LegacyRelayWarning != "" {
		fmt.Fprintf(stderr, "Warning: %s\n", svcStatus.LegacyRelayWarning)
	}
	if health.DaemonState != nil && health.DaemonState.StartedAt != "" {
		buildMeta := ""
		if health.DaemonState.Version != "" || health.DaemonState.Commit != "" {
			buildMeta = fmt.Sprintf(", version=%s commit=%s", health.DaemonState.Version, health.DaemonState.Commit)
		}
		fmt.Fprintf(stdout, "Started: %s (base_url=%s%s)\n", health.DaemonState.StartedAt, health.DaemonState.BaseURL, buildMeta)
	}
	if staleness.Stale {
		fmt.Fprintf(stdout, "Stale: %s (%s)\n", strings.Join(staleness.Reasons, "; "), staleness.Hint)
	}
	invitesServed := cpClient != nil && cpClient.Configured() &&
		cockpit.ReadMetaCache(dataDir, cpClient.Config().APIURL).Capable(cockpitapi.CapabilityRoomsInvites)
	fmt.Fprintln(stdout, daemon.StartSessionsLine(cfgDir, dataDir, t3.NewWakeAdapter(homeDir).Available(context.Background()), invitesServed))
	return 0
}

// daemonServicePIDText renders " pid=N" only for a real pid: the OS service
// managers report 0 when they know none, and "pid=0" must never read as a process.
func daemonServicePIDText(pid int) string {
	if pid <= 0 {
		return ""
	}
	return fmt.Sprintf(" pid=%d", pid)
}

// daemonServiceServesLine says which data directory the machine-wide service
// serves relative to this one, so a service belonging to another installation is
// never mistaken for this installation's daemon.
func daemonServiceServesLine(st service.StatusReport) string {
	switch st.DataDirRelation {
	case service.DataDirThis:
		return "Serves: this data directory"
	case service.DataDirOther:
		if st.ManifestDataDir == "" {
			return "Serves: a different data directory, not this one"
		}
		return fmt.Sprintf("Serves: a different data directory (%s), not this one", st.ManifestDataDir)
	case service.DataDirUnknown:
		return "Serves: unknown (its manifest names no data directory, or none was found)"
	default:
		return ""
	}
}

func loadDaemonUpdateCheckDisabled(resolver paths.Resolver) bool {
	profPath, err := resolver.ProfilePath()
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(profPath)
	if err != nil {
		return false
	}
	prof, err := formats.LoadProfileYAML(raw)
	if err != nil {
		return false
	}
	return prof.Daemon != nil && prof.Daemon.UpdateCheck != nil && !*prof.Daemon.UpdateCheck
}

// shippedDaemonInput is what the shipped `opskit daemon run` command has resolved before it builds its options.
type shippedDaemonInput struct {
	DataDir, HomeDir, ConfigDir string
	MachineID, Label            string
	BinaryPath, BinarySHA256    string
	Cockpit                     *cockpit.Client
	Memory                      *store.MemoryStore
	Messages                    *store.MessageStore
	PollSeconds                 int
	UpdateCheckDisabled         bool
	DoctorSummary               func(context.Context) (cockpitapi.DoctorSummary, error)
	Adapters                    map[string]harness.WakeAdapter
	Notify                      harness.WakeAdapter
}

// shippedDaemonOptions are the options of the shipped daemon, and the hook options of its re-derivation of inbox
// files (hookrt.Rederive): the command uses exactly these, and TestShippedCommandsSetNoPhoneApprovalSeam pins that
// they set no test seam.
func shippedDaemonOptions(in shippedDaemonInput) (daemon.Options, hookrt.Options) {
	rederive := hookrt.Options{HomeDir: in.HomeDir, DataDir: in.DataDir}
	return daemon.Options{
		DataDir:             in.DataDir,
		HomeDir:             in.HomeDir,
		ConfigDir:           in.ConfigDir,
		MachineID:           in.MachineID,
		Label:               in.Label,
		BuildVersion:        version,
		BuildCommit:         commit,
		BinaryPath:          in.BinaryPath,
		BinarySHA256:        in.BinarySHA256,
		Cockpit:             in.Cockpit,
		Memory:              in.Memory,
		Messages:            in.Messages,
		PollSeconds:         in.PollSeconds,
		UpdateCheckDisabled: in.UpdateCheckDisabled,
		DoctorSummary:       in.DoctorSummary,
		Adapters:            in.Adapters,
		Notify:              in.Notify,
		OverridesDir:        filepath.Join(in.HomeDir, ".opskit"),
		ApprovalsDerive:     hookrt.Rederive(rederive),
	}, rederive
}
