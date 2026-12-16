package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/service"
)

// DaemonHealthConfig provides optional CLI/repo provenance and injected LookPath
// for mechanical binary/daemon/repo staleness evaluation inside daemon.service.
type DaemonHealthConfig struct {
	Version           string
	Commit            string
	CLISHA256         string
	CLISHA256Func     func() string
	CLIExecutablePath string
	RepoRoot          string
	FullHeadSHA       string
	LookPath          func(string) (string, error)
	ServiceOpts       []service.Options
	SecretsReg        *secrets.Registry
}

// NewDaemonChecks returns the full set of daemon, spool, legacy-relay, and Cockpit/MCP
// secret-readiness diagnostic checks.
func NewDaemonChecks(ctx context.Context, resolver paths.Resolver, cfgDir, dataDir, homeDir string, reg ...*secrets.Registry) []Check {
	var secReg *secrets.Registry
	if len(reg) > 0 {
		secReg = reg[0]
	}
	return NewDaemonChecksWithConfig(ctx, resolver, cfgDir, dataDir, homeDir, DaemonHealthConfig{
		SecretsReg: secReg,
	})
}

// NewDaemonChecksWithConfig returns the 4 daemon diagnostic checks using cfg for
// mechanical staleness detection inside daemon.service.
func NewDaemonChecksWithConfig(_ context.Context, resolver paths.Resolver, cfgDir, dataDir, homeDir string, cfg DaemonHealthConfig) []Check {
	return []Check{
		NewDaemonHealthCheckWithConfig(resolver, cfgDir, dataDir, homeDir, cfg),
		NewDaemonSpoolCheck(resolver, dataDir),
		NewLegacyRelayCheck(resolver, homeDir),
		NewCockpitSecretsCheck(resolver, cfgDir, cfg.SecretsReg),
	}
}

// NewDaemonHealthCheck builds the "daemon.service" check probing daemon.lock, daemon.json,
// OS service registration/status, and whether Cockpit is configured in profile.yaml.
func NewDaemonHealthCheck(resolver paths.Resolver, cfgDir, dataDir, homeDir string, svcOpts ...service.Options) Check {
	return NewDaemonHealthCheckWithConfig(resolver, cfgDir, dataDir, homeDir, DaemonHealthConfig{
		ServiceOpts: svcOpts,
	})
}

// NewDaemonHealthCheckWithConfig builds the "daemon.service" check with optional CLI/repo
// provenance and LookPath injection for mechanical staleness diagnostics.
func NewDaemonHealthCheckWithConfig(resolver paths.Resolver, cfgDir, dataDir, homeDir string, cfg DaemonHealthConfig) Check {
	svcOpts := cfg.ServiceOpts
	return CheckFunc{
		CheckID: "daemon.service",
		Fn: func(ctx context.Context) CheckResult {
			if ctx == nil {
				ctx = context.Background()
			}
			resolvedHome, homeErr := resolveDoctorHome(resolver, homeDir)
			resolvedCfg, cfgErr := resolveDoctorConfigDir(resolver, cfgDir, resolvedHome)
			resolvedData, dataErr := resolveDoctorDataDir(resolver, dataDir, resolvedHome)
			if dataErr != nil {
				return CheckResult{
					ID:        "daemon.service",
					Name:      "Daemon Service",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   redact.DLP(dataErr.Error()),
				}
			}

			dPaths := daemon.StatePaths(resolvedData)
			lockHeld := daemon.IsLockHeld(dPaths.Lock)
			state, stateErr := daemon.ReadDaemonState(resolvedData)
			stateExists := stateErr == nil
			stateCorrupt := stateErr != nil && !errors.Is(stateErr, os.ErrNotExist)

			var opts service.Options
			if len(svcOpts) > 0 {
				opts = svcOpts[0]
			}
			if strings.TrimSpace(opts.HomeDir) == "" {
				opts.HomeDir = resolvedHome
			}
			if strings.TrimSpace(opts.Spec.DataDir) == "" {
				opts.Spec.DataDir = resolvedData
			}
			if strings.TrimSpace(opts.Spec.ConfigDir) == "" && cfgErr == nil {
				opts.Spec.ConfigDir = resolvedCfg
			}
			if strings.TrimSpace(opts.Spec.HomeDir) == "" {
				opts.Spec.HomeDir = resolvedHome
			}

			var svcStatus service.StatusReport
			var svcErr error
			if strings.TrimSpace(opts.HomeDir) != "" || strings.TrimSpace(opts.ManifestDir) != "" {
				svcStatus, svcErr = service.Status(ctx, opts)
			} else if homeErr != nil {
				svcErr = homeErr
			}

			// The OS service is machine-wide; this check is about one data
			// directory. A unit that serves another data directory is another
			// installation's daemon: it is never evidence about this one.
			svcOther := svcErr == nil && svcStatus.DataDirRelation == service.DataDirOther

			cockpitConfigured := false
			if cfgErr == nil && resolvedCfg != "" {
				cockpitConfigured = isCockpitConfigured(filepath.Join(resolvedCfg, "profile.yaml"))
			}

			details := map[string]any{
				"lock_held":          lockHeld,
				"lock_path":          dPaths.Lock,
				"state_path":         dPaths.State,
				"state_present":      stateExists,
				"manifest_installed": svcStatus.ManifestInstalled,
				"manifest_path":      svcStatus.ManifestPath,
				"service_loaded":     svcStatus.Loaded,
				"service_running":    svcStatus.Running,
				"cockpit_configured": cockpitConfigured,
			}
			if svcErr == nil && svcStatus.ManifestInstalled {
				details["service_data_dir_relation"] = string(svcStatus.DataDirRelation)
				if svcStatus.ManifestDataDir != "" {
					details["service_data_dir"] = svcStatus.ManifestDataDir
				}
			}
			if stateExists {
				details["pid"] = state.PID
				details["port"] = state.Port
				if state.BaseURL != "" {
					details["base_url"] = state.BaseURL
				}
			} else if svcStatus.PID > 0 && !svcOther {
				details["pid"] = svcStatus.PID
			}
			if svcErr != nil {
				details["service_error"] = redact.DLP(svcErr.Error())
			}

			staleness := daemon.InspectStaleness(ctx, daemon.InspectStalenessOptions{
				DataDir:             resolvedData,
				ConfigDir:           resolvedCfg,
				HomeDir:             resolvedHome,
				TargetOS:            opts.TargetOS,
				ServiceOptions:      &opts,
				ServiceRunning:      svcErr == nil && svcStatus.Running,
				LockHeldOverride:    &lockHeld,
				DaemonStateOverride: boolPtrState(stateExists, state),
				CLIVersion:          cfg.Version,
				CLICommit:           cfg.Commit,
				CLISHA256:           cfg.CLISHA256,
				CLISHA256Func:       cfg.CLISHA256Func,
				CLIExecutablePath:   cfg.CLIExecutablePath,
				RepoRoot:            cfg.RepoRoot,
				FullHeadSHA:         cfg.FullHeadSHA,
				LookPath:            cfg.LookPath,
			})
			if staleness.ManifestBinaryPath != "" {
				details["manifest_binary_path"] = staleness.ManifestBinaryPath
			}
			if staleness.Stale {
				details["staleness"] = staleness
			}

			var updateNotice string
			if uc, ok, ucErr := daemon.LoadUpdateCheckFor(resolvedData, cfg.Version); ucErr == nil && ok {
				details["update_check"] = uc
				latest := strings.TrimSpace(uc.LatestVersion)
				if uc.UpdateAvailable && latest != "" && daemon.IsNewerSemver(cfg.Version, latest) {
					updateNotice = fmt.Sprintf("opskit update available: %s -> %s", strings.TrimSpace(cfg.Version), latest)
					details["update_available"] = true
					details["latest_version"] = latest
				}
			} else if ucErr != nil {
				details["update_check_error"] = redact.DLP(ucErr.Error())
			}

			res := func() CheckResult {
				if lockHeld {
					pid := state.PID
					if pid <= 0 {
						pid = svcStatus.PID
					}
					if staleness.Stale {
						msg := fmt.Sprintf("daemon active (pid=%d, lock=held) but stale: %s", pid, strings.Join(staleness.Reasons, "; "))
						return CheckResult{
							ID:        "daemon.service",
							Name:      "Daemon Service",
							Status:    StatusWarn,
							Mechanism: MechArmed,
							Message:   msg,
							Hint:      staleness.Hint,
							Details:   details,
						}
					}
					msg := "daemon active (lock held)"
					if pid > 0 {
						msg = fmt.Sprintf("daemon active (pid=%d, lock=held, service_running=%t)", pid, svcStatus.Running)
					}
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusPass,
						Mechanism: MechLive,
						Message:   msg,
						Details:   details,
					}
				}

				// The service says it is running but nothing holds this data
				// directory's daemon lock, so there is no evidence of a daemon
				// serving it: armed at most, never live.
				if svcErr == nil && svcStatus.Running && !svcOther {
					msg := fmt.Sprintf("daemon service %s reports running%s but no daemon lock is held for this data directory", svcStatus.ServiceName, servicePIDNote(svcStatus.PID))
					if svcStatus.DataDirRelation == service.DataDirUnknown {
						msg += " (which data directory that service serves is not known: its manifest names none, or none was found)"
					}
					hint := "wait for it to start, or check 'opskit daemon status' and restart via 'opskit daemon restart'"
					if staleness.Stale {
						msg += "; " + strings.Join(staleness.Reasons, "; ")
						if staleness.Hint != "" {
							hint = staleness.Hint
						}
					}
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   msg,
						Hint:      hint,
						Details:   details,
					}
				}

				if stateCorrupt {
					msg := fmt.Sprintf("daemon.json at %s is unreadable/corrupt while daemon lock is not held", dPaths.State)
					hint := "inspect or remove corrupt daemon.json and restart 'opskit daemon restart' or 'opskit daemon run'"
					if extra := staleness.NonStoppedReasons(); len(extra) > 0 {
						msg += "; " + strings.Join(extra, "; ")
						if staleness.Hint != "" && !strings.Contains(hint, staleness.Hint) {
							hint = hint + "; " + staleness.Hint
						}
					}
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   msg,
						Hint:      hint,
						Details:   details,
					}
				}

				if stateExists {
					msg := fmt.Sprintf("stale daemon.json (pid=%d) while daemon lock is not held", state.PID)
					hint := "run 'opskit daemon restart' or 'opskit daemon run' to restart, or remove stale daemon.json"
					if extra := staleness.NonStoppedReasons(); len(extra) > 0 {
						msg += "; " + strings.Join(extra, "; ")
						if staleness.Hint != "" && !strings.Contains(hint, staleness.Hint) {
							hint = hint + "; " + staleness.Hint
						}
					}
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   msg,
						Hint:      hint,
						Details:   details,
					}
				}

				if svcErr == nil && !svcOther && (svcStatus.ManifestInstalled || svcStatus.Loaded) {
					msg := fmt.Sprintf("daemon service manifest installed (%s) but daemon is not running", svcStatus.ManifestPath)
					hint := "check 'opskit daemon status' or restart via 'opskit daemon restart'"
					if staleness.Stale {
						if extra := staleness.NonStoppedReasons(); len(extra) > 0 {
							msg += "; " + strings.Join(extra, "; ")
						}
						hint = staleness.Hint
					}
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   msg,
						Hint:      hint,
						Details:   details,
					}
				}

				if cockpitConfigured {
					msg := "daemon not running for this data directory (Cockpit is configured in profile.yaml)" + foreignServiceNote(svcStatus, svcOther)
					hint := "run 'opskit daemon install' or 'opskit daemon run' to start cross-machine wake relay"
					if svcOther {
						hint = "run 'opskit daemon run' for this data directory ('opskit daemon install' would repoint the machine-wide service away from the data directory it serves now)"
					}
					if extra := staleness.NonStoppedReasons(); len(extra) > 0 {
						msg += "; " + strings.Join(extra, "; ")
						if staleness.Hint != "" {
							hint = staleness.Hint
						}
					}
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusWarn,
						Mechanism: MechAbsent,
						Message:   msg,
						Hint:      hint,
						Details:   details,
					}
				}

				if staleness.Stale {
					return CheckResult{
						ID:        "daemon.service",
						Name:      "Daemon Service",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   strings.Join(staleness.Reasons, "; "),
						Hint:      staleness.Hint,
						Details:   details,
					}
				}

				return CheckResult{
					ID:        "daemon.service",
					Name:      "Daemon Service",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "daemon not running for this data directory (standalone mode without Cockpit)" + foreignServiceNote(svcStatus, svcOther),
					Hint:      "optional: configure cockpit in profile.yaml and run 'opskit daemon install' for cross-machine wake relay",
					Details:   details,
				}
			}()
			return withUpdateNotice(res, updateNotice)
		},
	}
}

// servicePIDNote renders " (pid=N)" only for a real pid: the OS reports 0 when it
// does not know one, and "pid=0" must never read as a process.
func servicePIDNote(pid int) string {
	if pid <= 0 {
		return ""
	}
	return fmt.Sprintf(" (pid=%d)", pid)
}

// foreignServiceNote names a registered service that serves a different data
// directory, or returns "" when there is nothing to say.
func foreignServiceNote(st service.StatusReport, other bool) string {
	if !other {
		return ""
	}
	state := "registered"
	if st.Running {
		state = "registered and running"
	}
	where := ""
	if st.ManifestDataDir != "" {
		where = " (" + st.ManifestDataDir + ")"
	}
	return fmt.Sprintf("; the %s service %s serves a different data directory%s, not this one", state, st.ServiceName, where)
}

func withUpdateNotice(res CheckResult, updateNotice string) CheckResult {
	if updateNotice == "" {
		return res
	}
	if res.Status == StatusPass {
		res.Status = StatusWarn
	}
	if strings.TrimSpace(res.Message) == "" {
		res.Message = updateNotice
	} else {
		res.Message += "; " + updateNotice
	}
	const upgradeHint = "run 'opskit upgrade --dry-run'"
	if strings.TrimSpace(res.Hint) == "" {
		res.Hint = upgradeHint
	} else if !strings.Contains(res.Hint, "opskit upgrade") {
		res.Hint += "; " + upgradeHint
	}
	return res
}

func boolPtrState(ok bool, st daemon.DaemonState) *daemon.DaemonState {
	if !ok {
		return nil
	}
	return &st
}

// NewDaemonSpoolCheck builds the "daemon.spool" check reporting pending and deadletter
// spool counts without ever emitting turn payload contents or secrets.
func NewDaemonSpoolCheck(resolver paths.Resolver, dataDir string) Check {
	return CheckFunc{
		CheckID: "daemon.spool",
		Fn: func(_ context.Context) CheckResult {
			resolvedHome, _ := resolveDoctorHome(resolver, "")
			resolvedData, err := resolveDoctorDataDir(resolver, dataDir, resolvedHome)
			if err != nil {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   redact.DLP(err.Error()),
				}
			}

			dPaths := daemon.StatePaths(resolvedData)
			info, statErr := os.Stat(dPaths.SpoolDir)
			if errors.Is(statErr, os.ErrNotExist) {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   fmt.Sprintf("0 pending, 0 deadletter in %s (spool not initialized)", dPaths.SpoolDir),
					Details: map[string]any{
						"spool_dir":   dPaths.SpoolDir,
						"initialized": false,
						"pending":     0,
						"deadletter":  0,
					},
				}
			}
			if statErr != nil {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   redact.DLP(statErr.Error()),
				}
			}
			if !info.IsDir() {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("spool path %s is not a directory", dPaths.SpoolDir),
				}
			}

			sp, err := daemon.NewSpool(dPaths.SpoolDir)
			if err != nil {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   redact.DLP(err.Error()),
				}
			}

			pending, err := sp.ListPending()
			if err != nil {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("failed to list pending spool in %s: %s", dPaths.SpoolDir, redact.DLP(err.Error())),
				}
			}
			deadletters, err := sp.ListDeadLetters()
			if err != nil {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   fmt.Sprintf("failed to list deadletter spool in %s: %s", dPaths.SpoolDir, redact.DLP(err.Error())),
				}
			}

			pendingCount := len(pending)
			deadCount := len(deadletters)
			details := map[string]any{
				"spool_dir":   dPaths.SpoolDir,
				"initialized": true,
				"pending":     pendingCount,
				"deadletter":  deadCount,
			}

			if pendingCount > 0 || deadCount > 0 {
				return CheckResult{
					ID:        "daemon.spool",
					Name:      "Daemon Spool",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   fmt.Sprintf("%d pending, %d deadletter in %s", pendingCount, deadCount, dPaths.SpoolDir),
					Hint:      "inspect deadletter entries or run 'opskit daemon run' to flush pending relay uploads",
					Details:   details,
				}
			}

			return CheckResult{
				ID:        "daemon.spool",
				Name:      "Daemon Spool",
				Status:    StatusPass,
				Mechanism: MechLive,
				Message:   fmt.Sprintf("0 pending, 0 deadletter in %s", dPaths.SpoolDir),
				Details:   details,
			}
		},
	}
}

// NewLegacyRelayCheck builds the "daemon.legacy_relay" check detecting active or registered
// legacy v6 rooms-relay.sh locks, LaunchAgents, and systemd user units.
func NewLegacyRelayCheck(resolver paths.Resolver, homeDir string) Check {
	return CheckFunc{
		CheckID: "daemon.legacy_relay",
		Fn: func(_ context.Context) CheckResult {
			resolvedHome, err := resolveDoctorHome(resolver, homeDir)
			if err != nil {
				return CheckResult{
					ID:        "daemon.legacy_relay",
					Name:      "Legacy Relay Conflict",
					Status:    StatusWarn,
					Mechanism: MechAbsent,
					Message:   redact.DLP(err.Error()),
				}
			}

			relayInfo := service.DetectLegacyRelay(resolvedHome)
			lockActive, pid, lockDir := daemon.DetectLegacyRelayLock(resolvedHome)
			detected := relayInfo.Detected || lockActive

			details := map[string]any{
				"detected":    detected,
				"lock_active": lockActive,
				"lock_dir":    lockDir,
			}
			if lockActive && pid > 0 {
				details["pid"] = pid
			}
			if len(relayInfo.FoundPaths) > 0 {
				details["found_paths"] = relayInfo.FoundPaths
			}
			if relayInfo.LaunchAgentPath != "" {
				details["launch_agent_path"] = relayInfo.LaunchAgentPath
			}
			if relayInfo.SystemdUnitPath != "" {
				details["systemd_unit_path"] = relayInfo.SystemdUnitPath
			}

			if detected {
				msg := fmt.Sprintf("legacy v6 rooms-relay artifacts detected (%s)", strings.Join(relayInfo.FoundPaths, ", "))
				if lockActive {
					msg = fmt.Sprintf("legacy v6 rooms-relay active (pid=%d, lock=%s)", pid, lockDir)
				}
				hint := relayInfo.Warning
				if hint == "" {
					hint = "stop legacy rooms-relay.sh and unload its service manifest so it does not double-poll relay/claim alongside opskit daemon"
				}
				return CheckResult{
					ID:        "daemon.legacy_relay",
					Name:      "Legacy Relay Conflict",
					Status:    StatusWarn,
					Mechanism: MechArmed,
					Message:   msg,
					Hint:      hint,
					Details:   details,
				}
			}

			return CheckResult{
				ID:        "daemon.legacy_relay",
				Name:      "Legacy Relay Conflict",
				Status:    StatusPass,
				Mechanism: MechAbsent,
				Message:   "no legacy v6 rooms-relay artifacts detected",
				Details:   details,
			}
		},
	}
}

// NewCockpitSecretsCheck builds the "cockpit.secrets" check verifying Cockpit token refs
// and mcps.*.env_refs in profile.yaml without ever exposing resolved secret values.
func NewCockpitSecretsCheck(resolver paths.Resolver, cfgDir string, reg ...*secrets.Registry) Check {
	return CheckFunc{
		CheckID: "cockpit.secrets",
		Fn: func(ctx context.Context) CheckResult {
			if ctx == nil {
				ctx = context.Background()
			}
			resolvedHome, _ := resolveDoctorHome(resolver, "")
			resolvedCfg, cfgErr := resolveDoctorConfigDir(resolver, cfgDir, resolvedHome)
			var profPath string
			if cfgErr == nil && resolvedCfg != "" {
				profPath = filepath.Join(resolvedCfg, "profile.yaml")
			} else {
				var err error
				profPath, err = resolver.ProfilePath()
				if err != nil {
					return CheckResult{
						ID:        "cockpit.secrets",
						Name:      "Cockpit & MCP Secret Refs",
						Status:    StatusWarn,
						Mechanism: MechAbsent,
						Message:   redact.DLP(err.Error()),
					}
				}
			}

			raw, err := os.ReadFile(profPath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return CheckResult{
						ID:        "cockpit.secrets",
						Name:      "Cockpit & MCP Secret Refs",
						Status:    StatusPass,
						Mechanism: MechAbsent,
						Message:   "no profile.yaml configured (standalone offline mode)",
						Details: map[string]any{
							"profile_path":    profPath,
							"configured_refs": 0,
						},
					}
				}
				if errors.Is(err, os.ErrPermission) {
					return CheckResult{
						ID:        "cockpit.secrets",
						Name:      "Cockpit & MCP Secret Refs",
						Status:    StatusWarn,
						Mechanism: MechArmed,
						Message:   fmt.Sprintf("profile.yaml at %s is unreadable due to permissions", profPath),
						Hint:      "check file permissions on profile.yaml",
					}
				}
				return CheckResult{
					ID:        "cockpit.secrets",
					Name:      "Cockpit & MCP Secret Refs",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   redact.DLP(err.Error()),
				}
			}

			prof, err := formats.LoadProfileYAML(raw)
			if err != nil {
				return CheckResult{
					ID:        "cockpit.secrets",
					Name:      "Cockpit & MCP Secret Refs",
					Status:    StatusFail,
					Mechanism: MechPresentInert,
					Message:   redact.DLP(err.Error()),
				}
			}

			type secretRefEntry struct {
				key string
				ref string
			}
			var refs []secretRefEntry
			if prof.Cockpit != nil {
				if r := strings.TrimSpace(prof.Cockpit.ReadTokenRef); r != "" {
					refs = append(refs, secretRefEntry{key: "cockpit.read_token_ref", ref: r})
				}
				if r := strings.TrimSpace(prof.Cockpit.IngestTokenRef); r != "" {
					refs = append(refs, secretRefEntry{key: "cockpit.ingest_token_ref", ref: r})
				}
				if r := strings.TrimSpace(prof.Cockpit.AdminTokenRef); r != "" {
					refs = append(refs, secretRefEntry{key: "cockpit.admin_token_ref", ref: r})
				}
			}

			mcpNames := make([]string, 0, len(prof.MCPs))
			for name := range prof.MCPs {
				mcpNames = append(mcpNames, name)
			}
			sort.Strings(mcpNames)
			for _, mcpName := range mcpNames {
				spec := prof.MCPs[mcpName]
				envKeys := make([]string, 0, len(spec.EnvRefs))
				for k := range spec.EnvRefs {
					envKeys = append(envKeys, k)
				}
				sort.Strings(envKeys)
				for _, envKey := range envKeys {
					if r := strings.TrimSpace(spec.EnvRefs[envKey]); r != "" {
						refs = append(refs, secretRefEntry{
							key: fmt.Sprintf("mcps.%s.env_refs.%s", mcpName, envKey),
							ref: r,
						})
					}
				}
			}

			if len(refs) == 0 {
				return CheckResult{
					ID:        "cockpit.secrets",
					Name:      "Cockpit & MCP Secret Refs",
					Status:    StatusPass,
					Mechanism: MechAbsent,
					Message:   "no cockpit or MCP secret refs configured in profile.yaml",
					Details: map[string]any{
						"profile_path":    profPath,
						"configured_refs": 0,
					},
				}
			}

			var secReg *secrets.Registry
			if len(reg) > 0 && reg[0] != nil {
				secReg = reg[0]
			} else {
				var loadErr error
				if cfgErr == nil && resolvedCfg != "" {
					secReg, _, loadErr = secrets.LoadRegistryFromPath(filepath.Join(resolvedCfg, "equip.yaml"), nil)
				} else {
					secReg, _, loadErr = secrets.LoadRegistryFromResolver(&resolver, nil)
				}
				if loadErr != nil {
					return CheckResult{
						ID:        "cockpit.secrets",
						Name:      "Cockpit & MCP Secret Refs",
						Status:    StatusFail,
						Mechanism: MechPresentInert,
						Message:   redact.DLP(loadErr.Error()),
						Hint:      "replace symlinked or malformed equip.yaml with a regular 0600 YAML file",
					}
				}
			}

			var met, unmet int
			var unmetKeys []string
			var firstHint string
			summaries := make([]map[string]any, 0, len(refs))

			for _, entry := range refs {
				res := secReg.Check(ctx, entry.key, entry.ref)
				summary := map[string]any{
					"key":   entry.key,
					"ref":   entry.ref,
					"state": string(res.State),
				}
				if res.Reason != "" {
					summary["reason"] = redact.DLP(res.Reason)
				}
				if res.Hint != "" {
					summary["hint"] = redact.DLP(res.Hint)
				}
				summaries = append(summaries, summary)

				if res.State == secrets.StateMet {
					met++
				} else {
					unmet++
					unmetKeys = append(unmetKeys, entry.key)
					if firstHint == "" && res.Hint != "" {
						firstHint = redact.DLP(res.Hint)
					}
				}
			}

			details := map[string]any{
				"profile_path":    profPath,
				"configured_refs": len(refs),
				"met":             met,
				"unmet":           unmet,
				"refs":            summaries,
			}

			if unmet == 0 {
				return CheckResult{
					ID:        "cockpit.secrets",
					Name:      "Cockpit & MCP Secret Refs",
					Status:    StatusPass,
					Mechanism: MechLive,
					Message:   fmt.Sprintf("%d secret ref(s) verified", met),
					Details:   details,
				}
			}

			hint := "configure missing refs via file:<path>#<KEY>, keychain:<service>, credman:<target>, bws:<uuid>, or env.<VAR>"
			if firstHint != "" {
				hint = firstHint + "; supported schemes: file:/keychain:/credman:/bws:/env."
			}

			return CheckResult{
				ID:        "cockpit.secrets",
				Name:      "Cockpit & MCP Secret Refs",
				Status:    StatusWarn,
				Mechanism: MechArmed,
				Message:   fmt.Sprintf("%d met, %d unmet (%s)", met, unmet, strings.Join(unmetKeys, ", ")),
				Hint:      hint,
				Details:   details,
			}
		},
	}
}

func resolveDoctorHome(resolver paths.Resolver, homeDir string) (string, error) {
	if h := strings.TrimSpace(homeDir); h != "" {
		return h, nil
	}
	if resolver.HomeDir != nil || resolver.GOOS != "" || resolver.LookupEnv != nil {
		return resolver.Home()
	}
	return paths.Default().Home()
}

func resolveDoctorConfigDir(resolver paths.Resolver, cfgDir, homeDir string) (string, error) {
	if d := strings.TrimSpace(cfgDir); d != "" {
		return d, nil
	}
	r := resolverWithHome(resolver, homeDir)
	return r.ConfigDir()
}

func resolveDoctorDataDir(resolver paths.Resolver, dataDir, homeDir string) (string, error) {
	if d := strings.TrimSpace(dataDir); d != "" {
		return d, nil
	}
	r := resolverWithHome(resolver, homeDir)
	return r.DataDir()
}

func resolverWithHome(resolver paths.Resolver, homeDir string) paths.Resolver {
	if resolver.HomeDir == nil && resolver.GOOS == "" && resolver.LookupEnv == nil {
		resolver = paths.Default()
	}
	if resolver.HomeDir == nil && strings.TrimSpace(homeDir) != "" {
		h := strings.TrimSpace(homeDir)
		resolver.HomeDir = func() (string, error) { return h, nil }
	}
	return resolver
}

func isCockpitConfigured(profilePath string) bool {
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		return false
	}
	cfg, err := formats.LoadProfileYAML(raw)
	if err != nil {
		return false
	}
	if strings.TrimSpace(cfg.CockpitURL) != "" {
		return true
	}
	if cfg.Cockpit == nil {
		return false
	}
	return strings.TrimSpace(cfg.Cockpit.APIURL) != "" ||
		strings.TrimSpace(cfg.Cockpit.IngestURL) != "" ||
		strings.TrimSpace(cfg.Cockpit.StreamURL) != "" ||
		strings.TrimSpace(cfg.Cockpit.MachineID) != ""
}
