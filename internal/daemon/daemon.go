// Package daemon implements the opskit fleet runtime daemon: single-instance
// locking, relay/claim turn polling and per-seat serialized dispatch, crash-safe
// result spooling, optional Cockpit SSE wake streaming, local WakeHub HTTP/SSE,
// and SQLite outbox/memory/briefing janitor maintenance.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

const (
	defaultPollSeconds           = 2
	defaultMaxParallelTurns      = 4
	defaultTurnTimeout           = 120 * time.Second
	defaultBriefingSweepInterval = 5 * time.Minute
	defaultPurgeInterval         = 15 * time.Minute
	defaultJanitorSyncInterval   = 15 * time.Second
	defaultUpdateCheckInterval   = 6 * time.Hour
	maxJanitorSyncBackoff        = 5 * time.Minute
	maxPollBackoff               = 60 * time.Second
)

// Options configures a Daemon instance.
type Options struct {
	DataDir          string
	HomeDir          string
	ConfigDir        string
	MachineID        string
	Label            string
	BuildVersion     string
	BuildCommit      string
	BinaryPath       string
	BinarySHA256     string
	Cockpit          *cockpit.Client
	Memory           *store.MemoryStore
	Messages         *store.MessageStore
	Repos            map[string]string
	Runtimes         []string
	Adapters         map[string]harness.WakeAdapter
	Notify           harness.WakeAdapter
	PollSeconds      int
	MaxParallelTurns int
	TurnTimeout      time.Duration
	LaunchIfDown     bool
	// StartSessions lets the daemon start T3 sessions for approved invites
	// (contract 1.7); the profile's daemon.start_sessions also turns it on.
	StartSessions         bool
	BriefingSweepInterval time.Duration
	PurgeInterval         time.Duration
	JanitorSyncInterval   time.Duration
	UpdateCheckDisabled   bool
	UpdateCheckInterval   time.Duration
	UpdateChecker         func(context.Context) (UpdateCheckState, error)
	// UpdateCheckTransport replaces the HTTP transport of the built-in release
	// check; tests use it so no request leaves the process.
	UpdateCheckTransport http.RoundTripper
	DoctorSummary        func(context.Context) (cockpitapi.DoctorSummary, error)
	DisableWakeHub       bool
	WakeHub              *WakeHub
	SkipWakeHTTPListen   bool
	Now                  func() time.Time
	// OverridesDir is where the remote token of a phone approval is written, beside the terminal's override
	// tokens (default <home>/.opskit).
	OverridesDir string
	// ApprovalsDerive is the hook's own reading of a call (hookrt.Rederive), for the intake of the phone-approval
	// inbox. Nil turns the daemon's phone-approval side off.
	ApprovalsDerive approvals.DeriveFunc
	// ApprovalsBeforeCounter runs before the counter write-back; ApprovalsTick replaces the one-second pass interval.
	// Test seams for timing only (they decide nothing): the opskit binary never sets them.
	ApprovalsBeforeCounter func()
	ApprovalsTick          time.Duration
}

// HealthSnapshot reports read-only runtime health for `opskit daemon --check`.
type HealthSnapshot struct {
	LockHeld          bool         `json:"lock_held"`
	DaemonState       *DaemonState `json:"daemon_state,omitempty"`
	PendingSpool      int          `json:"pending_spool"`
	DeadLetterSpool   int          `json:"dead_letter_spool"`
	LegacyRelayActive bool         `json:"legacy_relay_active"`
	LegacyRelayPID    int          `json:"legacy_relay_pid,omitempty"`
	CockpitConfigured bool         `json:"cockpit_configured"`
	StreamEnabled     bool         `json:"stream_enabled"`
}

// Daemon orchestrates relay polling, turn dispatch, SSE streaming, and janitor maintenance.
type Daemon struct {
	dataDir               string
	homeDir               string
	configDir             string
	machineID             string
	label                 string
	cockpit               *cockpit.Client
	memory                *store.MemoryStore
	messages              *store.MessageStore
	notOfferedLogged      sync.Map // capability -> true once "not offered" was logged this run
	repos                 map[string]string
	runtimes              []string
	adapters              map[string]harness.WakeAdapter
	notify                harness.WakeAdapter
	pollSeconds           int
	maxParallelTurns      int
	turnTimeout           time.Duration
	launchIfDown          bool
	startSessions         bool
	starts                startLedger
	briefingSweepInterval time.Duration
	purgeInterval         time.Duration
	janitorSyncInterval   time.Duration
	buildVersion          string
	buildCommit           string
	doctorSummary         func(context.Context) (cockpitapi.DoctorSummary, error)
	nodePush              *nodePusher
	updateCheckDisabled   bool
	updateCheckInterval   time.Duration
	updateChecker         func(context.Context) (UpdateCheckState, error)
	updateRefusalLogged   atomic.Bool
	disableWakeHub        bool
	skipWakeHTTPListen    bool
	now                   func() time.Time

	startedAt string
	initWarn  string
	wakeHub   *WakeHub
	logger    *RotatingLogger
	spool     *Spool
	wakeCh    chan struct{}
	// fleetIndexCh carries a "fleet-index" wake: the Run loop refetches the fleet
	// index at once, without the sweep-interval throttle and without a tick.
	fleetIndexCh chan struct{}

	drainMu               sync.Mutex
	seatMu                sync.Mutex
	seatLocks             map[string]*sync.Mutex
	lastBriefingSweep     time.Time
	lastFleetIndexRefresh time.Time
	lastPurge             time.Time
	outboxSync            queueSync // bus outbox delivery: its own schedule and backoff
	memorySync            queueSync // memory push: its own schedule and backoff
	deliveryState         cockpit.DeliveryState
	approvals             *approvalsLoop // phone approval: inbox, upload, pull, checks, token, reports
}

// CheckStatus inspects daemon lock, persisted state, spool backlog, legacy v6 relay lock,
// and Cockpit stream readiness without acquiring locks or calling relay/claim.
func CheckStatus(ctx context.Context, dataDir, homeDir string, cp *cockpit.Client) (HealthSnapshot, error) {
	if strings.TrimSpace(dataDir) == "" {
		return HealthSnapshot{}, errors.New("daemon: dataDir must not be empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	paths := StatePaths(dataDir)
	snap := HealthSnapshot{
		LockHeld: IsLockHeld(paths.Lock),
	}

	st, err := ReadDaemonState(dataDir)
	if err == nil {
		snap.DaemonState = &st
	} else if !errors.Is(err, os.ErrNotExist) {
		return snap, err
	}

	pendingCount, err := countJSONFiles(filepath.Join(paths.SpoolDir, "pending"))
	if err != nil {
		return snap, err
	}
	snap.PendingSpool = pendingCount

	deadCount, err := countJSONFiles(filepath.Join(paths.SpoolDir, "deadletter"))
	if err != nil {
		return snap, err
	}
	snap.DeadLetterSpool = deadCount

	if strings.TrimSpace(homeDir) != "" {
		active, pid, _ := DetectLegacyRelayLock(homeDir)
		snap.LegacyRelayActive = active
		snap.LegacyRelayPID = pid
	}

	if cp != nil {
		snap.CockpitConfigured = cp.Configured()
		cfg := cp.Config()
		if u, _ := cockpit.StreamURL(cfg); u != "" {
			if _, ok := cockpit.StreamCredential(ctx, cp); ok {
				snap.StreamEnabled = true
			}
		}
	}

	return snap, nil
}

func countJSONFiles(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read dir %s: %w", dir, err)
	}
	count := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		count++
	}
	return count, nil
}

// CheckPollSeconds refuses a poll interval longer than approvals.MaxReportPollSeconds, the longest poll the
// daemon's report may name (daemon.poll_seconds in the profile schema has the same maximum). With a longer one a
// healthy daemon's report would read stale for part of every interval, and phone approval would say the daemon has
// not reached the Cockpit when it has.
func CheckPollSeconds(n int) error {
	if n > approvals.MaxReportPollSeconds {
		return fmt.Errorf("a poll interval of %d seconds is longer than the %d seconds the daemon allows (daemon.poll_seconds has the same bound)", n, approvals.MaxReportPollSeconds)
	}
	return nil
}

// New constructs a Daemon from opts with profile.yaml fallbacks and canonical defaults.
func New(opts Options) (*Daemon, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("daemon: DataDir must not be empty")
	}

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var prof formats.ProfileConfig
	var profWarn string
	if strings.TrimSpace(opts.ConfigDir) != "" {
		var perr error
		prof, perr = loadOptionalProfileConfig(opts.ConfigDir)
		if perr != nil {
			profWarn = perr.Error()
		}
	}

	machineID := strings.TrimSpace(opts.MachineID)
	if machineID == "" && opts.Cockpit != nil {
		machineID = strings.TrimSpace(opts.Cockpit.Config().MachineID)
	}
	if machineID == "" && prof.Cockpit != nil {
		machineID = strings.TrimSpace(prof.Cockpit.MachineID)
	}

	label := strings.TrimSpace(opts.Label)
	if label == "" && opts.Cockpit != nil {
		label = strings.TrimSpace(opts.Cockpit.Config().Label)
	}
	if label == "" && prof.Cockpit != nil {
		label = strings.TrimSpace(prof.Cockpit.Label)
	}

	pollSeconds := opts.PollSeconds
	if pollSeconds <= 0 && prof.Daemon != nil && prof.Daemon.PollSeconds > 0 {
		pollSeconds = prof.Daemon.PollSeconds
	}
	if pollSeconds <= 0 {
		pollSeconds = defaultPollSeconds
	}
	if err := CheckPollSeconds(pollSeconds); err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}

	maxParallel := opts.MaxParallelTurns
	if maxParallel <= 0 && prof.Daemon != nil && prof.Daemon.MaxParallelTurns > 0 {
		maxParallel = prof.Daemon.MaxParallelTurns
	}
	if maxParallel <= 0 {
		maxParallel = defaultMaxParallelTurns
	}

	turnTimeout := opts.TurnTimeout
	if turnTimeout <= 0 && prof.Daemon != nil && prof.Daemon.TurnTimeoutSeconds > 0 {
		turnTimeout = time.Duration(prof.Daemon.TurnTimeoutSeconds) * time.Second
	}
	if turnTimeout <= 0 {
		turnTimeout = defaultTurnTimeout
	}

	briefingInterval := opts.BriefingSweepInterval
	if briefingInterval <= 0 && prof.Daemon != nil && prof.Daemon.BriefingSweepMinutes > 0 {
		briefingInterval = time.Duration(prof.Daemon.BriefingSweepMinutes) * time.Minute
	}
	if briefingInterval <= 0 {
		briefingInterval = defaultBriefingSweepInterval
	}
	purgeInterval := opts.PurgeInterval
	if purgeInterval <= 0 {
		purgeInterval = defaultPurgeInterval
	}
	janitorSyncInterval := opts.JanitorSyncInterval
	if janitorSyncInterval <= 0 {
		janitorSyncInterval = defaultJanitorSyncInterval
	}

	launchIfDown := opts.LaunchIfDown
	if !launchIfDown && prof.Daemon != nil && prof.Daemon.LaunchIfDown != nil {
		launchIfDown = *prof.Daemon.LaunchIfDown
	}

	startSessions := opts.StartSessions
	if !startSessions && prof.Daemon != nil && prof.Daemon.StartSessions != nil {
		startSessions = *prof.Daemon.StartSessions
	}

	updateCheckDisabled := opts.UpdateCheckDisabled
	if !updateCheckDisabled && prof.Daemon != nil && prof.Daemon.UpdateCheck != nil && !*prof.Daemon.UpdateCheck {
		updateCheckDisabled = true
	}
	updateCheckInterval := opts.UpdateCheckInterval
	if updateCheckInterval <= 0 {
		updateCheckInterval = defaultUpdateCheckInterval
	}
	buildVer := strings.TrimSpace(opts.BuildVersion)
	// A development build (anything upgrade.IsReleaseBuild rejects) makes no
	// release request unless the profile sets daemon.update_check: true. An
	// explicit false (above) disables the check for every build.
	updateCheckExplicit := prof.Daemon != nil && prof.Daemon.UpdateCheck != nil && *prof.Daemon.UpdateCheck
	updateChecker := opts.UpdateChecker
	if updateChecker == nil && !updateCheckDisabled && buildVer != "" && (upgrade.IsReleaseBuild(buildVer) || updateCheckExplicit) {
		updateCheckTransport := opts.UpdateCheckTransport
		updateChecker = func(ctx context.Context) (UpdateCheckState, error) {
			return CheckLatestRelease(ctx, UpdateCheckOptions{
				CurrentVersion: buildVer,
				Transport:      updateCheckTransport,
				Now:            nowFn,
			})
		}
	}

	repos := make(map[string]string)
	if prof.Cockpit != nil {
		for k, v := range prof.Cockpit.Repos {
			repos[k] = v
		}
	}
	for k, v := range opts.Repos {
		repos[k] = v
	}

	adapters := make(map[string]harness.WakeAdapter, len(opts.Adapters))
	for k, a := range opts.Adapters {
		if a == nil {
			continue
		}
		adapters[strings.ToLower(strings.TrimSpace(k))] = a
	}

	runtimes := make([]string, 0, len(opts.Runtimes))
	for _, r := range opts.Runtimes {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			runtimes = append(runtimes, trimmed)
		}
	}

	var wakeHub *WakeHub
	if !opts.DisableWakeHub {
		if opts.WakeHub != nil {
			wakeHub = opts.WakeHub
		} else {
			wakeHub = NewWakeHub("", machineID)
		}
		if opts.BuildVersion != "" || opts.BuildCommit != "" || opts.BinaryPath != "" || opts.BinarySHA256 != "" {
			wakeHub.SetBuildInfo(opts.BuildVersion, opts.BuildCommit, opts.BinaryPath, opts.BinarySHA256)
		}
		wakeHub.SetInventoryConfig(opts.DataDir, opts.ConfigDir)
		wakeHub.setHomeDir(homeDir)
	}

	d := &Daemon{
		dataDir:               opts.DataDir,
		homeDir:               homeDir,
		configDir:             opts.ConfigDir,
		machineID:             machineID,
		label:                 label,
		cockpit:               opts.Cockpit,
		memory:                opts.Memory,
		messages:              opts.Messages,
		repos:                 repos,
		runtimes:              runtimes,
		adapters:              adapters,
		notify:                opts.Notify,
		pollSeconds:           pollSeconds,
		maxParallelTurns:      maxParallel,
		turnTimeout:           turnTimeout,
		launchIfDown:          launchIfDown,
		startSessions:         startSessions,
		briefingSweepInterval: briefingInterval,
		purgeInterval:         purgeInterval,
		janitorSyncInterval:   janitorSyncInterval,
		buildVersion:          buildVer,
		buildCommit:           strings.TrimSpace(opts.BuildCommit),
		doctorSummary:         opts.DoctorSummary,
		updateCheckDisabled:   updateCheckDisabled,
		updateCheckInterval:   updateCheckInterval,
		updateChecker:         updateChecker,
		disableWakeHub:        opts.DisableWakeHub,
		skipWakeHTTPListen:    opts.SkipWakeHTTPListen,
		now:                   nowFn,
		startedAt:             nowFn().UTC().Format(time.RFC3339),
		initWarn:              profWarn,
		wakeHub:               wakeHub,
		wakeCh:                make(chan struct{}, 1),
		fleetIndexCh:          make(chan struct{}, 1),
		seatLocks:             make(map[string]*sync.Mutex),
	}
	d.nodePush = newNodePusher(d)
	d.approvals = newApprovalsLoop(opts, homeDir)
	// What the last run recorded about each delivery queue is where this one
	// starts: a stop that is still true keeps its history, and the first pass that
	// completes without one logs the recovery and clears the record, even when a
	// restart or a one-shot run had nothing to send.
	if d.cockpit != nil && d.cockpit.Configured() && d.dataDir != "" {
		if st, ok := cockpit.ReadDeliveryState(d.dataDir, d.cockpit.Config().IngestURL); ok {
			d.deliveryState = st
			d.outboxSync.stopClass = st.Outbox.StopClass
			d.memorySync.stopClass = st.Memory.StopClass
		}
	}
	return d, nil
}

func loadOptionalProfileConfig(configDir string) (formats.ProfileConfig, error) {
	profPath := filepath.Join(configDir, "profile.yaml")
	raw, err := os.ReadFile(profPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return formats.ProfileConfig{}, nil
		}
		return formats.ProfileConfig{}, fmt.Errorf("read %s: %w", profPath, err)
	}
	prof, err := formats.LoadProfileYAML(raw)
	if err != nil {
		return formats.ProfileConfig{}, fmt.Errorf("parse %s: %w", profPath, err)
	}
	return prof, nil
}

// onceHandshakeBudget bounds the one handshake fetch made before the first tick.
const onceHandshakeBudget = 2 * time.Second

// primeHandshake is for a first tick with no cached handshake (a fresh data
// directory, or `daemon run -once`): the client reads that cache to know which
// route families this Cockpit offers, and nothing earlier has filled it. It makes
// one bounded GetMeta and caches the answer; a failure is logged and the tick
// goes on exactly as it did without a cache. A legacy server (404) is cached as
// legacy, which keeps every call as it was. The node pusher keeps the cache fresh
// afterwards.
func (d *Daemon) primeHandshake(ctx context.Context) {
	if d.cockpit == nil || !d.cockpit.Configured() || d.dataDir == "" {
		return
	}
	if cockpit.ReadMetaCache(d.dataDir, d.cockpit.Config().APIURL).Status != cockpit.HandshakeUnknown {
		return
	}
	mctx, cancel := context.WithTimeout(ctx, onceHandshakeBudget)
	defer cancel()
	hs, cacheErr, err := cockpit.FetchHandshake(mctx, d.cockpit, d.dataDir, d.now())
	if err != nil {
		d.logf("warn: cockpit handshake unavailable before the relay claim: %v", err)
		return
	}
	if cacheErr != nil {
		d.logf("warn: cache cockpit handshake: %v", cacheErr)
	}
	d.nodePush.adoptHandshake(hs) // the pusher does not fetch it a second time
}

// Run starts the daemon lifecycle. When once is true, it performs a single
// claim/dispatch/janitor cycle, waits for spawned turns, flushes the spool,
// and releases all resources cleanly.
func (d *Daemon) Run(ctx context.Context, once bool) error {
	if ctx == nil {
		ctx = context.Background()
	}

	// Refuse startup if legacy v6 shell relay is alive before acquiring lock or calling relay/claim.
	if strings.TrimSpace(d.homeDir) != "" {
		if active, pid, lockDir := DetectLegacyRelayLock(d.homeDir); active {
			return fmt.Errorf("legacy rooms-relay.sh is active (pid=%d, lock=%s); stop rooms-relay.sh before starting opskit daemon", pid, lockDir)
		}
	}

	paths := StatePaths(d.dataDir)
	lock, err := AcquireDaemonLock(paths.Lock)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	logger, err := NewRotatingLogger(paths.Log, 0)
	if err != nil {
		return err
	}
	d.logger = logger
	defer func() {
		_ = logger.Close()
		d.logger = nil
	}()
	if d.initWarn != "" {
		d.logf("warn: %s", d.initWarn)
	}

	spool, err := NewSpool(paths.SpoolDir)
	if err != nil {
		return err
	}
	d.spool = spool
	// Run owns the node pusher for as long as it runs: its goroutine is released
	// (stopped and awaited) on every return path, before the logger closes and the
	// daemon lock is released, so nothing writes into the data directory after Run.
	defer d.nodePush.own()()
	d.startedAt = d.now().UTC().Format(time.RFC3339)

	if recovered, recErr := spool.RecoverInterrupted(d.machineID); recErr != nil {
		return fmt.Errorf("recover interrupted spool: %w", recErr)
	} else if recovered > 0 {
		d.logf("recovered %d interrupted turn(s) into pending spool", recovered)
	}

	var hubWg sync.WaitGroup
	var hubCancel context.CancelFunc
	if !d.disableWakeHub && d.wakeHub != nil && !d.skipWakeHTTPListen {
		var hubCtx context.Context
		hubCtx, hubCancel = context.WithCancel(context.Background())
		hubWg.Add(1)
		go func() {
			defer hubWg.Done()
			if err := d.wakeHub.Start(hubCtx, d.dataDir); err != nil {
				d.logf("wakehub stopped: %v", err)
			}
		}()
		defer func() {
			hubCancel()
			hubWg.Wait()
		}()
	}

	sem := make(chan struct{}, d.maxParallelTurns)
	var turnWg sync.WaitGroup

	if once {
		var onceUpdateWg sync.WaitGroup
		if !d.updateCheckDisabled && d.updateChecker != nil {
			onceUpdateWg.Add(1)
			go func() {
				defer onceUpdateWg.Done()
				d.performUpdateCheck(ctx)
			}()
		}
		d.primeHandshake(ctx)
		claimErr := d.runTick(ctx, sem, &turnWg)
		turnWg.Wait()
		onceUpdateWg.Wait()
		if ctx.Err() == nil {
			if err := d.drainSpool(ctx); err != nil {
				d.logf("warn: final spool drain: %v", err)
			}
		} else {
			flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = d.drainSpool(flushCtx)
			cancel()
		}
		return claimErr
	}

	// Initial tick: flush spool -> relay/claim & dispatch -> janitor. A fresh data
	// directory has no cached handshake yet, so the first claim would otherwise
	// call a family the Cockpit may not offer.
	d.primeHandshake(ctx)
	claimErr := d.runTick(ctx, sem, &turnWg)

	var streamWg sync.WaitGroup
	if d.cockpit != nil && d.cockpit.Configured() {
		streamWg.Add(1)
		go func() {
			defer streamWg.Done()
			d.runStreamLoop(ctx)
		}()
	}

	var approvalsWg sync.WaitGroup
	defer approvalsWg.Wait()
	if d.approvals != nil && d.approvals.derive != nil {
		approvalsWg.Add(1)
		go func() {
			defer approvalsWg.Done()
			d.runApprovalsLoop(ctx)
		}()
	}

	var updateWg sync.WaitGroup
	if !d.updateCheckDisabled && d.updateChecker != nil {
		updateWg.Add(1)
		go func() {
			defer updateWg.Done()
			d.runUpdateCheckLoop(ctx)
		}()
	}

	pollInterval := time.Duration(d.pollSeconds) * time.Second
	if pollInterval <= 0 {
		pollInterval = time.Duration(defaultPollSeconds) * time.Second
	}
	var backoff time.Duration
	var relayWake, fleetIndex spacedWaker
	defer relayWake.stop()
	defer fleetIndex.stop()

	for {
		wait := pollInterval
		if claimErr != nil {
			if backoff <= 0 {
				backoff = pollInterval * 2
			} else {
				backoff *= 2
			}
			if backoff > maxPollBackoff {
				backoff = maxPollBackoff
			}
			wait = backoff
		} else {
			backoff = 0
		}

		timer := time.NewTimer(wait)
	waiting:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				updateWg.Wait()
				streamWg.Wait()
				turnWg.Wait()
				flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = d.drainSpool(flushCtx)
				cancel()
				return nil
			case <-d.wakeCh:
				// A relay wake ticks at once, or arms one trailing tick if the last
				// wake ticked within the floor; the poll timer keeps running.
				if relayWake.wake(time.Now()) {
					timer.Stop()
					break waiting
				}
			case <-relayWake.C():
				relayWake.fired(time.Now())
				timer.Stop()
				break waiting
			case <-d.fleetIndexCh:
				// A fleet-index wake refetches the index and leaves the poll timer running.
				if fleetIndex.wake(time.Now()) {
					d.refreshFleetIndexCache(ctx, true)
				}
			case <-fleetIndex.C():
				fleetIndex.fired(time.Now())
				d.refreshFleetIndexCache(ctx, true)
			case <-timer.C:
				break waiting
			}
		}

		if ctx.Err() != nil {
			continue
		}
		claimErr = d.runTick(ctx, sem, &turnWg)
	}
}

func (d *Daemon) runUpdateCheckLoop(ctx context.Context) {
	d.performUpdateCheck(ctx)
	interval := d.updateCheckInterval
	if interval <= 0 {
		interval = defaultUpdateCheckInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.performUpdateCheck(ctx)
		}
	}
}

func (d *Daemon) performUpdateCheck(ctx context.Context) {
	if d.updateCheckDisabled || d.updateChecker == nil || ctx.Err() != nil {
		return
	}
	st, err := d.updateChecker(ctx)
	if ctx.Err() != nil && err != nil {
		return
	}
	nowStr := d.now().UTC().Format(time.RFC3339)
	if st.Version == 0 {
		st.Version = 1
	}
	if st.CheckedAt == "" {
		st.CheckedAt = nowStr
	}
	if st.CurrentVersion == "" {
		st.CurrentVersion = d.buildVersion
	}
	var refused *ReleaseSourceRefusedError
	switch {
	case errors.As(err, &refused):
		// The release source refused the request or has no release: record that
		// it ran, say so once per process at info level, and stay quiet after.
		if d.updateRefusalLogged.CompareAndSwap(false, true) {
			d.logf("info: release update check: %v; later refusals are recorded in update-check.json, not logged", err)
		}
		st.UpdateAvailable = false
		st.Error = ""
		st.SourceStatus = refused.Status
	case err != nil:
		d.logf("warn: release update check: %v", err)
		st.UpdateAvailable = false
		if st.Error == "" {
			st.Error = redact.DLP(err.Error())
		}
	}
	if werr := WriteUpdateCheck(d.dataDir, st); werr != nil {
		d.logf("warn: write %s: %v", UpdateCheckFilename, werr)
	}
}

func (d *Daemon) runTick(ctx context.Context, sem chan struct{}, turnWg *sync.WaitGroup) error {
	if err := d.drainSpool(ctx); err != nil {
		d.logf("warn: drain spool: %v", err)
	}
	claimErr := d.pollAndDispatch(ctx, sem, turnWg)
	d.runJanitor(ctx)
	return claimErr
}

func (d *Daemon) logf(format string, args ...any) {
	if d.logger == nil {
		return
	}
	_ = d.logger.Printf(format, args...)
}

func (d *Daemon) signalWake() {
	if d.wakeCh == nil {
		return
	}
	select {
	case d.wakeCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) signalFleetIndex() {
	if d.fleetIndexCh == nil {
		return
	}
	select {
	case d.fleetIndexCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) seatMutex(seatKey string) *sync.Mutex {
	d.seatMu.Lock()
	defer d.seatMu.Unlock()
	mu, ok := d.seatLocks[seatKey]
	if !ok {
		mu = &sync.Mutex{}
		d.seatLocks[seatKey] = mu
	}
	return mu
}
