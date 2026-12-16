package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const (
	nodePushDoctorTimeout = 20 * time.Second
	nodePushMetaTimeout   = 5 * time.Second
	nodePushRetryBase     = 30 * time.Second
	nodePushRetryMax      = 10 * time.Minute
	nodePushAuthBackoff   = 5 * time.Minute
	nodePushAuthFast      = 3 // consecutive credential rejections retried at nodePushAuthBackoff
)

// maxPushedNameRunes is the longest name the Cockpit accepts, in characters.
const maxPushedNameRunes = 128

// safeInventoryName reports whether a repo slug or overlay name may be pushed:
// exactly the Cockpit's name rule (cockpitapi.OverlayInventory), because it
// refuses the whole push when one name breaks it. A name is 1 to maxPushedNameRunes
// characters of valid UTF-8, has no "/", "\" or ":" (the local files are
// user-editable, and a path or drive colon must not travel), no control
// character, no U+FFFD, no format character (Cf) other than U+200C and U+200D
// (Persian spelling, emoji sequences), and is not "." or "..". Non-ASCII letters
// are legitimate.
func safeInventoryName(s string) bool {
	if s == "" || s == "." || s == ".." || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxPushedNameRunes {
		return false
	}
	for _, r := range s {
		switch {
		case r == '/' || r == '\\' || r == ':':
			return false
		case r == utf8.RuneError || unicode.IsControl(r):
			return false
		case unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d':
			return false
		}
	}
	return true
}

// PushedInventory is the form of the local inventory a daemon shares with
// Cockpit: every absolute local path (repos[].root, overlays[].path), the update
// check's free-text error and local state-file version, and anything else the
// contract type does not declare is dropped. Slugs, names and booleans stay,
// after a defence-in-depth check of the hand-editable values: the release URL
// is re-validated, and repos or overlays whose name fails safeInventoryName are
// skipped (skipped counts them).
func (n NodeInventory) PushedInventory() (out cockpitapi.NodeInventory, skipped int) {
	out = cockpitapi.NodeInventory{
		Version:       n.Version,
		MachineID:     n.MachineID,
		OpskitVersion: n.OpskitVersion,
		Commit:        n.Commit,
		OS:            n.OS,
		Arch:          n.Arch,
		CollectedAt:   n.CollectedAt,
	}
	// The pushed update_check is the result of a check that succeeded, and nothing
	// else. A refused (source_status) or failed (error) attempt is not a result:
	// it stays in update-check.json, the log and doctor, because without error text
	// a record with no latest_version would read as "current". The state file holds
	// only the last attempt, so no older successful result is pushed in its place.
	if uc := n.UpdateCheck; uc != nil && uc.SourceStatus == 0 && uc.Error == "" {
		out.UpdateCheck = &cockpitapi.InventoryUpdateCheck{
			CheckedAt:       uc.CheckedAt,
			CurrentVersion:  uc.CurrentVersion,
			LatestVersion:   uc.LatestVersion,
			ReleaseURL:      sanitizeReleaseHTMLURL(uc.ReleaseURL),
			Prerelease:      uc.Prerelease,
			UpdateAvailable: uc.UpdateAvailable,
		}
	}
	for _, ov := range n.Overlays {
		if !safeInventoryName(ov.Name) {
			skipped++
			continue
		}
		out.Overlays = append(out.Overlays, cockpitapi.OverlayInventory{
			Name:              ov.Name,
			Enabled:           ov.Enabled,
			TrustedAdoptRules: ov.TrustedAdoptRules,
			Exists:            ov.Exists,
			HeadCommit:        ov.HeadCommit,
		})
	}
	for _, r := range n.Repos {
		if !safeInventoryName(r.Slug) {
			skipped++
			continue
		}
		out.Repos = append(out.Repos, cockpitapi.RepoInventory{
			Slug:       r.Slug,
			Projection: r.Projection,
			PublicRepo: r.PublicRepo,
			Exists:     r.Exists,
			UpdatedAt:  r.UpdatedAt,
		})
	}
	return out, skipped
}

// nodePushDigest identifies a pushed document independent of when it was
// collected: collected_at and the doctor's generated_at are blanked.
func nodePushDigest(req cockpitapi.NodePushRequest) string {
	req.Inventory.CollectedAt = ""
	if req.Doctor != nil {
		doc := *req.Doctor
		doc.GeneratedAt = ""
		req.Doctor = &doc
	}
	raw, _ := json.Marshal(req)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type fileSig struct {
	exists bool
	size   int64
	mod    int64
}

func statSig(path string) fileSig {
	info, err := os.Stat(path)
	if err != nil {
		return fileSig{}
	}
	return fileSig{exists: true, size: info.Size(), mod: info.ModTime().UnixNano()}
}

// nodePusher pushes the node inventory to Cockpit (ADR-0007 Decision 6): on
// start, on a detected change of profile.yaml or repos.json, and at least once
// per interval.
//
// Lifetime. The pusher starts a goroutine only while an owner has called own,
// and that owner's release stops new ones and waits for the one in flight.
// Daemon.Run is the owner: it holds the pusher for as long as it runs, so a
// slow or unreachable Cockpit never delays relay polling, and nothing outlives
// Run. Outside an owner (a caller that drives a single janitor tick, as tests
// do) tick runs the push to completion before it returns, bounded by the push,
// meta and doctor deadlines, so the caller never leaves a goroutine writing into
// its data directory behind.
type nodePusher struct {
	d             *Daemon
	interval      time.Duration
	doctorTimeout time.Duration
	metaTimeout   time.Duration

	mu         sync.Mutex // guards the fields below; never held across I/O
	running    bool
	owned      bool // an owner holds the pusher: pushes may run in the background
	started    bool
	sig        [2]fileSig
	ack        cockpit.PushState
	haveAck    bool
	retryAt    time.Time
	failures   int
	authFails  int
	doctorBusy bool
	metaNeeded bool
	handshake  cockpit.Handshake
	doctor     *cockpitapi.DoctorSummary
	doctorAt   time.Time
	loggedOnce map[string]bool
	lastLogKey string
	wg         sync.WaitGroup
}

func newNodePusher(d *Daemon) *nodePusher {
	return &nodePusher{
		d:             d,
		interval:      cockpit.HandshakeRefreshInterval,
		doctorTimeout: nodePushDoctorTimeout,
		metaTimeout:   nodePushMetaTimeout,
		metaNeeded:    true,
		loggedOnce:    make(map[string]bool),
	}
}

func (p *nodePusher) enabled() bool {
	return p != nil && p.d.cockpit != nil && p.d.cockpit.Configured() && p.d.dataDir != ""
}

func (p *nodePusher) currentSig() [2]fileSig {
	var sig [2]fileSig
	if p.d.configDir != "" {
		sig[0] = statSig(filepath.Join(p.d.configDir, "profile.yaml"))
	}
	sig[1] = statSig(filepath.Join(p.d.dataDir, repos.RegistryFilename))
	return sig
}

// own makes the caller the owner of the pusher's background work: until the
// returned release is called, tick runs a due push in a goroutine. release stops
// new goroutines, then waits for the one in flight, so after it returns nothing
// of the pusher is running. The caller's context bounds the work; the owner
// must cancel it before or while releasing if it does not want to wait out the
// deadlines.
func (p *nodePusher) own() (release func()) {
	if p == nil {
		return func() {}
	}
	p.mu.Lock()
	p.owned = true
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		p.owned = false
		p.mu.Unlock()
		p.wg.Wait()
	}
}

// tick is called from the janitor. Under an owner it plans on the cheap file
// stats and hands the work to a goroutine. Without one it runs the due push to
// completion before returning.
func (p *nodePusher) tick(ctx context.Context, now time.Time) {
	if !p.enabled() {
		return
	}
	reason, ok := p.plan(now)
	if !ok {
		return
	}
	p.mu.Lock()
	background := p.owned
	if background {
		p.wg.Add(1) // under the lock, so release's Wait sees it
	}
	p.mu.Unlock()
	if !background {
		p.execute(ctx, now, reason)
		return
	}
	go func() {
		defer p.wg.Done()
		p.execute(ctx, now, reason)
	}()
}

// wait blocks until any background push in flight returns; its work is bounded
// by the push, meta and doctor deadlines.
func (p *nodePusher) wait() {
	if p != nil {
		p.wg.Wait()
	}
}

// stepSync runs one tick to completion in the caller's goroutine.
func (p *nodePusher) stepSync(ctx context.Context, now time.Time) {
	if !p.enabled() {
		return
	}
	if reason, ok := p.plan(now); ok {
		p.execute(ctx, now, reason)
	}
}

// plan decides whether a push attempt is due and claims the single running slot.
// A failure backs off every trigger except a newly detected change.
func (p *nodePusher) plan(now time.Time) (string, bool) {
	sig := p.currentSig()
	p.mu.Lock()
	needLoad := !p.started
	p.mu.Unlock()
	var (
		loaded cockpit.PushState
		haveLd bool
	)
	if needLoad {
		loaded, haveLd = cockpit.ReadPushState(p.d.dataDir, p.d.cockpit.Config().IngestURL)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return "", false
	}
	var reason string
	switch {
	case !p.started:
		reason = "start"
		p.ack, p.haveAck = loaded, haveLd
	case sig != p.sig:
		reason = "change"
	case !p.retryAt.IsZero() && !now.Before(p.retryAt):
		reason = "retry"
	case p.retryAt.IsZero() && p.ackDue(now):
		reason = "interval"
	default:
		return "", false
	}
	p.started = true
	p.sig = sig
	p.running = true
	return reason, true
}

// ackDue reports whether the last acknowledgement is missing, in the future
// (clock moved back) or at least one interval old. Callers hold p.mu.
func (p *nodePusher) ackDue(now time.Time) bool {
	if !p.haveAck {
		return true
	}
	age, ok := p.ack.AckAge(now)
	return !ok || age >= p.interval
}

func (p *nodePusher) finish() {
	p.mu.Lock()
	p.running = false
	p.mu.Unlock()
}

func (p *nodePusher) setRetry(now time.Time, after time.Duration) {
	p.mu.Lock()
	p.retryAt = now.Add(after)
	p.mu.Unlock()
}

// logOnce logs msg the first time key is seen in this daemon run.
func (p *nodePusher) logOnce(key, format string, args ...any) {
	p.mu.Lock()
	seen := p.loggedOnce[key]
	p.loggedOnce[key] = true
	p.mu.Unlock()
	if !seen {
		p.d.logf(format, args...)
	}
}

// logChange logs when the failure class differs from the last one logged, so a
// persistent failure is one line, not one per retry. A success resets it.
func (p *nodePusher) logChange(key, format string, args ...any) {
	p.mu.Lock()
	changed := p.lastLogKey != key
	p.lastLogKey = key
	p.mu.Unlock()
	if changed {
		p.d.logf(format, args...)
	}
}

func (p *nodePusher) retryBackoff() time.Duration {
	p.mu.Lock()
	p.failures++
	n := p.failures
	p.mu.Unlock()
	backoff := nodePushRetryBase
	for i := 1; i < n && backoff < nodePushRetryMax; i++ {
		backoff *= 2
	}
	if backoff > nodePushRetryMax {
		backoff = nodePushRetryMax
	}
	return backoff
}

func (p *nodePusher) execute(ctx context.Context, now time.Time, reason string) {
	defer p.finish()
	client := p.d.cockpit
	cfg := client.Config()

	if !p.ensureHandshake(ctx, now, client, cfg) {
		return
	}

	if cfg.IngestURL == "" || p.d.machineID == "" {
		p.logOnce("inert-machine", "node inventory push disabled: Cockpit ingest URL or machine id not configured")
		p.setRetry(now, p.interval)
		return
	}
	if !client.MachineCredentialAvailable(ctx) {
		p.logChange("no-credential", "node inventory push waiting: no machine credential resolves (%s)", cockpit.MachineTokenSetting)
		p.setRetry(now, nodePushAuthBackoff)
		return
	}

	inv := CollectNodeInventory(ctx, InventoryOptions{
		DataDir:       p.d.dataDir,
		ConfigDir:     p.d.configDir,
		MachineID:     p.d.machineID,
		OpskitVersion: p.d.buildVersion,
		Commit:        p.d.buildCommit,
		Now:           func() time.Time { return now },
	})

	p.refreshDoctor(ctx, now, reason == "start")

	p.mu.Lock()
	doc := p.doctor
	ack, haveAck := p.ack, p.haveAck
	p.mu.Unlock()
	pushed, skipped := inv.PushedInventory()
	if skipped > 0 {
		p.logOnce("unsafe-names", "node inventory: %d repo/overlay entr(ies) with unsafe names were not pushed", skipped)
	}
	req := cockpitapi.NodePushRequest{
		Label:     normalizeClaimLabel(p.d.label),
		Inventory: pushed,
		Doctor:    doc,
	}
	digest := nodePushDigest(req)
	// A push is due unless the server holds this very document, acknowledged within
	// the interval, and nothing since has failed: a failed attempt (the handshake
	// included) leaves the acknowledgement in place but is recorded as the last
	// outcome, and only a push can replace that record.
	if age, fresh := ack.AckAge(now); haveAck && fresh && ack.Digest == digest && age < p.interval && ack.LastAttemptAcknowledged() {
		p.mu.Lock()
		p.retryAt = time.Time{}
		p.mu.Unlock()
		return
	}

	err := client.PushNode(ctx, req)
	if ctx.Err() != nil {
		return
	}
	p.record(now, cfg, digest, err)
}

// attempt records the outcome class of this attempt in inventory-push.json
// without touching the last acknowledgement. The class is from a closed set; no
// status body or error text is written.
func (p *nodePusher) attempt(now time.Time, cfg cockpit.Config, outcome string, refusal cockpit.CredentialRefusal) {
	if err := cockpit.WritePushAttempt(p.d.dataDir, cfg.IngestURL, outcome, now, refusal); err != nil {
		p.logChange("write-state", "warn: record node inventory push attempt: %v", err)
	}
	// The in-memory record follows the file, so "is a push due" reads one record.
	p.mu.Lock()
	p.ack.Outcome = outcome
	p.mu.Unlock()
}

// record classifies a push result, records it, and sets acknowledgement or backoff.
func (p *nodePusher) record(now time.Time, cfg cockpit.Config, digest string, err error) {
	status := 0
	var apiErr *cockpit.APIError
	transportErr := err
	if errors.As(err, &apiErr) {
		status, transportErr = apiErr.StatusCode, nil
	}
	disp := cockpit.Classify(status, transportErr)
	if err == nil {
		disp = cockpit.Delivered
	}

	switch {
	case disp == cockpit.Delivered:
		st := cockpit.PushState{ServerURL: cfg.IngestURL, Digest: digest, AcknowledgedAt: now.UTC(), Outcome: cockpit.PushAcknowledged}
		p.mu.Lock()
		p.ack, p.haveAck = st, true
		p.retryAt = time.Time{}
		p.failures, p.authFails = 0, 0
		p.lastLogKey = ""
		p.mu.Unlock()
		if werr := cockpit.WritePushState(p.d.dataDir, st); werr != nil {
			p.logChange("write-state", "warn: record node inventory push: %v", werr)
		}
	case errors.Is(err, cockpit.ErrNoToken) || status == 401 || status == 403:
		p.attempt(now, cfg, cockpit.PushRefusedAuth, cockpit.RefusalOf(err))
		p.logChange("auth", "warn: node inventory push rejected (credential): %v", err)
		p.mu.Lock()
		p.authFails++
		fast := p.authFails <= nodePushAuthFast
		p.mu.Unlock()
		if fast {
			p.setRetry(now, nodePushAuthBackoff)
		} else {
			p.setRetry(now, p.interval)
		}
	case status == 404:
		p.attempt(now, cfg, cockpit.PushNotServed, cockpit.CredentialRefusal{})
		p.logOnce("push-404", "node inventory push: Cockpit does not serve %s; will retry hourly", cockpitapi.RouteFleetNodes)
		p.setRetry(now, p.interval)
	case disp == cockpit.RetryLater:
		p.attempt(now, cfg, cockpit.PushUnreachable, cockpit.CredentialRefusal{})
		p.mu.Lock()
		p.metaNeeded = true
		p.mu.Unlock()
		p.logChange("retry", "warn: node inventory push failed, will retry: %v", err)
		backoff := p.retryBackoff()
		if apiErr != nil && apiErr.RetryAfter > 0 && (status == 429 || status == 503) {
			backoff = min(max(apiErr.RetryAfter, nodePushRetryBase), p.interval)
		}
		p.setRetry(now, backoff)
	default: // other 4xx: the document was refused; wait for a change or the interval
		p.attempt(now, cfg, cockpit.PushRefused, cockpit.CredentialRefusal{})
		p.logChange("refused", "warn: node inventory push refused: %v", err)
		p.setRetry(now, p.interval)
	}
}

// ensureHandshake fetches Cockpit's meta at start and after the connection was
// last seen failing, and caches it. It reports whether a push may proceed.
func (p *nodePusher) ensureHandshake(ctx context.Context, now time.Time, client *cockpit.Client, cfg cockpit.Config) bool {
	p.mu.Lock()
	hs := p.handshake
	// The cached handshake is also refreshed whenever it is older than the push
	// interval, whatever else happened (S7): the relay claim and the MCP server read
	// that cache and never the network, so a server that gained or lost a capability
	// is noticed within one interval, not only after a connection failure.
	need := p.metaNeeded || hs.FetchedAt.IsZero() || now.Sub(hs.FetchedAt) >= p.interval
	p.mu.Unlock()

	if need {
		mctx, cancel := context.WithTimeout(ctx, p.metaTimeout)
		fetched, cacheErr, err := cockpit.FetchHandshake(mctx, client, p.d.dataDir, now)
		cancel()
		if ctx.Err() != nil {
			return false
		}
		if err != nil {
			p.attempt(now, cfg, cockpit.PushUnreachable, cockpit.CredentialRefusal{})
			p.logChange("meta", "warn: cockpit handshake unavailable: %v", err)
			p.setRetry(now, p.retryBackoff())
			return false
		}
		if cacheErr != nil {
			p.logChange("write-meta", "warn: cache cockpit handshake: %v", cacheErr)
		}
		if fetched.Status == cockpit.HandshakeLegacy {
			p.logOnce("meta-404", "cockpit handshake: server has no %s (legacy, unversioned)", cockpitapi.RouteMeta)
		}
		hs = fetched
		p.mu.Lock()
		p.metaNeeded = false
		p.handshake = hs
		p.mu.Unlock()
	}

	if hs.Status == cockpit.HandshakeIncompatible {
		p.attempt(now, cfg, cockpit.PushIncompatible, cockpit.CredentialRefusal{})
		p.logOnce("incompatible", "cockpit contract %q is incompatible with kit contract %s; node inventory push disabled until the server is upgraded",
			hs.Meta.ContractVersion, cockpitapi.ContractVersion)
		p.holdAndRecheck(now)
		return false
	}
	// Capability strings gate features (ADR-0007 Decision 3.4). Only the full
	// meta form is authoritative: the short form and a legacy server say nothing,
	// so for those the push is attempted and classified by status.
	if !hs.Offers(cockpitapi.CapabilityFleetNodes) {
		p.attempt(now, cfg, cockpit.PushNotServed, cockpit.CredentialRefusal{})
		p.logOnce("not-served", "node inventory push disabled: Cockpit does not advertise %q", cockpitapi.CapabilityFleetNodes)
		p.holdAndRecheck(now)
		return false
	}
	return true
}

// adoptHandshake gives the pusher a handshake fetched elsewhere in this run, so
// its first push does not fetch /v1/meta again.
func (p *nodePusher) adoptHandshake(hs cockpit.Handshake) {
	p.mu.Lock()
	p.handshake, p.metaNeeded = hs, false
	p.mu.Unlock()
}

// holdAndRecheck stops pushing for an interval and re-fetches meta afterwards,
// so a server upgraded in the meantime is noticed.
func (p *nodePusher) holdAndRecheck(now time.Time) {
	p.mu.Lock()
	p.metaNeeded = true
	p.mu.Unlock()
	p.setRetry(now, p.interval)
}

// refreshDoctor runs the machine-scope doctor summary on start and once per
// interval, under the doctor deadline. A failed run keeps the previous summary.
// The run is a goroutine so the deadline holds even for a check that ignores its
// context; while such a run is still going, the next refresh is skipped rather
// than starting another.
func (p *nodePusher) refreshDoctor(ctx context.Context, now time.Time, force bool) {
	fn := p.d.doctorSummary
	p.mu.Lock()
	due := fn != nil && (force || p.doctor == nil || now.Sub(p.doctorAt) >= p.interval)
	busy := p.doctorBusy
	if due && !busy {
		p.doctorBusy = true
	}
	p.mu.Unlock()
	if !due {
		return
	}
	if busy {
		p.logOnce("doctor-busy", "node doctor summary skipped: the previous run has not returned")
		return
	}
	dctx, cancel := context.WithTimeout(ctx, p.doctorTimeout)
	defer cancel()
	type result struct {
		sum cockpitapi.DoctorSummary
		err error
	}
	ch := make(chan result, 1)
	go func() {
		sum, err := fn(dctx)
		p.mu.Lock()
		p.doctorBusy = false
		p.mu.Unlock()
		ch <- result{sum, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			p.logChange("doctor", "warn: node doctor summary: %v", r.err)
		} else {
			p.mu.Lock()
			p.doctor = &r.sum
			p.mu.Unlock()
		}
	case <-dctx.Done():
		p.logChange("doctor", "warn: node doctor summary exceeded %s", p.doctorTimeout)
	}
	p.mu.Lock()
	p.doctorAt = now
	p.mu.Unlock()
}
