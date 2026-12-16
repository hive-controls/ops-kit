package doctor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// DefaultHandshakeProbeTimeout bounds the live handshake probe doctor makes
// (unless the daemon's stream is connected, which verifies the handshake).
const DefaultHandshakeProbeTimeout = cockpit.HandshakeProbeTimeout

// connectionCheckIDs are the checks about this machine's own Cockpit
// connection. They are excluded from the summary pushed to Cockpit: the push
// would otherwise report its own, not-yet-acknowledged state back to the server.
var connectionCheckIDs = map[string]bool{
	cockpitHandshakeCheckID: true,
	nodePushCheckID:         true,
	streamCheckID:           true,
	deliveryCheckID:         true,
}

const (
	cockpitHandshakeCheckID = "cockpit.handshake"
	nodePushCheckID         = "cockpit.node_push"
	streamCheckID           = "cockpit.stream"
	deliveryCheckID         = "cockpit.delivery"
	legacyHandshakeMessage  = "legacy (unversioned)"
)

// CockpitCheckOptions wires the Cockpit doctor checks. Every field is optional
// in tests; the CLI sets Load and DataDir.
type CockpitCheckOptions struct {
	// Load resolves the Cockpit client. A nil client means Cockpit is not configured.
	Load func() (*cockpit.Client, cockpit.Config, error)
	// DataDir holds cockpit-meta.json, inventory-push.json and stream-state.json.
	DataDir string
	// Now defaults to time.Now.
	Now func() time.Time
	// Delivery reads what the local queues toward the Cockpit hold: rows still
	// waiting and rows the Cockpit refused for good. Nil means nothing is known,
	// reported as empty.
	Delivery func(recentSince time.Time) store.DeliverySummary
	// ProbeTimeout bounds the live handshake probe. Default 2s.
	ProbeTimeout time.Duration
}

func (o CockpitCheckOptions) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// NewCockpitChecks returns the machine-scope Cockpit checks: the contract
// handshake, the node inventory push, the wake stream and the delivery of bus
// rows and memory entries. None writes a file, and none touches the network
// except the single bounded handshake probe. No message contains a credential.
func NewCockpitChecks(opts CockpitCheckOptions) []Check {
	return []Check{NewCockpitHandshakeCheck(opts), NewNodePushCheck(opts), NewStreamCheck(opts), NewDeliveryCheck(opts)}
}

func loadCockpit(opts CockpitCheckOptions) (*cockpit.Client, cockpit.Config, error) {
	if opts.Load == nil {
		return nil, cockpit.Config{}, nil
	}
	return opts.Load()
}

// NewCockpitHandshakeCheck builds "cockpit.handshake": the contract handshake with
// the configured Cockpit. `live` means verified now: a probe that just succeeded
// (one request, bounded by ProbeTimeout, 2s by default) or the daemon's stream
// connected right now. A cached handshake that could not be re-verified is
// reported `armed` with its age; with no cache and no answer it is
// `present-inert`.
func NewCockpitHandshakeCheck(opts CockpitCheckOptions) Check {
	return CheckFunc{
		CheckID: cockpitHandshakeCheckID,
		Fn: func(ctx context.Context) CheckResult {
			res := CheckResult{ID: cockpitHandshakeCheckID, Name: "Cockpit Handshake"}
			client, cfg, err := loadCockpit(opts)
			if err != nil {
				res.Status, res.Mechanism = StatusFail, MechPresentInert
				res.Message = "cockpit configuration is unreadable"
				res.Hint = "run `opskit doctor --json` and fix profile.yaml or equip.yaml"
				return res
			}
			if client == nil || !client.Configured() {
				res.Status, res.Mechanism = StatusPass, MechAbsent
				res.Message = "no Cockpit configured (standalone offline mode)"
				return res
			}

			now := opts.now()
			cached := cockpit.ReadMetaCache(opts.DataDir, cfg.APIURL)
			haveCache := cached.Status != cockpit.HandshakeUnknown

			// Evidence 1: the daemon's stream is connected right now, so the
			// server is answering it and the cached handshake is in force. No
			// probe is needed.
			if cached.Status == cockpit.HandshakeCompatible {
				if streamURL, serr := cockpit.StreamURL(cfg); serr == nil && streamURL != "" {
					if st, rerr := cockpit.ReadStreamState(opts.DataDir, streamURL); rerr == nil && st.Live(now, streamLiveWindow) {
						return handshakeResult(res, cached, "the daemon's stream is connected; handshake cached "+formatAge(now.Sub(cached.FetchedAt))+" ago", now, true)
					}
				}
			}
			// Evidence 2: one probe made now, bounded by the probe deadline.
			probed, perr := probeHandshake(ctx, client, opts)
			if perr == nil {
				out := handshakeResult(res, probed, "verified now by a probe", now, true)
				if note := staleCacheNote(cached, probed, now); note != "" {
					out.Status = StatusWarn
					out.Message += "; " + note
					out.Hint = "the handshake cache gates the CLI and the daemon: the daemon re-reads it hourly, and a CLI call it refuses re-reads it once it is older than " + formatAge(cockpit.HandshakeRefreshInterval) + "; `opskit daemon run -once` refreshes it now"
				}
				return out
			}
			if !haveCache {
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = "Cockpit unreachable; contract handshake unknown"
				res.Hint = "the daemon records the handshake when it reaches the server"
				return res
			}
			// The probe failed. The cached handshake is still what gates features
			// (offline-first), so the mechanism is armed, not inert; it is not
			// live because nothing verified it now.
			return handshakeResult(res, cached, fmt.Sprintf("cached %s ago and not re-verified: the Cockpit did not answer a probe just now", formatAge(now.Sub(cached.FetchedAt))), now, false)
		},
	}
}

// staleCacheNote says, in one clause, that the cached handshake differs from what
// this probe just read: the capabilities the server now offers that the cache does
// not, and the ones the cache lists that the server no longer does. It is empty when
// they agree, when there is no cache, or when the probe carried no capability list
// (the short, unauthenticated meta form says nothing about capabilities). The check
// writes no file; what refreshes the cache is named in the hint.
func staleCacheNote(cached, probed cockpit.Handshake, now time.Time) string {
	if cached.Status == cockpit.HandshakeUnknown || !probed.FullForm() {
		return ""
	}
	have := map[string]bool{}
	for _, c := range cached.Meta.Capabilities {
		have[c] = true
	}
	now2 := map[string]bool{}
	var gained, lost []string
	for _, c := range probed.Meta.Capabilities {
		now2[c] = true
		if !have[c] {
			gained = append(gained, c)
		}
	}
	for _, c := range cached.Meta.Capabilities {
		if !now2[c] {
			lost = append(lost, c)
		}
	}
	if len(gained) == 0 && len(lost) == 0 {
		return ""
	}
	sort.Strings(gained)
	sort.Strings(lost)
	parts := []string{}
	if len(gained) > 0 {
		parts = append(parts, "now offers "+strings.Join(gained, ", "))
	}
	if len(lost) > 0 {
		parts = append(parts, "no longer offers "+strings.Join(lost, ", "))
	}
	return fmt.Sprintf("the handshake cache is out of date (cached %s ago; the server %s)", formatAge(now.Sub(cached.FetchedAt)), strings.Join(parts, " and "))
}

func probeHandshake(ctx context.Context, client *cockpit.Client, opts CockpitCheckOptions) (cockpit.Handshake, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.ProbeTimeout
	if timeout <= 0 {
		timeout = DefaultHandshakeProbeTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	meta, err := client.GetMeta(pctx)
	if errors.Is(err, cockpit.ErrLegacyServer) {
		return cockpit.Handshake{Status: cockpit.HandshakeLegacy, FetchedAt: opts.now()}, nil
	}
	if err != nil {
		return cockpit.Handshake{}, err
	}
	return cockpit.EvaluateMeta(meta, opts.now()), nil
}

// handshakeResult renders a handshake. verified says whether it was verified now
// (a probe that just succeeded, or a connected daemon stream); only a verified
// compatible handshake is live. A compatible one that could not be re-verified
// is armed: the cache is in force and gates features, but nothing confirms it.
func handshakeResult(res CheckResult, hs cockpit.Handshake, evidence string, now time.Time, verified bool) CheckResult {
	switch hs.Status {
	case cockpit.HandshakeCompatible:
		res.Status, res.Mechanism = StatusPass, MechLive
		if !verified {
			res.Status, res.Mechanism = StatusWarn, MechArmed
			res.Hint = "the daemon refreshes the handshake when it reaches the server; check connectivity to the Cockpit URL"
		}
		res.Message = fmt.Sprintf("contract %s compatible with kit %s (mode %s; %s)",
			hs.Meta.ContractVersion, cockpitapi.ContractVersion, hs.Meta.Mode, evidence)
	case cockpit.HandshakeIncompatible:
		res.Status, res.Mechanism = StatusFail, MechPresentInert
		res.Message = fmt.Sprintf("server contract %q is incompatible with kit contract %s (MAJOR must match; %s)",
			hs.Meta.ContractVersion, cockpitapi.ContractVersion, evidence)
		res.Hint = "upgrade the Cockpit server or the kit so the contract MAJOR versions match"
	default: // legacy
		res.Status, res.Mechanism = StatusWarn, MechArmed
		res.Message = legacyHandshakeMessage + " (" + evidence + ")"
		res.Hint = "the server predates GET /v1/meta; features gated on capabilities stay off"
	}
	return res
}

// NewNodePushCheck builds "cockpit.node_push": whether this machine's daemon is
// pushing its node inventory to Cockpit, from the acknowledgement it recorded.
func NewNodePushCheck(opts CockpitCheckOptions) Check {
	return CheckFunc{
		CheckID: nodePushCheckID,
		Fn: func(ctx context.Context) CheckResult {
			res := CheckResult{ID: nodePushCheckID, Name: "Cockpit Node Inventory Push"}
			client, cfg, err := loadCockpit(opts)
			if err != nil {
				res.Status, res.Mechanism = StatusFail, MechPresentInert
				res.Message = "cockpit configuration is unreadable"
				return res
			}
			if client == nil || !client.Configured() {
				res.Status, res.Mechanism = StatusPass, MechAbsent
				res.Message = "no Cockpit configured (standalone offline mode)"
				return res
			}
			if cfg.MachineID == "" {
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = "no machine id configured; the node inventory is not pushed"
				res.Hint = cockpit.MachineIDHint
				return res
			}
			if !client.MachineCredentialAvailable(ctx) {
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = "no machine credential resolves (" + cockpit.MachineTokenSetting + "); the node inventory is not pushed"
				res.Hint = cockpit.CredentialHint(0, cfg.MachineID, "")
				return res
			}

			now := opts.now()
			st, ok := cockpit.ReadPushState(opts.DataDir, cfg.IngestURL)
			if !ok {
				res.Status, res.Mechanism = StatusWarn, MechArmed
				res.Message = "the daemon has not attempted a node inventory push yet"
				res.Hint = "the daemon pushes on start; check that `opskit daemon` is running"
				return res
			}
			lastAttempt := "no attempt time recorded"
			if !st.LastAttemptAt.IsZero() {
				lastAttempt = "last attempt " + formatAge(now.Sub(st.LastAttemptAt)) + " ago"
			}
			lastSuccess := "never acknowledged"
			ackAge, hasAck := st.AckAge(now)
			if hasAck {
				lastSuccess = "last acknowledged " + formatAge(ackAge) + " ago"
			}
			// A recorded failure is retried by a running daemon within
			// cockpit.PushRetryHorizon. One older than that was not, so the hints that
			// promise a retry say the daemon has not made it instead.
			notRetried := !st.LastAttemptAt.IsZero() && now.Sub(st.LastAttemptAt) > cockpit.PushRetryHorizon
			const daemonIdle = "the daemon has not tried again since, though a running one does within the hour; check that `opskit daemon` is running"
			switch st.Outcome {
			case cockpit.PushNotServed:
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = fmt.Sprintf("this Cockpit does not serve node inventory (%s)", lastAttempt)
				res.Hint = "the server lacks " + cockpitapi.RouteFleetNodes + " or the fleet.nodes capability: if cockpit.handshake reports the cache out of date, the daemon re-reads it within the hour; otherwise upgrade the Cockpit server"
				if notRetried {
					res.Hint = daemonIdle + "; if it is, the server lacks " + cockpitapi.RouteFleetNodes + " or the fleet.nodes capability: upgrade the Cockpit server"
				}
			case cockpit.PushIncompatible:
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = fmt.Sprintf("the Cockpit contract is incompatible; node inventory is not pushed (%s)", lastAttempt)
				res.Hint = "see cockpit.handshake: upgrade the Cockpit server or the kit so the contract MAJOR versions match"
			case cockpit.PushRefusedAuth:
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = fmt.Sprintf("Cockpit did not accept this machine's credential (%s)", lastAttempt)
				res.Hint = st.Refusal.Hint(cfg.MachineID)
			case cockpit.PushRefused:
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = fmt.Sprintf("Cockpit refused the node inventory document (%s)", lastAttempt)
				res.Hint = "see daemon.log for the refusal; the daemon retries on the next change or hourly"
				if notRetried {
					res.Hint = "see daemon.log for the refusal; " + daemonIdle
				}
			case cockpit.PushUnreachable:
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = fmt.Sprintf("Cockpit was unreachable at the last push attempt (%s; %s)", lastAttempt, lastSuccess)
				res.Hint = "the daemon retries with backoff; check connectivity to the Cockpit ingest URL"
				if notRetried {
					res.Hint = daemonIdle + "; then check connectivity to the Cockpit ingest URL"
				}
			default: // acknowledged, or a file that predates outcome recording
				switch {
				case !hasAck:
					res.Status, res.Mechanism = StatusWarn, MechArmed
					res.Message = "no node inventory push acknowledged yet"
					res.Hint = "the daemon pushes on start; check that `opskit daemon` is running"
				case ackAge > 2*cockpitapi.InventoryMaxPushInterval:
					res.Status, res.Mechanism = StatusWarn, MechArmed
					res.Message = fmt.Sprintf("last node inventory push acknowledged %s ago (stale)", formatAge(ackAge))
					res.Hint = "the daemon pushes at least hourly and has not attempted since; check that `opskit daemon` is running"
				default:
					res.Status, res.Mechanism = StatusPass, MechLive
					res.Message = fmt.Sprintf("last node inventory push acknowledged %s ago", formatAge(ackAge))
				}
			}
			return res
		},
	}
}

// streamLiveWindow is how recent the daemon's last contact with the stream must
// be for it to count as live (cockpitapi.StreamPingInterval, twice).
const streamLiveWindow = 2 * cockpitapi.StreamPingInterval

// NewStreamCheck builds "cockpit.stream": whether this machine's daemon holds
// the Cockpit wake stream open, from the state the daemon recorded in
// stream-state.json. It never opens a connection.
//
//	absent         no Cockpit URL, so there is no stream
//	present-inert  streaming cannot work: no usable credential, or the server
//	               refused it or does not serve the stream, so the daemon polls
//	armed          configured and the daemon is connecting, reconnecting or not yet seen
//	live           connected, and the server was heard from (an event or a
//	               keep-alive comment) within twice the ping interval
//
// A live state is believed even if this process cannot resolve the token itself:
// the daemon's environment may hold what the doctor's does not.
func NewStreamCheck(opts CockpitCheckOptions) Check {
	return CheckFunc{
		CheckID: streamCheckID,
		Fn: func(ctx context.Context) CheckResult {
			res := CheckResult{ID: streamCheckID, Name: "Cockpit Wake Stream"}
			client, cfg, err := loadCockpit(opts)
			if err != nil {
				res.Status, res.Mechanism = StatusFail, MechPresentInert
				res.Message = "cockpit configuration is unreadable"
				return res
			}
			if client == nil || !client.Configured() {
				res.Status, res.Mechanism = StatusPass, MechAbsent
				res.Message = "no Cockpit configured (standalone offline mode)"
				return res
			}
			streamURL, err := cockpit.StreamURL(cfg)
			if err != nil {
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = "the Cockpit stream URL is invalid; the daemon polls instead of streaming"
				res.Hint = "check cockpit_url, api_url and stream_url in profile.yaml"
				return res
			}
			if streamURL == "" {
				res.Status, res.Mechanism = StatusPass, MechAbsent
				res.Message = "no Cockpit stream URL (set cockpit_url, api_url or stream_url)"
				return res
			}

			now := opts.now()
			st, readErr := cockpit.ReadStreamState(opts.DataDir, streamURL)
			have := readErr == nil
			if have && st.Live(now, streamLiveWindow) {
				res.Status, res.Mechanism = StatusPass, MechLive
				label := cockpit.StreamCredentialLabel(st.Credential)
				if st.LastSeenAt.IsZero() {
					res.Message = fmt.Sprintf("connected with the %s (nothing heard yet; connected %s ago)", label, formatAge(now.Sub(st.ConnectedAt)))
				} else {
					res.Message = fmt.Sprintf("connected with the %s (last heard from the server %s ago)", label, formatAge(now.Sub(st.LastSeenAt)))
				}
				return res
			}

			res.Status, res.Mechanism = StatusWarn, MechPresentInert
			if have && st.Outcome == cockpit.StreamRefusedAuth {
				res.Message = fmt.Sprintf("Cockpit refused the stream credential (%s); the daemon stopped streaming and polls", cockpit.StreamCredentialLabel(st.Credential))
				res.Hint = st.Refusal.Hint(cfg.MachineID)
				return res
			}
			if have && st.Outcome == cockpit.StreamNotServed {
				res.Message = "this Cockpit does not serve the wake stream (or redirects it); the daemon stopped streaming and polls"
				res.Hint = "upgrade the Cockpit server or correct stream_url, then restart the daemon"
				return res
			}
			kind, usable := cockpit.StreamCredential(ctx, client)
			if !usable && !(have && st.Credential != "") {
				res.Message = "no machine credential resolves (" + cockpit.MachineTokenSetting + "); the daemon polls instead of streaming"
				res.Hint = cockpit.CredentialHint(0, cfg.MachineID, "")
				return res
			}

			res.Status, res.Mechanism = StatusWarn, MechArmed
			res.Hint = "the daemon polls meanwhile; check that `opskit daemon` is running"
			label := cockpit.StreamCredentialLabel(kind)
			if have && st.Credential != "" {
				label = cockpit.StreamCredentialLabel(st.Credential)
			}
			switch {
			case errors.Is(readErr, cockpit.ErrStreamStateUnreadable):
				res.Message = "configured, not connected: the stream state file is unreadable (corrupt, or written by another version)"
				res.Hint = "the daemon rewrites it when it next connects; check that `opskit daemon` is running"
			case !have:
				res.Message = fmt.Sprintf("configured, not connected: the daemon has not recorded a stream connection (would use the %s)", label)
			case st.ClockDiffers(now):
				res.Message = "configured, not connected: the recorded stream state is dated in the future (the clock differs from the daemon's)"
				res.Hint = "check that the system clock is correct; the daemon polls meanwhile"
			case st.Outcome == cockpit.StreamConnected:
				res.Message = fmt.Sprintf("configured, not connected: the server was last heard from %s ago (%s)", formatAge(now.Sub(st.LastActivity())), label)
			case st.Outcome == cockpit.StreamConnecting:
				res.Message = fmt.Sprintf("configured, not connected: the daemon is connecting (%s)", label)
			default:
				res.Message = fmt.Sprintf("configured, not connected: the stream dropped and the daemon is reconnecting (%s)", label)
			}
			return res
		},
	}
}

// deliveryRefusedWindow is how long a refusal makes cockpit.delivery warn; older
// refused rows are counted in the message only.
const deliveryRefusedWindow = 7 * 24 * time.Hour

// deliveryBacklogGrace is how long rows may wait with no delivery ever seen
// before the check warns that nothing is delivering them.
const deliveryBacklogGrace = 10 * time.Minute

var stopClassHints = map[string]string{
	cockpit.StopConfig:      cockpit.MachineIDHint,
	cockpit.StopNotServed:   "the Cockpit does not serve the route (bus or memory) per the cached handshake: if cockpit.handshake reports the cache out of date, the daemon re-reads it within the hour; otherwise upgrade the Cockpit server",
	cockpit.StopRedirect:    "the Cockpit URL redirects, which is never followed: set it to its final address in profile.yaml",
	cockpit.StopBusy:        "the Cockpit is busy; the daemon retries with backoff",
	cockpit.StopUnreachable: "check connectivity to the Cockpit ingest URL; the daemon retries with backoff",
	cockpit.StopLocal:       "a local store error; see daemon.log",
}

// NewDeliveryCheck builds "cockpit.delivery": whether bus rows and memory entries
// are actually reaching the Cockpit. It reads the two local databases read-only
// and the small delivery-state record the daemon keeps. `live` means a delivery
// was seen succeeding, or nothing waits and the last pass did not stop; rows
// waiting behind a stopped queue are `armed` with the stop reason named, a missing
// or invalid machine id is `present-inert`, and rows the Cockpit refused for good
// (kept locally, not retried) warn for seven days.
func NewDeliveryCheck(opts CockpitCheckOptions) Check {
	return CheckFunc{
		CheckID: deliveryCheckID,
		Fn: func(ctx context.Context) CheckResult {
			res := CheckResult{ID: deliveryCheckID, Name: "Cockpit Delivery"}
			client, cfg, err := loadCockpit(opts)
			if err != nil {
				res.Status, res.Mechanism = StatusFail, MechPresentInert
				res.Message = "cockpit configuration is unreadable"
				return res
			}
			if client == nil || !client.Configured() {
				res.Status, res.Mechanism = StatusPass, MechAbsent
				res.Message = "no Cockpit configured (standalone offline mode)"
				return res
			}
			if ferr := client.CheckIdentity(); ferr != nil {
				res.Status, res.Mechanism = StatusWarn, MechPresentInert
				res.Message = ferr.Error()
				var fault *cockpit.ConfigFaultError
				if errors.As(ferr, &fault) {
					res.Hint = fault.Hint
				}
				return res
			}
			now := opts.now()
			var sum store.DeliverySummary
			if opts.Delivery != nil {
				sum = opts.Delivery(now.Add(-deliveryRefusedWindow))
			}
			st, haveState := cockpit.ReadDeliveryState(opts.DataDir, cfg.IngestURL)
			backlog := sum.PendingMessages + sum.PendingMemory
			oldest := sum.OldestMessage
			if oldest.IsZero() || (!sum.OldestMemory.IsZero() && sum.OldestMemory.Before(oldest)) {
				oldest = sum.OldestMemory
			}
			lastOK := st.Outbox.LastSuccessAt
			if st.Memory.LastSuccessAt.After(lastOK) {
				lastOK = st.Memory.LastSuccessAt
			}
			var stops, stopHints []string
			for _, q := range []struct {
				name string
				st   cockpit.QueueState
			}{{"bus", st.Outbox}, {"memory", st.Memory}} {
				// The record is reported as it stands: a stop stays until a delivery pass
				// completes without one (the daemon reads the profile at start, so a
				// machine id set since needs the restart the hint names).
				if haveState && q.st.StopClass != "" {
					stops = append(stops, fmt.Sprintf("%s %s since %s ago", q.name, q.st.StopClass, formatAge(now.Sub(q.st.StopSince))))
					h := stopClassHints[q.st.StopClass]
					if q.st.StopClass == cockpit.StopCredential {
						h = q.st.Refusal.Hint(cfg.MachineID)
					}
					if h != "" && !slices.Contains(stopHints, h) {
						stopHints = append(stopHints, h)
					}
				}
			}
			recent := sum.RefusedMessagesRecent + sum.RefusedMemoryRecent
			total := sum.RefusedMessages + sum.RefusedMemory

			var msgs, hints []string
			res.Status, res.Mechanism = StatusPass, MechLive
			warn := func(m, h string) {
				res.Status, res.Mechanism = StatusWarn, MechArmed
				msgs = append(msgs, m)
				if h != "" {
					hints = append(hints, h)
				}
			}
			switch {
			case len(stops) > 0 && backlog > 0:
				warn(fmt.Sprintf("%d bus message(s) and %d memory entr(ies) are waiting (oldest %s) and delivery is stopped: %s", sum.PendingMessages, sum.PendingMemory, formatAge(now.Sub(oldest)), strings.Join(stops, "; ")), strings.Join(stopHints, "; "))
			case len(stops) > 0:
				warn("delivery is stopped: "+strings.Join(stops, "; "), strings.Join(stopHints, "; "))
			case backlog > 0 && now.Sub(lastOK) > deliveryBacklogGrace && now.Sub(oldest) > deliveryBacklogGrace:
				seen := "no delivery has been seen"
				if !lastOK.IsZero() {
					seen = fmt.Sprintf("the last delivery was %s ago", formatAge(now.Sub(lastOK)))
				}
				warn(fmt.Sprintf("%d bus message(s) and %d memory entr(ies) are waiting (oldest %s) and %s", sum.PendingMessages, sum.PendingMemory, formatAge(now.Sub(oldest)), seen), "check that `opskit daemon` is running")
			case backlog > 0:
				res.Mechanism = MechArmed
				msgs = append(msgs, fmt.Sprintf("%d bus message(s) and %d memory entr(ies) are waiting (oldest %s)", sum.PendingMessages, sum.PendingMemory, formatAge(now.Sub(oldest))))
			}
			if recent > 0 {
				warn(fmt.Sprintf("the Cockpit refused %d bus message(s) and %d memory entr(ies) for good in the last 7 days; they are kept locally and not retried", sum.RefusedMessagesRecent, sum.RefusedMemoryRecent),
					"`opskit outbox list` shows each refused row with its reason and `opskit outbox requeue` sends them again when the cause was on this machine; an id the Cockpit already holds under another machine id is refused again, so requeue will not help there")
			}
			if total > recent {
				msgs = append(msgs, fmt.Sprintf("%d older refused row(s) are kept locally (`opskit outbox list`)", total-recent))
			}
			if len(msgs) == 0 {
				if lastOK.IsZero() {
					msgs = append(msgs, "nothing is waiting for the Cockpit")
				} else {
					msgs = append(msgs, fmt.Sprintf("nothing is waiting; last delivery %s ago", formatAge(now.Sub(lastOK))))
				}
			}
			res.Message = strings.Join(msgs, "; ")
			res.Hint = strings.Join(hints, "; ")
			res.Details = map[string]any{
				"waiting_messages": sum.PendingMessages, "waiting_memory": sum.PendingMemory,
				"refused_messages": sum.RefusedMessages, "refused_memory": sum.RefusedMemory,
			}
			if len(stops) > 0 {
				res.Details["stopped"] = stops
			}
			if len(sum.Sample) > 0 {
				res.Details["recent_refusals"] = sum.Sample
			}
			return res
		},
	}
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

// PushSummary reduces a doctor Report to the form a machine shares with Cockpit:
// schema version, generated_at, counts and, per check, only id, status and
// mechanism. It carries no name, message, hint or details, which can contain
// local paths. The connection checks (connectionCheckIDs) are left out and the
// counts are those of the checks that remain.
func PushSummary(rep Report) cockpitapi.DoctorSummary {
	out := cockpitapi.DoctorSummary{
		SchemaVersion: rep.SchemaVersion,
		GeneratedAt:   rep.GeneratedAt,
		Checks:        make([]cockpitapi.DoctorCheck, 0, len(rep.Checks)),
	}
	for _, c := range rep.Checks {
		if connectionCheckIDs[c.ID] {
			continue
		}
		out.Checks = append(out.Checks, cockpitapi.DoctorCheck{
			ID:        c.ID,
			Status:    string(c.Status),
			Mechanism: string(c.Mechanism),
		})
		out.Summary.Total++
		switch c.Status {
		case StatusPass:
			out.Summary.Pass++
		case StatusWarn:
			out.Summary.Warn++
		case StatusFail:
			out.Summary.Fail++
		case StatusSkip:
			out.Summary.Skip++
		}
	}
	return out
}
