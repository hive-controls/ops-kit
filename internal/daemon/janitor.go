package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/fleetindex"
	"github.com/hive-controls/ops-kit/internal/store"
)

const (
	outboxRedeliverBudget = 3 * time.Second
	memoryPushBudget      = 3 * time.Second
	terminalBusMaxAge     = 30 * 24 * time.Hour
)

type briefingsLedger struct {
	Version int               `json:"version"`
	Seen    map[string]string `json:"seen"`
}

func (d *Daemon) runJanitor(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}

	nowFn := d.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	syncInterval := d.janitorSyncInterval
	if syncInterval <= 0 {
		syncInterval = defaultJanitorSyncInterval
	}
	purgeInterval := d.purgeInterval
	if purgeInterval <= 0 {
		purgeInterval = defaultPurgeInterval
	}

	// 1 & 2. Redeliver local-only Bus v2 outbox rows and push unsynced memory
	// entries. Each queue has its own schedule and backoff, so one that is stuck
	// (a route the Cockpit does not serve) never slows the other.
	if d.cockpit != nil && d.cockpit.Configured() {
		if d.messages != nil && d.outboxSync.due(now) {
			res, err := d.cockpit.RedeliverLocalOutbox(ctx, d.messages, outboxRedeliverBudget)
			for _, id := range res.Conflicts {
				d.logf("warn: bus message %s: the Cockpit already holds it in its own state (complete answered 409); the local row is stamped synced", id)
			}
			for _, r := range res.Refused {
				d.logf("warn: bus message %s refused for good (%s); kept locally in the refused state, see `opskit outbox list`", r.ID, r.Reason)
			}
			d.finishQueue(&d.outboxSync, cockpit.QueueOutbox, "bus outbox", now, syncInterval, res, err)
		}
		if d.memory != nil && d.memorySync.due(now) {
			res, err := d.cockpit.PushUnsyncedMemory(ctx, d.memory, memoryPushBudget)
			for _, r := range res.Refused {
				d.logf("warn: memory entry %s refused for good (%s); kept locally in the refused state, see `opskit outbox list`", r.ID, r.Reason)
			}
			d.finishQueue(&d.memorySync, cockpit.QueueMemory, "memory push", now, syncInterval, res, err)
		}
	}

	// 3. Purge aged terminal Bus rows (> 30d, synced only), throttled to purgeInterval.
	if d.messages != nil && (d.lastPurge.IsZero() || now.Sub(d.lastPurge) >= purgeInterval) {
		d.lastPurge = now
		cutoff := now.Add(-terminalBusMaxAge)
		if purged, err := d.messages.PurgeExpired(ctx, cutoff, false); err != nil {
			d.logf("warn: purge expired terminal bus rows: %v", err)
		} else if purged > 0 {
			d.logf("purged %d expired terminal bus row(s)", purged)
		}
	}

	// 4. Sweep closed rooms for briefings (throttled by BriefingSweepInterval).
	if d.cockpit != nil && d.cockpit.Configured() && d.memory != nil {
		d.sweepClosedRoomBriefings(ctx)
	}

	// 5. Refresh live Fleet Index cache (<data-dir>/fleet-index.json) if exposed by Cockpit.
	if d.cockpit != nil && d.cockpit.Configured() {
		d.refreshFleetIndexCache(ctx, false)
	}

	// 6. Push the node inventory to Cockpit on start, change, or the hourly heartbeat.
	// The tick only stats two files; the work runs in a bounded background goroutine.
	d.nodePush.tick(ctx, now)
}

// queueSync is one local queue's delivery schedule: when it is next due, its
// current backoff while it keeps stopping, and the stop it is in ("" when none).
type queueSync struct {
	next      time.Time
	backoff   time.Duration
	stopClass string
}

func (q *queueSync) due(now time.Time) bool { return q.next.IsZero() || !now.Before(q.next) }

// finishQueue schedules the queue's next pass and records what happened. A pass
// that stops backs the queue off (doubling from twice the interval to the cap,
// never below the server's Retry-After); a stop is logged when it starts and when
// its class changes, and its end is logged once, not on every attempt. The state
// doctor reads (cockpit.DeliveryState) is written on those transitions and when a
// row was delivered.
func (d *Daemon) finishQueue(q *queueSync, name, label string, now time.Time, interval time.Duration, res cockpit.QueueResult, err error) {
	st := &d.deliveryState.Outbox
	if name == cockpit.QueueMemory {
		st = &d.deliveryState.Memory
	}
	dirty := false
	switch {
	case res.StopClass == "":
		if q.stopClass != "" {
			d.logf("info: %s delivery resumed (was stopped: %s)", label, q.stopClass)
			q.stopClass, st.StopClass, st.StopSince, st.Refusal = "", "", time.Time{}, cockpit.CredentialRefusal{}
			dirty = true
		}
		q.backoff, q.next = 0, now.Add(interval)
	default:
		if q.stopClass != res.StopClass || st.Refusal != res.Refusal {
			if q.stopClass != res.StopClass && !d.notOffered(err) {
				d.logf("warn: %s delivery stopped (%s): %v", label, res.StopClass, err)
			}
			if q.stopClass == "" {
				st.StopSince = now
			}
			q.stopClass, st.StopClass, st.Refusal = res.StopClass, res.StopClass, res.Refusal
			dirty = true
		}
		backoff := q.backoff * 2
		if q.backoff <= 0 {
			backoff = interval * 2
		}
		backoff = max(backoff, res.RetryAfter) // the server's Retry-After is a lower bound
		q.backoff = min(backoff, maxJanitorSyncBackoff)
		q.next = now.Add(q.backoff)
	}
	if res.Synced > 0 {
		st.LastSuccessAt = now
		dirty = true
		if name == cockpit.QueueOutbox {
			d.logf("redelivered %d local bus outbox message(s)", res.Synced)
		}
	}
	if dirty {
		d.deliveryState.ServerURL = d.cockpit.Config().IngestURL
		if werr := cockpit.WriteDeliveryState(d.dataDir, d.deliveryState); werr != nil {
			d.logf("warn: record delivery state: %v", werr)
		}
	}
}

func (d *Daemon) sweepClosedRoomBriefings(ctx context.Context) {
	now := d.now().UTC()
	if !d.lastBriefingSweep.IsZero() && now.Sub(d.lastBriefingSweep) < d.briefingSweepInterval {
		return
	}
	d.lastBriefingSweep = now

	paths := StatePaths(d.dataDir)
	ledger, err := loadBriefingsLedger(paths.BriefingsLedger)
	if err != nil {
		d.logf("warn: load briefings ledger: %v", err)
		return
	}

	rooms, err := d.cockpit.ListClosedRooms(ctx)
	if err != nil {
		if !d.notOffered(err) {
			d.logf("warn: list closed rooms: %v", err)
		}
		return
	}

	dirty := false
	for _, room := range rooms {
		if ctx.Err() != nil {
			break
		}
		roomID := strings.TrimSpace(room.ID)
		if roomID == "" {
			continue
		}
		if _, seen := ledger.Seen[roomID]; seen {
			continue
		}

		detail, err := d.cockpit.GetRoom(ctx, roomID)
		if err != nil {
			if d.notOffered(err) {
				break
			}
			d.logf("warn: get closed room %s: %v", roomID, err)
			continue
		}

		briefSummary := ""
		if detail.Brief != nil {
			briefSummary = detail.Brief.Summary
		}
		summary := firstNonEmpty(
			briefSummary,
			detail.Room.Purpose,
			room.Purpose,
			detail.Room.WaitingReason,
			room.WaitingReason,
		)
		if summary == "" {
			ledger.Seen[roomID] = now.Format(time.RFC3339)
			dirty = true
			continue
		}

		roomName := firstNonEmpty(detail.Room.Name, room.Name, roomID)
		project := inferRoomProject(detail, room, d.repos)
		scope := "fleet"
		if project != "" {
			scope = "project"
		}

		origin := ""
		if d.machineID != "" {
			origin = cockpit.OriginID(d.machineID) // the one origin function (OwnsOrigin compares with it)
		}
		_, err = d.memory.WriteEntry(ctx, store.Entry{
			ID:            "room-briefing-" + roomID,
			Project:       project,
			Scope:         scope,
			Runtime:       "daemon",
			OriginMachine: origin,
			Kind:          "briefing",
			Title:         "Room Briefing: " + roomName,
			Summary:       truncateText(summary, 200),
			Body:          summary,
			Tags:          []string{"room-briefing", roomID},
			SyncedAt:      now.Format(time.RFC3339),
		})
		if err != nil {
			d.logf("warn: write room briefing %s to memory: %v", roomID, err)
			continue
		}

		ledger.Seen[roomID] = now.Format(time.RFC3339)
		dirty = true
	}

	if dirty {
		if err := saveBriefingsLedger(paths.BriefingsLedger, ledger); err != nil {
			d.logf("warn: save briefings ledger: %v", err)
		}
	}
}

func (d *Daemon) refreshFleetIndexCache(ctx context.Context, force bool) {
	if d.cockpit == nil || !d.cockpit.Configured() {
		return
	}
	now := d.now().UTC()
	if !force && !d.lastFleetIndexRefresh.IsZero() && now.Sub(d.lastFleetIndexRefresh) < d.briefingSweepInterval {
		return
	}
	d.lastFleetIndexRefresh = now

	raw, err := d.cockpit.GetFleetIndex(ctx)
	if err != nil {
		var apiErr *cockpit.APIError
		if (errors.As(err, &apiErr) && apiErr.StatusCode == 404) || d.notOffered(err) {
			return
		}
		d.logf("warn: fetch fleet index: %v", err)
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return
	}
	if _, err := fleetindex.Parse(raw, "fleet-index.json"); err != nil {
		d.logf("warn: decode fleet index response: %v", err)
		return
	}
	if err := os.MkdirAll(d.dataDir, 0o700); err != nil {
		d.logf("warn: mkdir %s for fleet index cache: %v", d.dataDir, err)
		return
	}
	cachePath := filepath.Join(d.dataDir, "fleet-index.json")
	formatted := append([]byte(strings.TrimSpace(string(raw))), '\n')
	if err := atomicfile.WriteAtomic(cachePath, formatted, 0o600, atomicfile.WriteOptions{}); err != nil {
		d.logf("warn: write fleet index cache: %v", err)
	}
}

func loadBriefingsLedger(path string) (briefingsLedger, error) {
	ledger := briefingsLedger{
		Version: 1,
		Seen:    make(map[string]string),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ledger, nil
		}
		return ledger, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return ledger, nil
	}
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return ledger, fmt.Errorf("decode %s: %w", path, err)
	}
	if ledger.Version == 0 {
		ledger.Version = 1
	}
	if ledger.Seen == nil {
		ledger.Seen = make(map[string]string)
	}
	return ledger, nil
}

func saveBriefingsLedger(path string, ledger briefingsLedger) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	if ledger.Version == 0 {
		ledger.Version = 1
	}
	if ledger.Seen == nil {
		ledger.Seen = make(map[string]string)
	}
	encoded, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal briefings ledger: %w", err)
	}
	encoded = append(encoded, '\n')
	return atomicfile.WriteAtomic(path, encoded, 0o600, atomicfile.WriteOptions{})
}

func inferRoomProject(detail cockpitapi.RoomDetailResponse, room cockpitapi.RoomSummary, repos map[string]string) string {
	memberLists := [][]cockpitapi.SeatInfo{
		detail.Members,
		detail.Room.Members,
		room.Members,
	}
	for _, members := range memberLists {
		for _, m := range members {
			repo := strings.TrimSpace(m.Repo)
			if repo != "" {
				if _, ok := repos[repo]; ok {
					return repo
				}
			}
		}
	}
	for _, members := range memberLists {
		for _, m := range members {
			if repo := strings.TrimSpace(m.Repo); repo != "" {
				return repo
			}
		}
	}
	return ""
}

func truncateText(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	if maxRunes <= 0 {
		return trimmed
	}
	runes := []rune(trimmed)
	if len(runes) <= maxRunes {
		return trimmed
	}
	return strings.TrimSpace(string(runes[:maxRunes]))
}
