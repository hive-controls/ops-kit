package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

func validateMachineID(id string) error { return cockpit.ValidMachineID(strings.TrimSpace(id)) }

func validateSafeRepoKey(id string) error {
	if err := formats.SafeID(id); err != nil {
		return fmt.Errorf("invalid repo key %q", id)
	}
	return nil
}

func (d *Daemon) buildClaimPayload() (cockpitapi.RelayClaimRequest, error) {
	if err := validateMachineID(d.machineID); err != nil {
		return cockpitapi.RelayClaimRequest{}, err
	}

	filteredRepos := make([]string, 0, len(d.repos))
	for k, rawDir := range d.repos {
		if err := validateSafeRepoKey(k); err != nil {
			continue
		}
		dir := strings.TrimSpace(rawDir)
		if dir == "" {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		filteredRepos = append(filteredRepos, k)
	}
	sort.Strings(filteredRepos)
	if len(filteredRepos) > 100 {
		filteredRepos = filteredRepos[:100]
	}

	runtimes := d.detectRuntimes(context.Background())

	startedAt := d.startedAt
	if strings.TrimSpace(startedAt) == "" {
		startedAt = d.now().UTC().Format(time.RFC3339)
	}

	label := sanitizeClaimLabel(d.label, d.machineID)

	return cockpitapi.RelayClaimRequest{
		MachineID:      d.machineID,
		Label:          label,
		RelayStartedAt: startedAt,
		Repos:          filteredRepos,
		Runtimes:       runtimes,
		StartSessions:  d.startsAllowed(context.Background()),
	}, nil
}

func sanitizeClaimLabel(label, machineID string) string {
	for _, candidate := range []string{label, machineID} {
		if norm := normalizeClaimLabel(candidate); norm != "" {
			return norm
		}
	}
	return "opskit-host"
}

func normalizeClaimLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 40 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return ""
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func (d *Daemon) detectRuntimes(ctx context.Context) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(d.runtimes)+len(d.adapters))
	for _, rt := range d.runtimes {
		norm := strings.ToLower(strings.TrimSpace(rt))
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	var adapterNames []string
	for name, adapter := range d.adapters {
		if adapter == nil {
			continue
		}
		if adapter.Available(ctx) {
			adapterNames = append(adapterNames, name)
		}
	}
	sort.Strings(adapterNames)
	for _, name := range adapterNames {
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func (d *Daemon) drainSpool(ctx context.Context) error {
	if d.spool == nil || d.cockpit == nil || !d.cockpit.Configured() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.drainMu.Lock()
	defer d.drainMu.Unlock()

	pending, err := d.spool.ListPending()
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}

	var firstErr error
	for _, rec := range pending {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		turnID, err := parseRelayTurnID(rec.TurnID)
		if err != nil {
			d.logf("warn: moving pending turn %q to deadletter: %v", rec.TurnID, err)
			rec.Attempts++
			rec.LastError = redact.DLP(err.Error())
			if dlErr := d.spool.MoveDeadLetter(rec); dlErr != nil {
				d.logf("warn: move deadletter %s: %v", rec.TurnID, dlErr)
				if firstErr == nil {
					firstErr = dlErr
				}
			}
			continue
		}
		payload := cockpitapi.RelayDonePayload{
			TurnID:    turnID,
			MachineID: rec.MachineID,
			OK:        rec.OK,
			Reason:    rec.Reason,
			T3Status:  rec.T3Status,
			ThreadID:  rec.ThreadID,
			Said:      rec.Said,
		}

		err = d.cockpit.RelayDone(ctx, payload)
		status, transErr := extractHTTPStatus(err)
		disp := cockpit.Classify(status, transErr)

		if disp == cockpit.RefreshAuth {
			if refErr := d.cockpit.RefreshIngestToken(ctx); refErr != nil {
				d.logf("warn: refresh ingest token for turn %s: %v", rec.TurnID, refErr)
				if firstErr == nil {
					firstErr = refErr
				}
				continue
			}
			err = d.cockpit.RelayDone(ctx, payload)
			status, transErr = extractHTTPStatus(err)
			disp = cockpit.Classify(status, transErr)
		}

		switch disp {
		case cockpit.Delivered:
			if markErr := d.spool.MarkUploaded(rec.TurnID); markErr != nil {
				d.logf("warn: mark uploaded %s: %v", rec.TurnID, markErr)
				if firstErr == nil {
					firstErr = markErr
				}
			}
		case cockpit.DeadLetter:
			rec.Attempts++
			rec.LastHTTP = status
			if err != nil {
				rec.LastError = redact.DLP(err.Error())
			}
			if dlErr := d.spool.MoveDeadLetter(rec); dlErr != nil {
				d.logf("warn: move deadletter %s: %v", rec.TurnID, dlErr)
				if firstErr == nil {
					firstErr = dlErr
				}
			} else {
				d.logf("warn: moved turn %s to deadletter (http=%d)", rec.TurnID, status)
			}
		case cockpit.RetryLater, cockpit.RefreshAuth:
			// A Cockpit that does not offer rooms keeps the turn pending: nothing
			// is lost and nothing is logged each tick.
			if err != nil && !d.notOffered(err) && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func extractHTTPStatus(err error) (int, error) {
	if err == nil {
		return http.StatusOK, nil
	}
	var apiErr *cockpit.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode, nil
	}
	return 0, err
}

// notOffered reports whether err is the client declining to call a route family
// the cached handshake says this Cockpit does not offer (cockpit.Handshake.Offers,
// applied once, in the client). It is not a failure: the first time per
// capability it is noted at debug level, and every caller treats it as "nothing
// to do" instead of logging a warning on each tick.
func (d *Daemon) notOffered(err error) bool {
	var ns *cockpit.NotServedError
	if !errors.As(err, &ns) {
		return false
	}
	if _, seen := d.notOfferedLogged.LoadOrStore(ns.Capability, true); !seen {
		d.logf("debug: the Cockpit does not offer %q (its handshake does not advertise it); the daemon does not call that route family", ns.Capability)
	}
	return true
}

func (d *Daemon) pollAndDispatch(ctx context.Context, sem chan struct{}, wg *sync.WaitGroup) error {
	if d.cockpit == nil || !d.cockpit.Configured() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	payload, err := d.buildClaimPayload()
	if err != nil {
		d.logf("error: build relay claim payload: %v", err)
		return err
	}

	// The relay claim is a rooms route. The client does not call it when the
	// cached handshake is a full form that does not advertise rooms. With no
	// cached handshake, a legacy server, or a short form (which says nothing about
	// capabilities) the claim is attempted as before, and a 404 from a server that
	// does advertise rooms stays an error.
	claim, err := d.cockpit.RelayClaimAll(ctx, payload)
	turns := claim.Turns
	if err != nil {
		if d.notOffered(err) {
			return nil
		}
		var apiErr *cockpit.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnprocessableEntity {
			d.logf("ERROR: CLOCK SKEW or invalid relay claim payload (422): %v — verify system clock (NTP) and machine_id/repos", err)
		} else {
			d.logf("warn: relay/claim failed: %v", err)
		}
		return err
	}

	// Daemon starts (contract 1.7) come only to a claim that said
	// start_sessions; each runs on its own goroutine. Results a lost answer
	// left unreported are sent again on every tick.
	d.handleStarts(ctx, claim.Starts, wg)
	d.reportStarts(ctx)

	for _, turn := range turns {
		turnIDNum, err := parseRelayTurnID(turn.TurnID)
		if err != nil {
			d.logf("warn: skipping relay turn with invalid turn_id %v (room=%s handle=%s): %v", turn.TurnID, turn.Room, turn.Handle, err)
			continue
		}
		turnID := strconv.FormatInt(turnIDNum, 10)

		envelope := map[string]any{
			"turn_id":      turnIDNum,
			"machine_id":   d.machineID,
			"room":         turn.Room,
			"handle":       turn.Handle,
			"repo":         turn.Repo,
			"runtime":      turn.Runtime,
			"model":        turn.Model,
			"wake_kind":    turn.WakeKind,
			"wake_address": turn.WakeAddress,
			"lane":         turn.Lane,
			"created_at":   d.now().UTC().Format(time.RFC3339Nano),
		}
		if err := d.spool.SaveRunning(turnID, envelope); err != nil {
			d.logf("error: save running turn %s: %v", turnID, err)
			continue
		}

		wakeKind := strings.ToLower(strings.TrimSpace(turn.WakeKind))
		if wakeKind == "poll" {
			_ = d.spool.CommitPending(SpooledDone{
				TurnID:    turnID,
				MachineID: d.machineID,
				Room:      turn.Room,
				Handle:    turn.Handle,
				OK:        false,
				Reason:    "turn rejected: wake_kind=poll cannot be relay-dispatched",
			})
			_ = d.drainSpool(ctx)
			continue
		}
		if strings.TrimSpace(turn.Lane) != "" && strings.TrimSpace(turn.WakeAddress) == "" {
			_ = d.spool.CommitPending(SpooledDone{
				TurnID:    turnID,
				MachineID: d.machineID,
				Room:      turn.Room,
				Handle:    turn.Handle,
				OK:        false,
				Reason:    "turn rejected: lane specified without wake_address",
			})
			_ = d.drainSpool(ctx)
			continue
		}

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = d.spool.CommitPending(SpooledDone{
				TurnID:    turnID,
				MachineID: d.machineID,
				Room:      turn.Room,
				Handle:    turn.Handle,
				OK:        false,
				Reason:    "daemon shutting down before turn dispatch",
			})
			return ctx.Err()
		}

		wg.Add(1)
		go func(id string, tr cockpitapi.RelayTurn) {
			defer func() {
				<-sem
				wg.Done()
			}()

			seatKey := strings.TrimSpace(tr.Handle)
			if seatKey == "" {
				seatKey = strings.TrimSpace(tr.Runtime) + ":" + strings.TrimSpace(tr.Repo)
			}
			mu := d.seatMutex(seatKey)
			mu.Lock()
			defer mu.Unlock()

			d.executeTurn(ctx, id, tr)
		}(turnID, turn)
	}

	return nil
}

func (d *Daemon) executeTurn(ctx context.Context, turnID string, turn cockpitapi.RelayTurn) {
	turnCtx, cancel := context.WithTimeout(ctx, d.turnTimeout)
	defer cancel()

	wakeKind := strings.ToLower(strings.TrimSpace(turn.WakeKind))
	rt := strings.ToLower(strings.TrimSpace(turn.Runtime))
	adapter := d.adapters[rt]

	var done SpooledDone
	if wakeKind == "local" || wakeKind == "wait" {
		d.notifyLocalSeat(turnCtx, turn)
		done = SpooledDone{
			TurnID:    turnID,
			MachineID: d.machineID,
			Room:      turn.Room,
			Handle:    turn.Handle,
			OK:        true,
		}
	} else if adapter == nil {
		reason := fmt.Sprintf("no wake adapter registered for runtime %q", rt)
		d.logf("warn: turn %s (%s): %s", turnID, turn.Room, reason)
		done = SpooledDone{
			TurnID:    turnID,
			MachineID: d.machineID,
			Room:      turn.Room,
			Handle:    turn.Handle,
			OK:        false,
			Reason:    reason,
		}
	} else {
		payload := d.buildWakePayload(turn)
		if rich, ok := adapter.(harness.RichWakeAdapter); ok {
			res, err := rich.WakeRich(turnCtx, payload)
			reason := redact.DLP(strings.TrimSpace(res.Reason))
			if err != nil && reason == "" {
				reason = redact.DLP(err.Error())
			}
			okFlag := err == nil && res.OK
			if !okFlag && reason == "" {
				reason = "turn failed"
			}
			done = SpooledDone{
				TurnID:    turnID,
				MachineID: d.machineID,
				Room:      turn.Room,
				Handle:    turn.Handle,
				OK:        okFlag,
				Reason:    reason,
				T3Status:  res.Status,
				ThreadID:  res.ThreadID,
				Said:      res.Said,
			}
		} else {
			err := adapter.Wake(turnCtx, payload)
			reason := ""
			if err != nil {
				reason = redact.DLP(err.Error())
			}
			done = SpooledDone{
				TurnID:    turnID,
				MachineID: d.machineID,
				Room:      turn.Room,
				Handle:    turn.Handle,
				OK:        err == nil,
				Reason:    reason,
			}
		}

		if d.wakeHub != nil {
			seat := firstNonEmpty(turn.Handle, turn.WakeAddress, turn.Room)
			if seat != "" {
				d.wakeHub.NotifySeat(seat, turn.Room, "turn")
			}
		}
	}

	if err := d.spool.CommitPending(done); err != nil {
		d.logf("error: commit pending turn %s: %v", turnID, err)
		return
	}

	if ctx.Err() == nil {
		if err := d.drainSpool(ctx); err != nil {
			d.logf("warn: drain spool after turn %s: %v", turnID, err)
		}
	}
}

func (d *Daemon) notifyLocalSeat(ctx context.Context, turn cockpitapi.RelayTurn) {
	seat := firstNonEmpty(turn.Handle, turn.WakeAddress, turn.Room)
	if d.wakeHub != nil && seat != "" {
		d.wakeHub.NotifySeat(seat, turn.Room, "turn")
	}
	if d.notify != nil && d.notify.Available(ctx) {
		msg := wakeMessage(turn)
		if msg == "" {
			msg = fmt.Sprintf("Turn ready in room %s", firstNonEmpty(turn.Room, "chat"))
		}
		_ = d.notify.Wake(ctx, harness.WakePayload{
			Runtime: turn.Runtime,
			SeatID:  turn.Handle,
			Target:  turn.Handle,
			RoomID:  turn.Room,
			Repo:    turn.Repo,
			Message: msg,
		})
	}
}

// wakeMessage is the server's wake text, and for a turn the owner forced the
// line that says so (rooms.OwnerAsked): such a turn may find nothing new.
func wakeMessage(turn cockpitapi.RelayTurn) string {
	msg := strings.TrimSpace(turn.Prompt)
	if turn.Trigger != cockpitapi.TurnTriggerOwner {
		return msg
	}
	if msg != "" {
		msg += "\n"
	}
	return msg + rooms.OwnerAsked
}

func (d *Daemon) buildWakePayload(turn cockpitapi.RelayTurn) harness.WakePayload {
	rt := strings.ToLower(strings.TrimSpace(turn.Runtime))
	workingDir := ""
	if repo := strings.TrimSpace(turn.Repo); repo != "" {
		if dir, ok := d.repos[repo]; ok {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				workingDir = dir
			}
		}
	}
	payload := harness.WakePayload{
		Runtime:        turn.Runtime,
		SeatID:         turn.Handle,
		RoomID:         turn.Room,
		Message:        wakeMessage(turn),
		WorkingDir:     workingDir,
		Repo:           turn.Repo,
		Model:          turn.Model,
		Lane:           turn.Lane,
		WakeAddress:    turn.WakeAddress,
		LaunchIfDown:   d.launchIfDown,
		TimeoutSeconds: int(d.turnTimeout.Seconds()),
	}
	if rt == "hermes" {
		payload.Target = turn.WakeAddress
	} else {
		payload.ThreadID = turn.WakeAddress
	}
	return payload
}

func parseRelayTurnID(v any) (int64, error) {
	switch x := v.(type) {
	case nil:
		return 0, errors.New("empty turn_id")
	case string:
		return parseTurnIDString(x)
	case json.Number:
		return parseTurnIDString(x.String())
	case int:
		return validateTurnIDInt64(int64(x))
	case int64:
		return validateTurnIDInt64(x)
	case int32:
		return validateTurnIDInt64(int64(x))
	case uint:
		if uint64(x) > uint64(cockpitapi.MaxRelayTurnID) {
			return 0, fmt.Errorf("invalid turn_id %d: must be a whole number from 1 to %d", x, cockpitapi.MaxRelayTurnID)
		}
		return validateTurnIDInt64(int64(x))
	case uint64:
		if x > uint64(cockpitapi.MaxRelayTurnID) {
			return 0, fmt.Errorf("invalid turn_id %d: must be a whole number from 1 to %d", x, cockpitapi.MaxRelayTurnID)
		}
		return validateTurnIDInt64(int64(x))
	case uint32:
		return validateTurnIDInt64(int64(x))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < 1 || x > float64(cockpitapi.MaxRelayTurnID) {
			return 0, fmt.Errorf("invalid turn_id %v: must be a whole number from 1 to %d", x, cockpitapi.MaxRelayTurnID)
		}
		return int64(x), nil
	case float32:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < 1 || f > float64(cockpitapi.MaxRelayTurnID) {
			return 0, fmt.Errorf("invalid turn_id %v: must be a whole number from 1 to %d", x, cockpitapi.MaxRelayTurnID)
		}
		return int64(f), nil
	default:
		return 0, fmt.Errorf("invalid turn_id %v (%T): must be a whole number from 1 to %d", v, v, cockpitapi.MaxRelayTurnID)
	}
}

func parseTurnIDString(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty turn_id")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid turn_id %q: must be a whole number from 1 to %d", raw, cockpitapi.MaxRelayTurnID)
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid turn_id %q: must be a whole number from 1 to %d", raw, cockpitapi.MaxRelayTurnID)
	}
	return validateTurnIDInt64(n)
}

func validateTurnIDInt64(n int64) (int64, error) {
	if n < 1 || n > cockpitapi.MaxRelayTurnID {
		return 0, fmt.Errorf("invalid turn_id %d: must be a whole number from 1 to %d", n, cockpitapi.MaxRelayTurnID)
	}
	return n, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
