package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// Daemon starts (contract 1.7, ADR-0010): with daemon.start_sessions on in the
// profile (off by default) and T3 Code on this machine, the relay claim says
// start_sessions and the Cockpit may hand out starts of approved invites. Each
// start runs in a repo of this daemon's own cockpit.repos map, with the
// invite's start line as the first message of a new T3 thread. Every start is
// written to a ledger before it runs, so one invite is never started twice,
// also not after a restart, and its result is reported to relay/started until
// the Cockpit has it.

const (
	// StartsFilename is the ledger of daemon starts under the data directory.
	StartsFilename = "daemon-starts.json"
	// MaxStartsPerHour caps the sessions this daemon starts in any hour; a start
	// beyond it is reported failed, and its line still works by hand.
	MaxStartsPerHour = 10
	// startTimeout bounds one `t3 thread start`, which returns at once with the
	// thread id; it is not the turn timeout.
	startTimeout = 2 * time.Minute
	// startKeep is how long a reported start stays in the ledger (it must
	// outlive the hour the cap counts and any repeat of a hand-out).
	startKeep = 7 * 24 * time.Hour
	// maxStartReasonBytes is what the Cockpit keeps of a reason.
	maxStartReasonBytes = 160
)

// startRecord is one start in the ledger.
type startRecord struct {
	Invite   string `json:"invite"`
	Room     string `json:"room,omitempty"`
	Seat     string `json:"seat,omitempty"`
	At       string `json:"at"`
	Launched bool   `json:"launched,omitempty"`
	Done     bool   `json:"done,omitempty"`
	OK       bool   `json:"ok,omitempty"`
	Reason   string `json:"reason,omitempty"`
	ThreadID string `json:"thread_id,omitempty"`
	Reported bool   `json:"reported,omitempty"`
}

// startLedger holds the starts; mu guards recs and the file. reportMu lets one
// report pass run at a time, so no result is sent twice at once.
type startLedger struct {
	mu       sync.Mutex
	reportMu sync.Mutex
	loaded   bool
	recs     map[string]*startRecord
	broken   error // the ledger exists but cannot be read: no starts, no overwrite
}

// brokenReason is the reason of a start refused because the ledger cannot be
// read: without it the daemon could not keep a start from running twice.
const brokenReason = "this machine's daemon cannot read its start ledger, so it starts nothing; start the session with its line"

// readStarts reads a ledger: no records and no error when there is none, an
// error when it exists and cannot be read or parsed.
func readStarts(path string) ([]*startRecord, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []*startRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return recs, nil
}

const restartedReason = "the daemon stopped while starting this session, so a T3 thread may exist; look in T3 before you start it with its line"

// unknownReason is the reason of a start whose outcome is not known: T3 may
// have made the thread, so a second one must not be started blindly.
const unknownReason = "the start's outcome is unknown, so a T3 thread may exist; look in T3 before you start it with its line"

// sessionStarter is the adapter that starts sessions: T3 only.
func (d *Daemon) sessionStarter() harness.SessionStarter {
	s, _ := d.adapters["t3"].(harness.SessionStarter)
	return s
}

// startsAllowed reports whether this machine allows daemon starts now: the
// profile opted in, the Cockpit offers rooms.invites, the ledger can be read,
// and T3 Code is installed.
func (d *Daemon) startsAllowed(ctx context.Context) bool {
	if !d.startSessions || strings.TrimSpace(d.dataDir) == "" || d.cockpit == nil {
		return false
	}
	d.starts.mu.Lock()
	d.loadStartsLocked()
	broken := d.starts.broken != nil
	d.starts.mu.Unlock()
	if broken {
		return false
	}
	if !cockpit.ReadMetaCache(d.dataDir, d.cockpit.Config().APIURL).Capable(cockpitapi.CapabilityRoomsInvites) {
		return false
	}
	s := d.sessionStarter()
	return s != nil && s.Available(ctx)
}

func (d *Daemon) startsPath() string { return filepath.Join(d.dataDir, StartsFilename) }

// loadStartsLocked reads the ledger once per process. A start this process did
// not finish was cut off by a restart: it is failed, never run again.
func (d *Daemon) loadStartsLocked() {
	if d.starts.loaded {
		return
	}
	d.starts.loaded = true
	d.starts.recs = map[string]*startRecord{}
	recs, err := readStarts(d.startsPath())
	if err != nil {
		d.starts.broken = err
		d.logf("warn: the start ledger %s cannot be read (%v): this daemon starts no sessions until you fix or remove that file; their lines still work by hand", d.startsPath(), err)
		return
	}
	changed := false
	for _, r := range recs {
		if r == nil || r.Invite == "" {
			continue
		}
		if !r.Done {
			r.Done, r.OK, r.Reason, r.Reported = true, false, restartedReason, false
			changed = true
		}
		d.starts.recs[r.Invite] = r
	}
	if changed {
		if err := d.saveStartsLocked(); err != nil {
			d.logf("warn: write %s: %v", StartsFilename, err)
		}
	}
}

// saveStartsLocked writes the ledger, dropping reported starts older than startKeep.
func (d *Daemon) saveStartsLocked() error {
	if d.starts.broken != nil {
		return fmt.Errorf("the start ledger %s cannot be read, so it is not overwritten", d.startsPath())
	}
	now := d.now()
	out := make([]*startRecord, 0, len(d.starts.recs))
	for id, r := range d.starts.recs {
		if at, err := time.Parse(time.RFC3339, r.At); r.Reported && err == nil && now.Sub(at) > startKeep {
			delete(d.starts.recs, id)
			continue
		}
		out = append(out, r)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteAtomic(d.startsPath(), raw, 0o600, atomicfile.WriteOptions{})
}

// launchedLastHourLocked counts the sessions started in the last hour.
func (d *Daemon) launchedLastHourLocked() int {
	now := d.now()
	n := 0
	for _, r := range d.starts.recs {
		if at, err := time.Parse(time.RFC3339, r.At); r.Launched && err == nil && now.Sub(at) < time.Hour {
			n++
		}
	}
	return n
}

// refuseStart is why a start must not run, "" when it may.
func (d *Daemon) refuseStart(ctx context.Context, st cockpitapi.RelayStart) (reason, dir, line string) {
	if formats.SafeID(st.Invite) != nil || formats.SafeID(st.Room) != nil || formats.SafeID(st.Seat) != nil {
		return "the start names an invalid invite, room or seat", "", ""
	}
	if !d.startSessions || strings.TrimSpace(d.dataDir) == "" {
		return "this machine does not allow daemon starts (daemon.start_sessions is off)", "", ""
	}
	if s := d.sessionStarter(); s == nil || !s.Available(ctx) {
		return "T3 Code is not installed on this machine, and only T3 sessions are started by the daemon", "", ""
	}
	if formats.SafeID(st.Repo) != nil {
		return "the start names no valid repo", "", ""
	}
	if (strings.TrimSpace(st.Provider) == "") != (strings.TrimSpace(st.Model) == "") {
		return rooms.ProviderModelRule, "", ""
	}
	dir = strings.TrimSpace(d.repos[st.Repo])
	if info, err := os.Stat(dir); dir == "" || err != nil || !info.IsDir() {
		return fmt.Sprintf("repo %s is not a folder in this machine's cockpit.repos", st.Repo), "", ""
	}
	line, ok := rooms.StartLine(st.Room, st.Seat, st.Code)
	if !ok {
		return "the start's code cannot be put in a start line", "", ""
	}
	return "", dir, line
}

// handleStarts runs the starts a claim handed out. Each one is recorded before
// it runs and runs on its own goroutine (on wg), so the claim loop never waits
// for it and the turn timeout never cuts it.
func (d *Daemon) handleStarts(ctx context.Context, starts []cockpitapi.RelayStart, wg *sync.WaitGroup) {
	for _, st := range starts {
		st := st
		d.starts.mu.Lock()
		d.loadStartsLocked()
		if _, seen := d.starts.recs[st.Invite]; seen || st.Invite == "" {
			// Already in the ledger (this daemon ran or refused it; the Cockpit
			// hands a start out once): never a second session, and its result
			// is reported by reportStarts.
			d.starts.mu.Unlock()
			continue
		}
		rec := &startRecord{Invite: st.Invite, Room: st.Room, Seat: st.Seat, At: d.now().UTC().Format(time.RFC3339)}
		reason, dir, line := d.refuseStart(ctx, st)
		if d.starts.broken != nil {
			reason = brokenReason
		}
		if reason == "" && d.launchedLastHourLocked() >= MaxStartsPerHour {
			reason = fmt.Sprintf("this machine already started %d sessions in the last hour, the daemon's limit; start this one with its line", MaxStartsPerHour)
		}
		if reason != "" {
			rec.Done, rec.Reason = true, reason
		} else {
			rec.Launched = true
		}
		d.starts.recs[st.Invite] = rec
		saveErr := d.saveStartsLocked()
		if saveErr != nil && rec.Launched {
			// Without the record a restart could start it again: do not start it.
			rec.Launched, rec.Done, rec.Reason = false, true, "the daemon could not record the start, so it did not run it"
		}
		d.starts.mu.Unlock()
		if saveErr != nil {
			d.logf("warn: write %s: %v", StartsFilename, saveErr)
		}
		if !rec.Launched {
			d.logf("info: start of invite %s refused: %s", st.Invite, rec.Reason)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.runStart(ctx, st, dir, line)
		}()
	}
}

// runStart starts the session and records and reports its result.
func (d *Daemon) runStart(ctx context.Context, st cockpitapi.RelayStart, dir, line string) {
	sctx, cancel := context.WithTimeout(ctx, startTimeout)
	threadID, err := d.sessionStarter().StartSession(sctx, harness.StartRequest{
		WorkingDir:   dir,
		Repo:         st.Repo,
		Title:        fmt.Sprintf("%s: @%s", st.Room, st.Seat),
		Provider:     st.Provider,
		Model:        st.Model,
		Message:      line,
		LaunchIfDown: d.launchIfDown,
	})
	cancel()
	d.starts.mu.Lock()
	rec := d.starts.recs[st.Invite]
	if rec != nil {
		rec.Done, rec.Reported = true, false
		switch {
		case errors.Is(err, harness.ErrStartUnknown): // StartSession marks every context error so
			rec.OK, rec.Reason = false, unknownReason
		case err != nil:
			rec.OK, rec.Reason = false, redact.DLP(scrubStart(err.Error(), line, st.Code))
		default:
			rec.OK, rec.ThreadID = true, threadID
		}
		if serr := d.saveStartsLocked(); serr != nil {
			d.logf("warn: write %s: %v", StartsFilename, serr)
		}
	}
	d.starts.mu.Unlock()
	if err != nil {
		d.logf("warn: start of invite %s (room %s, @%s) failed: %s", st.Invite, st.Room, st.Seat, scrubStart(err.Error(), line, st.Code))
	} else {
		d.logf("info: started thread %s for invite %s (room %s, @%s)", threadID, st.Invite, st.Room, st.Seat)
	}
	if ctx.Err() == nil {
		d.reportStarts(ctx)
	}
}

// scrubStart replaces the start line and its code in an error text before it
// is logged or reported: the code only goes to the session it starts.
func scrubStart(msg, line, code string) string {
	msg = strings.ReplaceAll(msg, line, "<start line>")
	if code != "" {
		msg = strings.ReplaceAll(msg, code, "<code>")
	}
	return msg
}

// reportStarts sends every finished start the Cockpit does not have yet to
// relay/started. A lost answer or an unreachable Cockpit leaves it for the next
// tick; an answer the Cockpit refuses for good (another machine's invite, one
// it does not know) ends the retries, as a 2xx does.
func (d *Daemon) reportStarts(ctx context.Context) {
	if d.cockpit == nil || !d.cockpit.Configured() || strings.TrimSpace(d.dataDir) == "" {
		return
	}
	d.starts.reportMu.Lock()
	defer d.starts.reportMu.Unlock()
	d.starts.mu.Lock()
	d.loadStartsLocked()
	var due []startRecord
	for _, r := range d.starts.recs {
		if r.Done && !r.Reported {
			due = append(due, *r)
		}
	}
	d.starts.mu.Unlock()
	for _, r := range due {
		if ctx.Err() != nil {
			return
		}
		payload := cockpitapi.RelayStartResult{Invite: r.Invite, MachineID: d.machineID, OK: r.OK, Reason: clampReason(r.Reason), ThreadID: r.ThreadID}
		err := d.cockpit.RelayStarted(ctx, payload)
		disp, status := cockpit.DispositionOf(err)
		if disp == cockpit.RefreshAuth {
			if rerr := d.cockpit.RefreshIngestToken(ctx); rerr == nil {
				err = d.cockpit.RelayStarted(ctx, payload)
				disp, status = cockpit.DispositionOf(err)
			}
		}
		switch disp {
		case cockpit.Delivered:
		case cockpit.DeadLetter:
			d.logf("warn: the Cockpit refused the result of start %s (http %d): %v", r.Invite, status, err)
		default:
			if err != nil && !d.notOffered(err) {
				d.logf("warn: report start %s: %v (retried next tick)", r.Invite, err)
			}
			continue
		}
		d.starts.mu.Lock()
		if cur := d.starts.recs[r.Invite]; cur != nil {
			cur.Reported = true
			if serr := d.saveStartsLocked(); serr != nil {
				d.logf("warn: write %s: %v", StartsFilename, serr)
			}
		}
		d.starts.mu.Unlock()
	}
}

// clampReason keeps a reason within what the Cockpit stores, on a rune boundary.
func clampReason(s string) string {
	s = redact.OneLine(s)
	if len(s) <= maxStartReasonBytes {
		return s
	}
	cut := maxStartReasonBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// StartSessionsLine is the one line `opskit daemon status` gives about daemon
// starts on this machine: whether the profile in configDir opts in
// (daemon.start_sessions), whether T3 Code, the only harness the daemon
// starts, is installed, and whether the Cockpit offers rooms.invites (as its
// cached handshake says). It reads the profile as the daemon does at start.
func StartSessionsLine(configDir, dataDir string, t3Installed, invitesServed bool) string {
	prof, err := loadOptionalProfileConfig(configDir)
	if err != nil {
		return "Session starts: unknown (profile.yaml: " + redact.OneLine(err.Error()) + ")"
	}
	on := prof.Daemon != nil && prof.Daemon.StartSessions != nil && *prof.Daemon.StartSessions
	switch {
	case !on:
		return "Session starts: off (daemon.start_sessions is not true in profile.yaml)"
	case !t3Installed:
		return "Session starts: none (daemon.start_sessions is on, but T3 Code is not installed)"
	case !invitesServed:
		return "Session starts: none (daemon.start_sessions is on, but the Cockpit does not offer rooms.invites, or its handshake is not known yet)"
	}
	if _, err := readStarts(filepath.Join(dataDir, StartsFilename)); err != nil {
		return "Session starts: none (the start ledger cannot be read: " + redact.OneLine(err.Error()) + "; fix or remove that file)"
	}
	return fmt.Sprintf("Session starts: allowed (T3 threads in cockpit.repos folders, at most %d an hour; a running daemon reads this at start)", MaxStartsPerHour)
}
