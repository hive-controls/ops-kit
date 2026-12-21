package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// The daemon's side of phone approval (ADR-0008, the flow's steps 4 to 10): the inbox intake, the upload, the pull
// of decided requests, the machine's own checks of an answer, the remote token and the status reports. It runs
// only while the trust file is armed: with no trust file a pass reads one name and returns, and writes nothing.

const (
	approvalsTick         = time.Second
	approvalsBackoffMin   = 2 * time.Second
	approvalsBackoffMax   = 60 * time.Second
	approvalsPruneEvery   = time.Minute
	approvalsListLimit    = 50
	approvalsCallDeadline = 15 * time.Second
)

// approvalsLoop is the daemon's phone-approval state between passes. Everything that matters is on disk; this is
// only when to retry.
type approvalsLoop struct {
	mu            sync.Mutex // one pass at a time in this daemon
	derive        approvals.DeriveFunc
	state         approvals.StateFunc
	beforeCounter func()
	overridesDir  string
	tick          time.Duration
	wake          chan struct{}

	pullWoken   atomic.Bool
	nextPull    time.Time
	pullBackoff time.Duration
	retryAt     map[string]time.Time
	backoff     map[string]time.Duration
	lastPrune   time.Time

	// stopped is set when a pass was stopped by a recovered panic: no pass runs until a handshake later than
	// stoppedHandshake is cached (the machine is present-inert with the reason meanwhile).
	stopped          bool
	stoppedHandshake time.Time
}

// approvalsPullLook bounds how many entries of one pull of decided requests are acted on (review M4): this machine's
// own requests still waiting for an answer, at most as many as one intake pass takes in.
const approvalsPullLook = approvals.MaxInboxPerPass

func newApprovalsLoop(opts Options, homeDir string) *approvalsLoop {
	over := strings.TrimSpace(opts.OverridesDir)
	if over == "" && homeDir != "" {
		over = homeDir + string(os.PathSeparator) + ".opskit"
	}
	tick := opts.ApprovalsTick
	if tick <= 0 {
		tick = approvalsTick
	}
	return &approvalsLoop{
		derive: opts.ApprovalsDerive, state: opts.ApprovalsState, beforeCounter: opts.ApprovalsBeforeCounter,
		overridesDir: over, tick: tick, wake: make(chan struct{}, 1),
		retryAt: map[string]time.Time{}, backoff: map[string]time.Duration{},
	}
}

func (d *Daemon) signalApprovals() { d.WakeApprovals() }

// WakeApprovals makes the next pass pull the decided requests at once, as the Cockpit's approvals wake does.
func (d *Daemon) WakeApprovals() {
	if d.approvals == nil {
		return
	}
	d.approvals.pullWoken.Store(true)
	select {
	case d.approvals.wake <- struct{}{}:
	default:
	}
}

// runApprovalsLoop runs a pass every tick, and at once on an approvals wake, until ctx ends.
func (d *Daemon) runApprovalsLoop(ctx context.Context) {
	a := d.approvals
	t := time.NewTicker(a.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-t.C:
		}
		d.RunApprovalsPass(ctx)
	}
}

func (a *approvalsLoop) stateOf(t approvals.Trust, err error) (approvals.State, string) {
	if a.state != nil {
		return a.state(t, err)
	}
	return approvals.StateOf(t, err)
}

// RunApprovalsPass runs one pass: the intake of the inbox, the expiry sweep, the uploads due, the status reports
// due, the pull when due, and the prune. It does nothing at all without a trust file, and nothing but read the
// trust file while phone approval is not armed. Before it touches anything it checks its folders once
// (approvals.FolderProblem): one that is a link, a junction or not a folder makes the machine present-inert and the
// pass do nothing. A panic in the pass is recovered here, at its top, and nothing else (passStopped).
func (d *Daemon) RunApprovalsPass(ctx context.Context) {
	a := d.approvals
	if a == nil || a.derive == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	step := "the trust file"
	defer func() {
		if r := recover(); r != nil {
			d.passStopped(step)
		}
	}()
	if _, err := os.Lstat(approvals.TrustPath(d.dataDir)); errors.Is(err, os.ErrNotExist) {
		return
	}
	t, terr := approvals.LoadTrust(d.dataDir)
	st, _ := a.stateOf(t, terr)
	if terr != nil || (st != approvals.StateArmed && st != approvals.StateLive) {
		return
	}
	if d.cockpit == nil || !d.cockpit.Configured() || strings.TrimSpace(d.machineID) == "" {
		return
	}
	now := d.now()
	step = "the handshake"
	if a.stopped {
		if hs := cockpit.ReadMetaCache(d.dataDir, d.cockpit.Config().APIURL); !hs.FetchedAt.After(a.stoppedHandshake) {
			return
		}
		a.stopped = false
	}
	d.clearInertOnNewHandshake(now)
	step = "the folder check"
	if why := approvals.FolderProblem(d.dataDir, a.overridesDir); why != "" {
		d.logf("approvals: %s; the pass does nothing", why)
		if approvals.FolderProblem(d.dataDir, "") == "" {
			d.setInert(now, why)
		}
		return
	}
	step = "the intake"
	if res, err := approvals.Intake(approvals.IntakeOptions{DataDir: d.dataDir, MachineID: d.machineID, Trust: t, State: st, Derive: a.derive, Now: now}); err != nil {
		d.logf("approvals: the inbox cannot be read: %v", err)
	} else {
		for _, id := range res.Recorded {
			d.logf("approvals: request %s recorded pending", id)
		}
		for id := range res.Dropped {
			d.logf("approvals: inbox file %s dropped", id)
		}
	}
	step = "the records"
	recs, err := approvals.ListRequests(d.dataDir)
	if err != nil {
		d.logf("approvals: the records cannot be read: %v", err)
		return
	}
	for _, rec := range recs {
		if ctx.Err() != nil {
			return
		}
		step = "the expiry sweep"
		rec = d.sweepExpired(rec, now)
		step = "the token repair"
		if wrote, err := approvals.EnsureRemoteToken(a.overridesDir, rec, now); err != nil {
			d.logf("approvals: the token of request %s cannot be written: %v", rec.RequestID, err)
		} else if wrote {
			d.audit(approvals.AuditEvent{Event: "token-written", RequestID: rec.RequestID, Reason: "repaired from the applied record"})
		}
		step = "the upload"
		d.uploadIfDue(ctx, rec, now)
	}
	step = "the status reports"
	if recs, err = approvals.ListRequests(d.dataDir); err == nil {
		for _, rec := range recs {
			if ctx.Err() != nil {
				return
			}
			d.reportIfDue(ctx, rec, d.now())
		}
	}
	step = "the pull"
	if a.pullWoken.Swap(false) || !now.Before(a.nextPull) {
		d.pullApprovals(ctx, t)
	}
	step = "the prune"
	if now.Sub(a.lastPrune) >= approvalsPruneEvery {
		a.lastPrune = now
		if n, perr := approvals.Prune(d.dataDir, a.overridesDir, now); perr != nil {
			d.logf("approvals: prune failed: %v", perr)
		} else if n > 0 {
			d.logf("approvals: pruned %d file(s)", n)
		}
	}
}

// passStopped ends a pass a panic stopped (review S5): the daemon goes on; the log names the step, never what it
// held; the machine is present-inert with that reason, and no pass runs until a later handshake is cached. Nothing
// was recovered inside a check, so no failed check can have passed, and the stopped pass writes nothing more than
// the daemon's report of the reason.
func (d *Daemon) passStopped(step string) {
	a := d.approvals
	reason := "the daemon's phone-approval pass stopped in " + step + " (a fault in this opskit); nothing is offered until the next handshake"
	d.logf("approvals: %s", reason)
	a.stopped = true
	a.stoppedHandshake = time.Time{}
	defer func() { _ = recover() }()
	if d.cockpit != nil {
		a.stoppedHandshake = cockpit.ReadMetaCache(d.dataDir, d.cockpit.Config().APIURL).FetchedAt
		d.setInert(d.now(), reason)
	}
}

func (d *Daemon) audit(ev approvals.AuditEvent) {
	if ev.At == "" {
		ev.At = d.now().UTC().Format(time.RFC3339)
	}
	ev.Source = "daemon"
	_ = approvals.Audit(d.dataDir, ev)
}

// sweepExpired moves a record whose time is up by this machine's clock: pending to expired, approved to rejected
// (V1), applied to expired (and its token is removed).
func (d *Daemon) sweepExpired(rec approvals.Record, now time.Time) approvals.Record {
	if rec.EffectiveState(now) != approvals.StateExpired || rec.State == approvals.StateExpired {
		return rec
	}
	var out approvals.Record
	var err error
	switch rec.State {
	case approvals.StatePending, "":
		out, err = approvals.Transition(d.dataDir, rec.RequestID, approvals.StatePending, approvals.StateExpired, now, func(r *approvals.Request) error { r.Source = "machine"; return nil })
		if err == nil {
			d.audit(approvals.AuditEvent{Event: "expired", RequestID: rec.RequestID, State: approvals.StatePending})
		}
	case approvals.StateApproved:
		out, err = approvals.Transition(d.dataDir, rec.RequestID, approvals.StateApproved, approvals.StateRejected, now, func(r *approvals.Request) error {
			r.Check, r.Reason, r.Source = approvals.CheckV1, "the request expired by this machine's clock", "machine"
			return nil
		})
		if err == nil {
			d.audit(approvals.AuditEvent{Event: "rejected", RequestID: rec.RequestID, Check: approvals.CheckV1})
		}
	case approvals.StateApplied:
		out, err = approvals.Transition(d.dataDir, rec.RequestID, approvals.StateApplied, approvals.StateExpired, now, nil)
		if err == nil {
			approvals.RemoveRemoteToken(d.approvals.overridesDir, rec.RequestID)
			d.audit(approvals.AuditEvent{Event: "expired", RequestID: rec.RequestID, State: approvals.StateApplied})
		}
	default:
		return rec
	}
	if err != nil {
		return rec
	}
	d.logf("approvals: request %s %s", rec.RequestID, out.State)
	return out
}

// drop ends a pending request the Cockpit will hear nothing more of.
func (d *Daemon) drop(rec approvals.Record, now time.Time, reason string) {
	_, err := approvals.Transition(d.dataDir, rec.RequestID, approvals.StatePending, approvals.StateExpired, now, func(r *approvals.Request) error {
		r.NoReport, r.Reason, r.Source = true, reason, "machine"
		return nil
	})
	if err == nil {
		d.audit(approvals.AuditEvent{Event: "dropped", RequestID: rec.RequestID, Reason: reason})
		d.logf("approvals: request %s dropped", rec.RequestID)
	}
}

func (a *approvalsLoop) due(id string, now time.Time) bool { return !now.Before(a.retryAt[id]) }

func (a *approvalsLoop) retryLater(id string, now time.Time) {
	b := a.backoff[id]
	if b <= 0 {
		b = approvalsBackoffMin
	} else if b *= 2; b > approvalsBackoffMax {
		b = approvalsBackoffMax
	}
	a.backoff[id] = b
	a.retryAt[id] = now.Add(b)
}

func (a *approvalsLoop) done(id string) {
	delete(a.backoff, id)
	delete(a.retryAt, id)
}

// setInert records that nothing can be offered although the trust file is armed, with the handshake time the
// daemon has now.
func (d *Daemon) setInert(now time.Time, reason string) {
	hs := cockpit.ReadMetaCache(d.dataDir, d.cockpit.Config().APIURL)
	_ = approvals.UpdateMachineState(d.dataDir, now, func(ms *approvals.MachineState) {
		if ms.Inert == "" {
			ms.InertSince = now.UTC().Format(time.RFC3339)
		}
		ms.Inert = reason
		ms.InertHandshakeAt = hs.FetchedAt.UTC().Format(time.RFC3339)
	})
	d.logf("approvals: present-inert: %s", reason)
}

// clearInertOnNewHandshake lifts an inert reason once a later handshake was cached: the next upload then shows
// whether the Cockpit keeps the 1.10 fields.
func (d *Daemon) clearInertOnNewHandshake(now time.Time) {
	ms, ok, err := approvals.LoadMachineState(d.dataDir)
	if err != nil || !ok || ms.Inert == "" {
		return
	}
	hs := cockpit.ReadMetaCache(d.dataDir, d.cockpit.Config().APIURL)
	at, perr := time.Parse(time.RFC3339, ms.InertHandshakeAt)
	if hs.FetchedAt.IsZero() || (perr == nil && !hs.FetchedAt.After(at)) {
		return
	}
	_ = approvals.UpdateMachineState(d.dataDir, now, func(ms *approvals.MachineState) { ms.Inert, ms.InertSince, ms.InertHandshakeAt = "", "", "" })
}

func statusOf(err error) int {
	var ae *cockpit.APIError
	if errors.As(err, &ae) {
		return ae.StatusCode
	}
	return 0
}

// uploadIfDue uploads a pending record not yet taken, with the body built once, and acts on the reply: 201 or 200
// with the hints as sent records it uploaded; a reply without them makes the machine present-inert and drops the
// request; 409 drops it (another request holds its id or challenge, or one is already pending); 403 drops it and
// makes the machine present-inert (the Cockpit refuses this machine's uploads); 400 drops it; 429 retries after
// Retry-After while the request lives; 401, 5xx and no answer retry with a backoff of 2 s doubling to 60 s.
func (d *Daemon) uploadIfDue(ctx context.Context, rec approvals.Record, now time.Time) {
	a := d.approvals
	if rec.State != approvals.StatePending || rec.UploadedAt != "" || rec.NoReport || !a.due(rec.RequestID, now) {
		return
	}
	if ms, ok, _ := approvals.LoadMachineState(d.dataDir); ok && ms.Inert != "" {
		d.drop(rec, now, "phone approval is present-inert on this machine: "+ms.Inert)
		return
	}
	var sent cockpitapi.ApprovalUpload
	if len(rec.Upload) == 0 || json.Unmarshal(rec.Upload, &sent) != nil {
		d.drop(rec, now, "the record holds no upload body")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, approvalsCallDeadline)
	got, err := d.cockpit.UploadApproval(cctx, rec.Upload)
	cancel()
	if err != nil {
		switch code := statusOf(err); {
		case errors.Is(err, cockpit.ErrNotServed):
			d.setInert(now, "the Cockpit does not serve phone approval")
			d.drop(rec, now, "the Cockpit does not serve phone approval")
		case code == http.StatusConflict:
			d.drop(rec, now, "the Cockpit refused the upload as a conflict (409)")
		case code == http.StatusForbidden:
			d.setInert(now, "the Cockpit refuses this machine's uploads (403)")
			d.drop(rec, now, "the Cockpit refused the upload (403)")
		case code == http.StatusBadRequest:
			d.drop(rec, now, "the Cockpit refused the upload's shape (400)")
		case code == http.StatusTooManyRequests:
			var ae *cockpit.APIError
			errors.As(err, &ae)
			wait := ae.RetryAfter
			if wait < time.Second {
				wait = time.Second
			}
			if !now.Add(wait).Before(rec.Expiry()) {
				d.drop(rec, now, "the Cockpit's hourly limit outlasts the request (429)")
				return
			}
			a.retryAt[rec.RequestID] = now.Add(wait)
		default:
			a.retryLater(rec.RequestID, now)
		}
		return
	}
	a.done(rec.RequestID)
	if got.RPID != sent.RPID || !reflect.DeepEqual(got.CredentialIDs, sent.CredentialIDs) {
		reason := "the Cockpit answered an upload without the passkey hints (rp_id, credential_ids) as sent; nothing is offered until a later handshake and upload show otherwise"
		d.setInert(now, reason)
		d.drop(rec, now, "the Cockpit dropped the upload's passkey hints")
		return
	}
	if got.RequestID != rec.RequestID || got.MachineID != d.machineID || got.Uploader != cockpitapi.ApprovalUploaderMachine {
		d.drop(rec, now, "the Cockpit's copy is not this machine's upload")
		return
	}
	if _, err := approvals.Transition(d.dataDir, rec.RequestID, approvals.StatePending, approvals.StatePending, now, func(r *approvals.Request) error {
		r.UploadedAt = now.UTC().Format(time.RFC3339)
		return nil
	}); err == nil {
		d.audit(approvals.AuditEvent{Event: "uploaded", RequestID: rec.RequestID})
		d.logf("approvals: request %s uploaded", rec.RequestID)
	}
}

// reportIfDue sends the next status of a record's chain (approvals.StatusChain): 204 records it; 409 and 403 are a
// disagreement (the machine's record stands, the status is not sent again, the audit and doctor show it); 404
// records the Cockpit no longer holds it; anything else is retried later.
func (d *Daemon) reportIfDue(ctx context.Context, rec approvals.Record, now time.Time) {
	a := d.approvals
	chain := approvals.StatusChain(rec.Request)
	if len(rec.Reported) >= len(chain) || !a.due("s:"+rec.RequestID, now) {
		return
	}
	for _, r := range rec.Reported {
		if strings.Contains(r, ":") {
			return
		}
	}
	next := chain[len(rec.Reported)]
	st := cockpitapi.ApprovalStatus{At: now.UTC().Format(time.RFC3339), State: next}
	if next == approvals.StateRejected {
		st.Check = rec.Check
	}
	cctx, cancel := context.WithTimeout(ctx, approvalsCallDeadline)
	err := d.cockpit.ReportApprovalStatus(cctx, rec.RequestID, st)
	cancel()
	mark := next
	switch code := statusOf(err); {
	case err == nil:
	case code == http.StatusConflict || code == http.StatusForbidden:
		mark = "refused:" + next
		dis := &approvals.Disagreement{At: st.At, RequestID: rec.RequestID, State: next, Check: st.Check, Status: code}
		_ = approvals.UpdateMachineState(d.dataDir, now, func(ms *approvals.MachineState) { ms.LastDisagreement = dis })
		d.audit(approvals.AuditEvent{Event: "disagreement", RequestID: rec.RequestID, State: next, Check: st.Check, Reason: http.StatusText(code)})
		d.logf("approvals: the Cockpit refused status %s of request %s (%d)", next, rec.RequestID, code)
	case code == http.StatusNotFound:
		mark = "missing:" + next
	default:
		a.retryLater("s:"+rec.RequestID, now)
		return
	}
	a.done("s:" + rec.RequestID)
	_, _ = approvals.Transition(d.dataDir, rec.RequestID, rec.State, rec.State, now, func(r *approvals.Request) error {
		r.Reported = append(append([]string{}, rec.Reported...), mark)
		return nil
	})
}

// pullApprovals reads this machine's decided requests from the Cockpit and acts on each it holds as its own
// pending record: approved is checked by the machine (approvals.ApplyApproval), denied and expired end it. Every
// other one (no record, another machine's, an admin upload, already decided here) is ignored and audited once.
func (d *Daemon) pullApprovals(ctx context.Context, t approvals.Trust) {
	a := d.approvals
	now := d.now()
	poll := time.Duration(d.pollSeconds) * time.Second
	if poll <= 0 {
		poll = time.Duration(defaultPollSeconds) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, approvalsCallDeadline)
	list, err := d.cockpit.ListApprovals(cctx, d.machineID, cockpitapi.ApprovalListDecided, approvalsListLimit)
	cancel()
	if err != nil {
		if errors.Is(err, cockpit.ErrNotServed) {
			d.setInert(now, "the Cockpit does not serve phone approval")
		}
		if a.pullBackoff <= 0 {
			a.pullBackoff = approvalsBackoffMin
		} else if a.pullBackoff *= 2; a.pullBackoff > approvalsBackoffMax {
			a.pullBackoff = approvalsBackoffMax
		}
		a.nextPull = now.Add(a.pullBackoff)
		return
	}
	a.pullBackoff = 0
	a.nextPull = now.Add(poll)
	_ = approvals.UpdateMachineState(d.dataDir, now, func(ms *approvals.MachineState) {
		ms.PulledAt = now.UTC().Format(time.RFC3339)
		ms.PollSeconds = int(poll / time.Second)
	})
	// Bounded before it is handled (review M4): the reply is looked up against this machine's own records, never
	// read entry by entry into the log. Only an entry for one of its own requests still waiting for an answer is
	// acted on, at most approvalsPullLook of them; an entry for one it has already decided needs nothing; every
	// other entry is only counted, and the count is one audit line for the pull.
	waiting := map[string]bool{}
	known := map[string]bool{}
	if recs, err := approvals.ListRequests(d.dataDir); err == nil {
		for _, r := range recs {
			known[r.RequestID] = true
			if r.State == "" || r.State == approvals.StatePending || r.State == approvals.StateApproved {
				waiting[r.RequestID] = true
			}
		}
	}
	looked, ignored := 0, 0
	for i := range list.Approvals {
		if ctx.Err() != nil {
			break
		}
		id := list.Approvals[i].RequestID
		switch {
		case waiting[id] && looked < approvalsPullLook:
			looked++
			if !d.actOn(list.Approvals[i], d.now()) {
				ignored++
			}
		case known[id] && !waiting[id]:
		default:
			ignored++
		}
	}
	if ignored > 0 {
		d.audit(approvals.AuditEvent{Event: "ignored", Reason: fmt.Sprintf("%d decided request(s) from the Cockpit this machine does not act on", ignored)})
	}
}

// actOn is one decided request from the Cockpit, for one of this machine's own requests still waiting. Only the
// request id and, for approved, the assertion are used; every check is against this machine's own record and
// trust file. It reports false when the entry is ignored (not this machine's as the record says, or an approval
// with no assertion).
func (d *Daemon) actOn(ap cockpitapi.Approval, now time.Time) bool {
	id := ap.RequestID
	if !approvals.ValidRequestID(id) || ap.Uploader != cockpitapi.ApprovalUploaderMachine || ap.MachineID != d.machineID {
		return false
	}
	rec, err := approvals.LoadRequest(d.dataDir, id)
	if err != nil || rec.MachineID != d.machineID {
		return false
	}
	switch ap.State {
	case cockpitapi.ApprovalStateApproved:
		if rec.State != approvals.StatePending && rec.State != approvals.StateApproved {
			return true
		}
		if ap.Assertion == nil {
			return false
		}
		res, err := approvals.ApplyApproval(approvals.ApplyOptions{
			DataDir: d.dataDir, MachineID: d.machineID, OverridesDir: d.approvals.overridesDir, Assertion: *ap.Assertion,
			Now: d.now, State: d.approvals.state, BeforeCounter: d.approvals.beforeCounter,
		}, id)
		switch {
		case errors.Is(err, approvals.ErrNotPending):
		case err != nil:
			d.logf("approvals: request %s could not be applied: %v", id, err)
		case res.Rejected:
			d.logf("approvals: request %s rejected (%s)", id, res.Check)
		case res.Applied:
			d.logf("approvals: request %s applied", id)
		}
	case cockpitapi.ApprovalStateDenied:
		if rec.State != approvals.StatePending {
			return true
		}
		out, err := approvals.Deny(d.dataDir, id, approvals.StatePending, now, func(r *approvals.Request) error {
			r.Source = "phone"
			return nil
		})
		if err != nil && out.State == approvals.StateDenied {
			d.logf("approvals: request %s denied on the phone: %v", id, err)
		}
		if out.State == approvals.StateDenied {
			d.audit(approvals.AuditEvent{Event: "denied", RequestID: id, CooldownKey: out.CooldownKey, Reason: "refused on the phone"})
			d.logf("approvals: request %s denied on the phone", id)
		}
	case cockpitapi.ApprovalStateExpired:
		if rec.State != approvals.StatePending {
			return true
		}
		if _, err := approvals.Transition(d.dataDir, id, approvals.StatePending, approvals.StateExpired, now, func(r *approvals.Request) error {
			r.Source = "machine"
			return nil
		}); err == nil {
			d.audit(approvals.AuditEvent{Event: "expired", RequestID: id, State: approvals.StatePending})
		}
	}
	return true
}
