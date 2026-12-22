package approvals

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// State is the honest mechanism state of phone approval on this machine (ADR-0008 Decision 11).
type State string

// The four states.
const (
	StateAbsent       State = "absent"        // no trust file
	StatePresentInert State = "present-inert" // a trust file, but nothing can be offered (the reason says why)
	StateArmed        State = "armed"
	StateLive         State = "live"
)

// StateOf is the state a trust file (as LoadTrust returned it) gives, and the reason when it is not armed: armed
// needs a trust file that loads, is switched on, lists at least one rule and names at least one usable passkey.
// StateOfMachine adds what the daemon reports (it reached the Cockpit lately; a verified answer makes it live).
func StateOf(t Trust, loadErr error) (State, string) {
	switch {
	case loadErr != nil:
		return StatePresentInert, "the trust file cannot be used: " + loadErr.Error()
	case !t.Present:
		return StateAbsent, "no trust file (" + TrustFileName + ")"
	case !t.Enabled:
		return StatePresentInert, "phone approval is off on this machine"
	case len(t.Rules) == 0:
		return StatePresentInert, "no rule is listed for phone approval"
	case len(t.UsableCredentials()) == 0:
		// Only a readable, unrevoked passkey whose id is in the file once counts (ruling 11).
		if t.onlyUnreadableKeys() {
			return StatePresentInert, "no enrolled phone has a key this opskit can check"
		}
		return StatePresentInert, "no phone is enrolled on this machine"
	}
	return StateArmed, ""
}

// onlyUnreadableKeys reports whether the trust file holds an unrevoked entry, listed once, that would be usable but
// for its key (KeyReadable): the state then says that, not that no phone is enrolled.
func (t Trust) onlyUnreadableKeys() bool {
	for _, e := range t.CredentialEntries() {
		if e.Err == nil && !e.Duplicate && !e.Credential.Revoked() && !KeyReadable(e.Credential) {
			return true
		}
	}
	return false
}

// WeakerThanTerminal is said wherever phone approval is armed or live, by doctor and by `opskit approvals status`
// (ADR-0008, threat model): a Cockpit that is taken over can show a person false text for a pending request, which a
// terminal override cannot.
const WeakerThanTerminal = "a phone approval is weaker than a terminal override: a Cockpit that is taken over can show false text for a pending request (SECURITY.md)"

// DaemonSessionEnv marks a harness session the opskit daemon launched (a session start or a relay turn): the
// daemon sets it in its own environment, which every process it starts inherits. It is a fact about the session,
// never a reason to refuse: such a session is offered like any other (owner decision O4), and the request and its
// audit line record that the session carried the mark. SECURITY.md says what the mark does not cover.
const DaemonSessionEnv = "OPSKIT_DAEMON_SESSION"

// Input is what the hook knows about one refused call.
type Input struct {
	State       State
	StateReason string
	Trust       Trust

	Findings []policy.Finding
	Dialect  policy.Dialect
	// ShellMeasured is set when the shell that runs the text is known for certain: a measured row of the hook's
	// dialect table (shells.ShellMeasured). A text read under a documented, assumed or default dialect may run
	// differently from how the gate read it, so it is never offered.
	ShellMeasured bool
	Tool          string
	Command       string
	// MoreCommands is set when the call carries more than one command text: such a call is never offered.
	MoreCommands bool
	Paths        []string
	Cwd          string
	RepoRoot     string
	Harness      string
	SessionID    string
	MachineID    string
	// DaemonSession says that this session carries DaemonSessionEnv: the opskit daemon started it (a session start
	// or a relay turn). It is recorded in the request, and never decides whether the call is offered (O4).
	DaemonSession bool
	Now           time.Time
}

func (in Input) commandInput() CommandInput {
	return CommandInput{Tool: in.Tool, Command: in.Command, Paths: in.Paths, Cwd: in.Cwd, RepoRoot: in.RepoRoot, Harness: in.Harness, SessionID: in.SessionID}
}

// Local is what the machine's own records and limits file say, for the checks that need them.
type Local struct {
	Pending           *Record   // a request still in flight (pending, approved or applied), if any (at most one per machine)
	RequestedLastHour int       // requests created in the last hour
	CooledUntil       time.Time // the end of a refusal cooldown on this exact command
	FullUntil         time.Time // while the cooldown list is full, the end of the last refusal it could not hold
}

// Outcome is the eligibility answer: either a reason nothing is offered, or the request offered.
type Outcome struct {
	Offered bool
	Reason  string   // why not, when not offered
	Request *Request // the request offered: new, or the one already pending for this same command
	Reused  bool
}

// maxIdentityBytes caps the session id, harness name and machine id a request carries.
const maxIdentityBytes = 128

// identityField reports whether s may go into a request as an identity: printable ASCII, no space at either end,
// at most maxIdentityBytes.
func identityField(s string) bool {
	return s != "" && len(s) <= maxIdentityBytes && policy.IsPrintableASCII(s) && strings.TrimSpace(s) == s
}

// Check runs every eligibility check (amendment, step 2) on in and local, in a fixed order, and says why the call is
// not offered, or that it is: first those of the call (checkCall), then those of the machine's records and limits
// (checkLocal). It writes nothing and reads nothing.
func Check(in Input, local Local) (reason string, ok bool) {
	if reason, ok := checkCall(in); !ok {
		return reason, false
	}
	return checkLocal(in, local)
}

// checkCall is the part of Check that needs only the call: the state, the findings and their rules, the shell, the
// text and the identities.
func checkCall(in Input) (reason string, ok bool) {
	if in.State != StateArmed && in.State != StateLive {
		if in.StateReason != "" {
			return in.StateReason, false
		}
		return "phone approval is " + string(in.State), false
	}
	if len(in.Findings) == 0 {
		return "the call has no finding to approve", false
	}
	for _, f := range in.Findings {
		if never, why := OnNeverList(f.RuleID); never {
			return fmt.Sprintf("%s is never approved by phone (%s)", f.RuleID, why), false
		}
		if !in.Trust.HasRule(f.RuleID) {
			return fmt.Sprintf("%s is not listed for phone approval on this machine", f.RuleID), false
		}
		// What the terminal cannot release, a phone may not release: every finding needs an override command the
		// refusal prints in full.
		if !policy.OverridePrintable(f.RuleID, f.ActionKey, f.ScopeRoot) {
			return fmt.Sprintf("the terminal prints no override command for %s, so a phone may not approve it", f.RuleID), false
		}
	}
	if in.MoreCommands {
		return "the call carries more than one command", false
	}
	if !in.ShellMeasured {
		return "the shell that runs this call is not known for certain (no measured row in the dialect table)", false
	}
	if _, err := policy.PlainTextGate(in.Dialect, in.Command); err != nil {
		var nc *policy.NotPhoneCommandError
		if errors.As(err, &nc) {
			return fmt.Sprintf("%q is not a command a phone may approve", nc.Name), false
		}
		return "the command is not plain text (" + strings.TrimPrefix(err.Error(), policy.ErrNotPlain.Error()+": ") + ")", false
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return "the harness did not name its session", false
	}
	if strings.TrimSpace(in.MachineID) == "" {
		return "no machine id is configured", false
	}
	for _, f := range []struct{ name, value string }{{"session id", in.SessionID}, {"harness name", in.Harness}, {"machine id", in.MachineID}} {
		if !identityField(f.value) {
			return fmt.Sprintf("the %s is not plain text of at most %d characters", f.name, maxIdentityBytes), false
		}
	}
	if len(in.SessionID) < cockpitapi.ApprovalSessionHintBytes {
		return fmt.Sprintf("the session id is shorter than the %d characters the phone shows of it", cockpitapi.ApprovalSessionHintBytes), false
	}
	return "", true
}

// checkLocal is the part of Check that reads the machine's records and limits: one request at a time (the same
// command is offered its pending request again), the hourly limit, the refusal cooldown and a full cooldown list.
// admit runs it under the records lock for every new request, the hook's and a test's alike.
func checkLocal(in Input, local Local) (reason string, ok bool) {
	if p := local.Pending; p != nil {
		if d, err := CommandDigest(in.commandInput()); err == nil && p.CommandDigest == d {
			return "", true
		}
		return fmt.Sprintf("request %s is already waiting; one request at a time", p.RequestID), false
	}
	maxPerHour := in.Trust.MaxPerHour
	if maxPerHour <= 0 {
		maxPerHour = DefaultMaxPerHour
	}
	if local.RequestedLastHour >= maxPerHour {
		return fmt.Sprintf("the limit of %d requests an hour is reached", maxPerHour), false
	}
	if in.Now.Before(local.CooledUntil) {
		return fmt.Sprintf("this command was refused at %s; ask a person", local.CooledUntil.Add(-RefusalCooldown).UTC().Format("15:04 UTC")), false
	}
	if in.Now.Before(local.FullUntil) {
		return fmt.Sprintf("%d commands were refused within %s; nothing is offered before %s", MaxCooldownKeys, RefusalCooldown, local.FullUntil.UTC().Format("15:04 UTC")), false
	}
	return "", true
}

// readLocal reads the machine's records for Check.
func readLocal(dataDir string, cooldownKey string, now time.Time) (Local, error) {
	return readLocalExcept(dataDir, cooldownKey, now, "")
}

// readLocalExcept is readLocal without request except: its own record or inbox file and its own "requested" event,
// so the daemon's second run of Check on an inbox file counts what came before it, as the hook's run did.
func readLocalExcept(dataDir string, cooldownKey string, now time.Time, except string) (Local, error) {
	var l Local
	recs, err := listRecordsBounded(dataDir)
	if err != nil {
		return l, err
	}
	for i := range recs {
		// A request still in flight (waiting, approved, or approved with its token unused) is the one request of
		// the machine: the same command is offered it again, any other waits.
		st := recs[i].EffectiveState(now)
		if (except == "" || recs[i].RequestID != except) && (st == StatePending || st == StateApproved || st == StateApplied) {
			l.Pending = &recs[i]
			break
		}
	}
	lim, _, err := loadLimits(dataDir, now)
	if err != nil {
		return l, err
	}
	lim.local(&l, now, cooldownKey, except)
	return l, nil
}

// Offer decides whether a refused call is offered for phone approval and, when it is, writes the request to the
// inbox (or returns the one already pending for the same command). It never changes the refusal: the caller only
// adds Line(outcome) to it. Nothing is read or written unless the state is armed.
func Offer(dataDir string, in Input) Outcome {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.State != StateArmed && in.State != StateLive {
		reason, _ := Check(in, Local{})
		return Outcome{Reason: reason}
	}
	if reason, ok := checkCall(in); !ok {
		_ = appendAudit(dataDir, AuditEvent{At: in.Now.UTC().Format(time.RFC3339), Event: "dropped", Reason: reason})
		return Outcome{Reason: reason}
	}
	covers := make([]Covered, 0, len(in.Findings))
	for _, f := range in.Findings {
		covers = append(covers, Covered{RuleID: f.RuleID, ActionKey: f.ActionKey, ActionDigest: f.ActionDigest})
	}
	ttl := in.Trust.RequestTTL
	if ttl <= 0 {
		ttl = DefaultRequestTTL
	}
	return admit(dataDir, HookLockWait, in,
		func() (Request, error) { return newRequest(in, covers, ttl) },
		func(req Request) error { return writeInbox(dataDir, req) })
}

// OfferTest makes the request of `opskit approvals test` (NewTestRequest) and records it pending, through admit: the
// one request at a time, the hourly limit and the cooldown hold for it exactly as for the hook's requests, so a
// test is never a second request beside a real one and never a way past the limits. The caller has checked that
// the state is armed or live.
func OfferTest(dataDir, machineID string, t Trust, now time.Time) Outcome {
	in := testInput(machineID, t, now)
	in.State = StateArmed
	return admit(dataDir, recordsLockWait, in,
		func() (Request, error) {
			return NewTestRequest(machineID, in.Harness, in.SessionID, in.RepoRoot, t, now)
		},
		func(req Request) error {
			_, err := transitionLocked(dataDir, req.RequestID, "", StatePending, now, func(r *Request) error { *r = req; return nil })
			return err
		})
}

// admit is the one way a new request comes into being (review M5): under the records lock, waiting at most wait,
// it reads the records and the limits, runs checkLocal, and only then makes the request (build), counts it in the
// limits file and writes it (write), before the lock is let go. A request already pending for the same command is
// returned instead (Reused). A limits file that is missing or cannot be read offers nothing.
func admit(dataDir string, wait time.Duration, in Input, build func() (Request, error), write func(Request) error) Outcome {
	stamp := in.Now.UTC().Format(time.RFC3339)
	var out Outcome
	lockErr := withRecords(dataDir, wait, func() error {
		key := CooldownDigest(in.commandInput())
		local, err := readLocal(dataDir, key, in.Now)
		if err != nil {
			out = Outcome{Reason: "the approval records cannot be read: " + oneLine(err.Error())}
			return nil
		}
		if reason, ok := checkLocal(in, local); !ok {
			out = Outcome{Reason: reason}
			return nil
		}
		if local.Pending != nil {
			r := local.Pending.Request
			out = Outcome{Offered: true, Request: &r, Reused: true}
			return nil
		}
		req, err := build()
		if err != nil {
			out = Outcome{Reason: "a request could not be made: " + oneLine(err.Error())}
			return nil
		}
		lim, sha, err := loadLimits(dataDir, in.Now)
		if err != nil {
			out = Outcome{Reason: "the approval records cannot be read: " + oneLine(err.Error())}
			return nil
		}
		// Counted first: a request whose write then fails still counts, which only lowers what can happen.
		lim.Requested = append(lim.Requested, RequestedAt{RequestID: req.RequestID, At: req.CreatedAt})
		if err := writeLimitsLocked(dataDir, lim, sha, in.Now); err != nil {
			out = Outcome{Reason: "the limits cannot be written: " + oneLine(err.Error())}
			return nil
		}
		if err := write(req); err != nil {
			out = Outcome{Reason: "the request could not be written: " + oneLine(err.Error())}
			return nil
		}
		out = Outcome{Offered: true, Request: &req}
		return nil
	})
	if lockErr != nil {
		out = Outcome{Reason: "the approval records cannot be read: " + oneLine(lockErr.Error())}
	}
	switch {
	case out.Offered && !out.Reused:
		ev := AuditEvent{At: out.Request.CreatedAt, Event: "requested", RequestID: out.Request.RequestID, CooldownKey: out.Request.CooldownKey,
			DaemonSession: out.Request.DaemonSession}
		if out.Request.Test {
			ev.Source, ev.Reason = "cli", "a test of phone approval"
		}
		if err := appendAudit(dataDir, ev); err != nil {
			// As before: a request that cannot be logged is not offered (it is written, and expires unanswered).
			return Outcome{Reason: "the request could not be logged: " + oneLine(err.Error())}
		}
	case !out.Offered:
		_ = appendAudit(dataDir, AuditEvent{At: stamp, Event: "dropped", Reason: out.Reason})
	}
	return out
}

// maxLineBytes bounds the one line a refusal gains.
const maxLineBytes = 400

// Line is the one line a refusal gains. An absent state gives "" (the refusal stays exactly as it was).
func Line(in Input, out Outcome) string {
	if !out.Offered {
		if in.State == StateAbsent {
			return ""
		}
		return bound("phone approval: not offered (" + oneLine(out.Reason) + ")")
	}
	r := out.Request
	return bound(fmt.Sprintf("phone approval: request %s, approval code %s, expires %s; run `opskit approvals wait %s`, then retry the identical command", r.RequestID, r.ApprovalCode, r.ExpiresAt, r.RequestID))
}

func bound(s string) string {
	if len(s) <= maxLineBytes {
		return s
	}
	return s[:maxLineBytes-4] + "...)"
}

// oneLine keeps printable ASCII and turns every other byte into "?", so the line stays one line.
func oneLine(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			b.WriteByte('?')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
