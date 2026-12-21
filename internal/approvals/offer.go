package approvals

import (
	"errors"
	"fmt"
	"strings"
	"time"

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

// verifierBuilt is false in this version: no code verifies a phone's answer or uploads a request yet, so the state
// is never armed and the hook never writes a request. The slice that adds the verifier and the daemon side replaces
// it with the daemon's own report.
const verifierBuilt = false

// StateOf is the state a trust file (as LoadTrust returned it) gives, and the reason when it is not armed.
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
	case t.ActiveCredentials() == 0:
		return StatePresentInert, "no phone is enrolled on this machine"
	case !verifierBuilt:
		return StatePresentInert, "this opskit cannot check a phone's answer yet"
	}
	return StateArmed, ""
}

// Input is what the hook knows about one refused call.
type Input struct {
	State       State
	StateReason string
	Trust       Trust

	Findings []policy.Finding
	Dialect  policy.Dialect
	// ShellMeasured is set when the shell that runs the text is known for certain: a measured row of the hook's
	// dialect table (hookrt.ShellMeasured). A text read under a documented, assumed or default dialect may run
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
	// DaemonSessions names why the daemon may hand turns to agent sessions on this machine (relay turns or session
	// starts), "" when it does not. Owner decision O4 asks that a session the daemon launched is never offered; the
	// daemon does not mark the sessions it launches yet, so while it may launch any, nothing is offered.
	DaemonSessions string
	Now            time.Time
}

func (in Input) commandInput() CommandInput {
	return CommandInput{Tool: in.Tool, Command: in.Command, Paths: in.Paths, Cwd: in.Cwd, RepoRoot: in.RepoRoot, Harness: in.Harness, SessionID: in.SessionID}
}

// Local is what the machine's own records say, for the checks that need them.
type Local struct {
	Pending           *Record   // a request still waiting, if any (at most one per machine)
	RequestedLastHour int       // requests created in the last hour
	CooledUntil       time.Time // the end of a refusal cooldown on this exact command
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
// not offered, or that it is. It writes nothing and reads nothing.
func Check(in Input, local Local) (reason string, ok bool) {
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
	if in.DaemonSessions != "" {
		return in.DaemonSessions + "; a session the daemon started must not be offered, and those sessions are not marked yet", false
	}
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
	return "", true
}

// readLocal reads the machine's records for Check.
func readLocal(dataDir string, cooldownKey string, now time.Time) (Local, error) {
	var l Local
	recs, err := ListRecords(dataDir)
	if err != nil {
		return l, err
	}
	for i := range recs {
		if recs[i].EffectiveState(now) == StatePending {
			l.Pending = &recs[i]
			break
		}
	}
	events, err := readAuditTail(dataDir)
	if err != nil {
		return l, err
	}
	for _, ev := range events {
		at, perr := time.Parse(time.RFC3339, ev.At)
		if perr != nil {
			continue
		}
		switch ev.Event {
		case "requested":
			if now.Sub(at) < time.Hour {
				l.RequestedLastHour++
			}
		case "denied":
			if ev.CooldownKey != "" && ev.CooldownKey == cooldownKey {
				if until := at.Add(RefusalCooldown); until.After(l.CooledUntil) {
					l.CooledUntil = until
				}
			}
		}
	}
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
	cmd := in.commandInput()
	local, err := readLocal(dataDir, CooldownDigest(cmd), in.Now)
	if err != nil {
		return Outcome{Reason: "the approval records cannot be read: " + oneLine(err.Error())}
	}
	reason, ok := Check(in, local)
	if !ok {
		_ = appendAudit(dataDir, AuditEvent{At: in.Now.UTC().Format(time.RFC3339), Event: "dropped", Reason: reason})
		return Outcome{Reason: reason}
	}
	if local.Pending != nil {
		r := local.Pending.Request
		return Outcome{Offered: true, Request: &r, Reused: true}
	}
	covers := make([]Covered, 0, len(in.Findings))
	for _, f := range in.Findings {
		covers = append(covers, Covered{RuleID: f.RuleID, ActionKey: f.ActionKey, ActionDigest: f.ActionDigest})
	}
	ttl := in.Trust.RequestTTL
	if ttl <= 0 {
		ttl = DefaultRequestTTL
	}
	req, err := newRequest(in, covers, ttl)
	if err != nil {
		return Outcome{Reason: "a request could not be made: " + oneLine(err.Error())}
	}
	if err := writeInbox(dataDir, req); err != nil {
		return Outcome{Reason: "the request could not be written: " + oneLine(err.Error())}
	}
	if err := appendAudit(dataDir, AuditEvent{At: req.CreatedAt, Event: "requested", RequestID: req.RequestID, CooldownKey: req.CooldownKey}); err != nil {
		return Outcome{Reason: "the request could not be logged: " + oneLine(err.Error())}
	}
	return Outcome{Offered: true, Request: &req}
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
