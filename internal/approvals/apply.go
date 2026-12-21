package approvals

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// The daemon's handling of a person's answer (ADR-0008, the flow's steps 7 and 8). Every final check is this
// machine's own: the request must be its own pending record (V1), not expired by its clock and of a lifetime of at
// most MaxRequestTTL; the trust file is read again for the check and a load error refuses (V2: phone approval on,
// every rule still listed); then CheckApproval (V1's time part and V3 to V10). Nothing the server sent but the
// assertion is used, and the assertion only as the thing checked.

// StateFunc is how a caller reads the state a trust file gives: StateOf in the shipped binary; a test passes its
// own to arm the switch (the test seam of ADR-0008 slice S6).
type StateFunc func(Trust, error) (State, string)

func stateFn(f StateFunc) StateFunc {
	if f == nil {
		return StateOf
	}
	return f
}

// ApplyOptions is what ApplyApproval needs.
type ApplyOptions struct {
	DataDir      string
	MachineID    string // this machine's id from its own configuration
	OverridesDir string // where the remote token is written, beside the terminal's override tokens
	Assertion    cockpitapi.ApprovalAssertion
	Now          func() time.Time
	State        StateFunc
	// BeforeCounter, a test seam, runs after the answer passed and the record moved to approved, before the trust
	// file's lock is taken for the counter write-back.
	BeforeCounter func()
}

// ApplyResult says what ApplyApproval did.
type ApplyResult struct {
	Record   Record
	Rejected bool   // the answer failed a check; Check names it
	Check    string // V1 to V10
	Applied  bool   // the token is written (for a test: nothing to write) and the record is applied
}

// ErrNotPending is returned for an answer to a request this machine does not hold as its own pending (or, after a
// crash, approved) record: no record, another machine's, or one already decided. The caller audits it as ignored.
var ErrNotPending = errors.New("this machine holds no pending request of that id")

func (o ApplyOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// recordV1 is V1's record part: the machine's own record, of an allowed lifetime, not expired at now.
func recordV1(r Request, machineID string, now time.Time) *CheckError {
	created, cerr := time.Parse(time.RFC3339, r.CreatedAt)
	exp, eerr := time.Parse(time.RFC3339, r.ExpiresAt)
	switch {
	case machineID == "" || r.MachineID != machineID:
		return fail(CheckV1, "the request is not this machine's")
	case cerr != nil || eerr != nil:
		return fail(CheckV1, "the record's times cannot be read")
	case !exp.After(created) || exp.Sub(created) > MaxRequestTTL:
		return fail(CheckV1, "the record's lifetime is longer than the longest allowed")
	case !now.Before(exp):
		return fail(CheckV1, "the request expired by this machine's clock")
	}
	return nil
}

// trustV2 is V2: the trust file, read just now, loads; phone approval is on and the state is armed or live; every
// rule the record covers is still listed (and none is on the never list). A test record covers the test rule only.
func trustV2(r Request, t Trust, terr error, state StateFunc) *CheckError {
	if terr != nil {
		return fail(CheckV2, "the trust file cannot be used")
	}
	if !t.Present || !t.Enabled {
		return fail(CheckV2, "phone approval is off on this machine")
	}
	if st, _ := state(t, nil); st != StateArmed && st != StateLive {
		return fail(CheckV2, "phone approval is not armed on this machine")
	}
	for _, c := range r.Covers {
		if r.Test && c.RuleID == testRuleID {
			continue
		}
		if never, _ := OnNeverList(c.RuleID); never || !t.HasRule(c.RuleID) {
			return fail(CheckV2, "a rule the request covers is no longer listed for phone approval")
		}
	}
	return nil
}

func asCheckError(err error) *CheckError {
	var ce *CheckError
	if errors.As(err, &ce) {
		return ce
	}
	return fail(CheckV1, "the answer could not be checked")
}

// ApplyApproval checks a person's answer to request id and, when every check passes, records it approved, writes
// the passkey's counter back to the trust file under its lock (in the same read-check-write as a revoke, so a revoke
// wins), writes the remote token and records the request applied. A failed check records it rejected with the
// check's name. Each step is a move of the one state machine (Transition), so a repeat after a crash, or a second
// daemon, does each step at most once: a record found approved (a crash after the first check) continues from the
// counter write-back, never from the start.
func ApplyApproval(o ApplyOptions, id string) (ApplyResult, error) {
	state := stateFn(o.State)
	rec, err := LoadRequest(o.DataDir, id)
	if err != nil {
		return ApplyResult{}, ErrNotPending
	}
	if rec.MachineID != o.MachineID || (rec.State != "" && rec.State != StatePending && rec.State != StateApproved) {
		return ApplyResult{Record: rec}, ErrNotPending
	}
	now := o.now()
	stamp := now.UTC().Format(time.RFC3339)
	reject := func(from string, ce *CheckError) (ApplyResult, error) {
		out, terr := Transition(o.DataDir, id, from, StateRejected, now, func(r *Request) error {
			r.Check, r.Reason, r.Source = ce.Check, ce.Reason, "machine"
			return nil
		})
		if terr != nil {
			return ApplyResult{}, terr
		}
		_ = appendAudit(o.DataDir, AuditEvent{At: stamp, Event: "rejected", RequestID: id, Check: ce.Check, Reason: ce.Reason, Source: "daemon"})
		return ApplyResult{Record: out, Rejected: true, Check: ce.Check}, nil
	}

	if rec.State == "" || rec.State == StatePending {
		if ce := recordV1(rec.Request, o.MachineID, now); ce != nil {
			return reject(StatePending, ce)
		}
		t, terr := LoadTrust(o.DataDir)
		if ce := trustV2(rec.Request, t, terr, state); ce != nil {
			return reject(StatePending, ce)
		}
		v, cerr := CheckApproval(ApprovalCheck{Record: rec.Request, MachineID: o.MachineID, Trust: t, Assertion: o.Assertion, Now: now})
		if cerr != nil {
			return reject(StatePending, asCheckError(cerr))
		}
		prior := v.Credential.SignCount
		a := o.Assertion
		next, terr2 := Transition(o.DataDir, id, StatePending, StateApproved, now, func(r *Request) error {
			r.Assertion, r.Credential, r.PriorSignCount, r.SignCount, r.Source = &a, v.Credential.ShortID(), &prior, v.SignCount, "phone"
			return nil
		})
		if errors.Is(terr2, ErrMoveExpired) {
			return reject(StatePending, fail(CheckV1, "the request expired by this machine's clock"))
		}
		if terr2 != nil {
			return ApplyResult{}, terr2
		}
		flags, count := v.Flags, v.SignCount
		_ = appendAudit(o.DataDir, AuditEvent{At: stamp, Event: "approved-verified", RequestID: id, Credential: v.Credential.ShortID(), Flags: &flags, SignCount: &count, Source: "daemon"})
		rec = next
	}
	if o.BeforeCounter != nil {
		o.BeforeCounter()
	}
	return continueApproved(o, rec, state)
}

// continueApproved is the step from approved: the check again under the trust file's lock, the counter
// write-back, the move to applied and then the token, written from the applied record.
func continueApproved(o ApplyOptions, rec Record, state StateFunc) (ApplyResult, error) {
	id := rec.RequestID
	now := o.now()
	stamp := now.UTC().Format(time.RFC3339)
	reject := func(ce *CheckError) (ApplyResult, error) {
		out, terr := Transition(o.DataDir, id, StateApproved, StateRejected, now, func(r *Request) error {
			r.Check, r.Reason, r.Source = ce.Check, ce.Reason, "machine"
			return nil
		})
		if terr != nil {
			return ApplyResult{}, terr
		}
		_ = appendAudit(o.DataDir, AuditEvent{At: stamp, Event: "rejected", RequestID: id, Check: ce.Check, Reason: ce.Reason, Source: "daemon"})
		return ApplyResult{Record: out, Rejected: true, Check: ce.Check}, nil
	}
	if rec.Assertion == nil || rec.PriorSignCount == nil {
		return reject(fail(CheckV1, "the approved record holds no checked answer"))
	}
	if ce := recordV1(rec.Request, o.MachineID, now); ce != nil {
		return reject(ce)
	}
	release, err := LockTrust(o.DataDir)
	if err != nil {
		return ApplyResult{}, err
	}
	ce := counterWriteBack(o.DataDir, rec, o.MachineID, now, state)
	release()
	if ce != nil {
		return reject(ce)
	}
	t, terr := LoadTrust(o.DataDir)
	if terr != nil {
		return reject(fail(CheckV2, "the trust file cannot be used"))
	}
	tokenExp := rec.Expiry()
	if lim := now.Add(tokenTTL(t)).UTC().Truncate(time.Second); lim.Before(tokenExp) {
		tokenExp = lim
	}
	// The move to applied comes first and decides the token's expiry once; only the step that made the move writes
	// the token, from the record. A second runner of this step (another daemon, or a repeat after a crash) that
	// lost the move writes nothing, so it can never replace the token with one the record does not name.
	out, err := Transition(o.DataDir, id, StateApproved, StateApplied, now, func(r *Request) error {
		r.TokenExpiresAt = tokenExp.UTC().Format(time.RFC3339)
		return nil
	})
	if errors.Is(err, ErrMoveExpired) {
		return reject(fail(CheckV1, "the request expired by this machine's clock"))
	}
	if err != nil {
		return ApplyResult{}, err
	}
	if !rec.Test {
		if _, err := EnsureRemoteToken(o.OverridesDir, out, now); err != nil {
			return ApplyResult{Record: out, Applied: true}, err
		}
		_ = appendAudit(o.DataDir, AuditEvent{At: stamp, Event: "token-written", RequestID: id, Source: "daemon"})
	}
	_ = MarkVerified(o.DataDir, now)
	if rec.Test {
		// A test mints nothing: it is used at once.
		if done, cerr := Transition(o.DataDir, id, StateApplied, StateConsumed, now, nil); cerr == nil {
			out = done
			_ = appendAudit(o.DataDir, AuditEvent{At: stamp, Event: "consumed", RequestID: id, Source: "daemon", Reason: "a test of phone approval"})
		}
	}
	return ApplyResult{Record: out, Applied: true}, nil
}

func tokenTTL(t Trust) time.Duration {
	if t.TokenTTL <= 0 {
		return DefaultTokenTTL
	}
	return t.TokenTTL
}

// counterWriteBack runs, under the trust file's lock, the check again of the record's answer against the trust file
// as it is now, and writes the passkey's counter back. The counter in the file must be the one the first check saw
// (prior) or the one this answer carried (written by an earlier run of this step); anything else means another
// answer moved it, and this one fails V9. A revoke that came first fails V3 here, so it wins.
func counterWriteBack(dataDir string, rec Record, machineID string, now time.Time, state StateFunc) *CheckError {
	t, terr := LoadTrust(dataDir)
	if ce := trustV2(rec.Request, t, terr, state); ce != nil {
		return ce
	}
	id, ok := decodeB64(rec.Assertion.CredentialID)
	if !ok {
		return fail(CheckV3, "the credential id is not base64url")
	}
	cred, n := t.lookupCredential(id)
	switch {
	case n == 0:
		return fail(CheckV3, "the passkey is not pinned on this machine")
	case cred.Revoked():
		return fail(CheckV3, "the passkey was revoked on this machine")
	case n > 1:
		return fail(CheckV3, "the passkey's id appears more than once in the trust file")
	}
	prior := *rec.PriorSignCount
	if cred.SignCount != prior && cred.SignCount != rec.SignCount {
		return fail(CheckV9, "the passkey's counter moved since this answer was checked")
	}
	if _, err := CheckApproval(ApprovalCheck{Record: rec.Request, MachineID: machineID, Trust: t, Assertion: *rec.Assertion, Now: now, signFloor: &prior}); err != nil {
		return asCheckError(err)
	}
	if cred.SignCount == rec.SignCount || rec.SignCount == 0 {
		return nil
	}
	if err := writeSignCountLocked(dataDir, id, rec.SignCount, t.SHA256, now); err != nil {
		return fail(CheckV9, "the passkey's counter could not be written back")
	}
	return nil
}

// writeSignCountLocked sets sign_count of the passkey whose id has the bytes id, for a caller holding the trust
// file's lock; every other key and entry is kept.
func writeSignCountLocked(dataDir string, id []byte, count uint32, expectedSHA256 string, now time.Time) error {
	raw, version, err := readTrustForWrite(dataDir)
	if err != nil {
		return err
	}
	var list []json.RawMessage
	if v, ok := raw[trustKeyCredentials]; ok && string(v) != "null" {
		if err := json.Unmarshal(v, &list); err != nil {
			return errors.New("trust file: credentials is not a list")
		}
	}
	changed := 0
	for i, e := range (Trust{Credentials: list}).CredentialEntries() {
		if e.Err != nil || e.Credential.Revoked() {
			continue
		}
		pinned, _ := decodeB64(e.Credential.ID)
		if string(pinned) != string(id) {
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(list[i], &m); err != nil {
			return err
		}
		m["sign_count"], _ = json.Marshal(count)
		b, err := json.Marshal(m)
		if err != nil {
			return err
		}
		list[i] = b
		changed++
	}
	if changed != 1 {
		return fmt.Errorf("the passkey is not pinned once in the trust file")
	}
	if err := setTrustKeys(raw, version, now, trustKeyCredentials, list); err != nil {
		return err
	}
	return writeTrustRaw(dataDir, raw, expectedSHA256)
}
