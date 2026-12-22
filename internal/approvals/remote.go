package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// The remote token (ADR-0008 Decision 7 and amendment A9): override-remote.<request id>.json beside the
// terminal's override tokens, written by the daemon only after every check of the answer passed. It is not the
// authority: the machine's own record is. At the retry the hook reads the record and the trust file again, checks
// the stored answer once more against the trust file as it is then (so a revoke works at once), requires the call
// to be the very call approved, and spends the approval by moving the record from applied to consumed, once. A
// token without such a record, or for another call, or copied, or used, allows nothing. An older opskit reads
// only files named override.*, so it never reads this one.

// RemoteTokenKind is the token file's kind.
const RemoteTokenKind = "phone-approval"

// RemoteToken is the remote token file.
type RemoteToken struct {
	Kind          string    `json:"kind"`
	Version       int       `json:"version"`
	RequestID     string    `json:"request_id"`
	MachineID     string    `json:"machine_id"`
	CommandDigest string    `json:"command_digest"`
	Covers        []Covered `json:"covers"`
	Nonce         string    `json:"nonce"`
	CreatedAt     string    `json:"created_at"`
	ExpiresAt     string    `json:"expires_at"`
}

// RemoteTokenPath is the token file of request id.
func RemoteTokenPath(overridesDir, id string) string {
	return filepath.Join(overridesDir, policy.RemoteTokenPrefix+id+".json")
}

// WriteRemoteToken writes the token for r, expiring at exp: atomically, 0600. A token already there for the same
// id (a repeat of the step after a crash) is replaced by compare-and-swap.
func WriteRemoteToken(overridesDir string, r Request, exp, now time.Time) error {
	if strings.TrimSpace(overridesDir) == "" {
		return errors.New("no overrides folder for the remote token")
	}
	if err := checkOverrides(overridesDir); err != nil {
		return err
	}
	if err := os.MkdirAll(overridesDir, 0o700); err != nil {
		return fmt.Errorf("the overrides folder cannot be made (%v)", osCause(err))
	}
	if err := checkOverrides(overridesDir); err != nil {
		return err
	}
	tok := RemoteToken{
		Kind: RemoteTokenKind, Version: 1, RequestID: r.RequestID, MachineID: r.MachineID, CommandDigest: r.CommandDigest,
		Covers: r.Covers, Nonce: r.Nonce, CreatedAt: now.UTC().Format(time.RFC3339), ExpiresAt: exp.UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return err
	}
	path := RemoteTokenPath(overridesDir, r.RequestID)
	sha := ""
	if info, lerr := os.Lstat(path); lerr == nil {
		if !info.Mode().IsRegular() {
			return errors.New("the remote token's name is taken by something that is not a file")
		}
		_, s, _, rerr := readRegular(path, policy.MaxRemoteTokenBytes)
		if rerr != nil {
			return fmt.Errorf("the remote token there cannot be read (%v)", pathErrCause(rerr))
		}
		sha = s
	}
	if err := writeFile(path, append(b, '\n'), true, sha); err != nil {
		return fmt.Errorf("the remote token cannot be written (%v)", err)
	}
	return nil
}

// tokenFileName reports whether name is override-remote.<request id>.json, the one shape of a remote token.
func tokenFileName(name string) bool {
	id, ok := strings.CutPrefix(name, policy.RemoteTokenPrefix)
	return ok && requestFileName(id)
}

// EnsureRemoteToken makes the token of an applied record the one the record names: it writes it, from the record
// alone, when it is missing or differs in what the hook compares (nonce, expiry, digest, covers, machine), and
// leaves a matching one untouched. It writes nothing for a record that is not applied and in time, or is a test.
// The daemon calls it after the move to applied and on every pass, so a crash between the two is repaired.
func EnsureRemoteToken(overridesDir string, rec Record, now time.Time) (bool, error) {
	if rec.State != StateApplied || rec.EffectiveState(now) != StateApplied || rec.Test {
		return false, nil
	}
	exp, err := time.Parse(time.RFC3339, rec.TokenExpiresAt)
	if err != nil {
		return false, errors.New("the applied record names no token expiry")
	}
	if raw, rerr := readRemoteTokenFile(overridesDir, rec.RequestID); rerr == nil {
		var tok RemoteToken
		if json.Unmarshal(raw, &tok) == nil && tok.Kind == RemoteTokenKind && tok.Version == 1 && tok.RequestID == rec.RequestID &&
			tok.MachineID == rec.MachineID && tok.CommandDigest == rec.CommandDigest && tok.Nonce == rec.Nonce &&
			tok.ExpiresAt == rec.TokenExpiresAt && sameCovers(tok.Covers, rec.Covers) {
			return false, nil
		}
	}
	if err := WriteRemoteToken(overridesDir, rec.Request, exp, now); err != nil {
		return false, err
	}
	return true, nil
}

// readRemoteTokenFile reads the token of id, a regular file under the size cap, or fails.
func readRemoteTokenFile(overridesDir, id string) ([]byte, error) {
	path := RemoteTokenPath(overridesDir, id)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	raw, _, _, err := readRegular(path, policy.MaxRemoteTokenBytes)
	return raw, err
}

// RemoveRemoteToken deletes the token of id, if there is one, from an overrides folder checkOverrides passes.
func RemoveRemoteToken(overridesDir, id string) {
	if strings.TrimSpace(overridesDir) == "" || !ValidRequestID(id) {
		return
	}
	_, _ = removeName(filepath.Dir(overridesDir), overridesDir, overridesFolderName, policy.RemoteTokenPrefix+id+".json", tokenFileName)
}

// RemoteChecker is the hook's check of remote tokens for one call (policy.RemoteTokens).
type RemoteChecker struct {
	DataDir   string
	MachineID string
	// OverridesDir is the folder the token is read from: Lookup names no request while it is not a plain folder.
	OverridesDir string
	Call         CommandInput
	// Now is the clock of the hook this check runs in. When set, Lookup, Check and Spend read it in place of the
	// time the policy floor passes, so one hook run judges the offer, the token and its spend by one clock. Nil
	// keeps the time passed in.
	Now func() time.Time
}

// at is the time a check reads: the hook's clock when the checker has one, else now as passed.
func (c RemoteChecker) at(now time.Time) time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return now
}

// Lookup names this call's own approval from the machine's records (review S6): the applied, unexpired record of
// this machine, not a test, whose command digest is the call's. The records are read by the hook's bounded read
// (listRecordsBounded: nothing at all when the records folder and the inbox hold more than MaxRecordFiles files),
// and only that one request's token file is then read. A record is authority enough to name a file, never to
// allow: Check runs every check of the token and the record again.
//
// More than one such record names none (review S-3). The code keeps one request in flight and reuses it for the
// same command, so two applied records for one call were not made by it: a copy was written into the records
// folder. Trying each would let every copy be tried in turn; naming none denies the call (the approval waits, unspent)
// and says why in the audit log.
func (c RemoteChecker) Lookup(now time.Time) (string, bool) {
	now = c.at(now)
	if c.OverridesDir != "" && checkOverrides(c.OverridesDir) != nil {
		return "", false
	}
	digest, err := CommandDigest(c.Call)
	if err != nil || strings.TrimSpace(c.MachineID) == "" {
		return "", false
	}
	recs, err := listRecordsBounded(c.DataDir)
	if err != nil {
		return "", false
	}
	var matches []string
	for _, r := range recs {
		if r.State == StateApplied && r.EffectiveState(now) == StateApplied && !r.Test && r.MachineID == c.MachineID && r.CommandDigest == digest {
			matches = append(matches, r.RequestID)
		}
	}
	switch len(matches) {
	case 0:
		return "", false
	case 1:
		return matches[0], true
	}
	_ = appendAudit(c.DataDir, AuditEvent{At: now.UTC().Format(time.RFC3339), Event: "rejected",
		Reason: fmt.Sprintf("%d applied requests match this call (%s); none is used, the call is refused", len(matches), strings.Join(matches, ", "))})
	return "", false
}

var _ policy.RemoteTokens = RemoteChecker{}

// errRemote is the one error a token that allows nothing gives; why is for tests and the audit only.
func errRemote(why string) error {
	return errors.New("the phone approval does not cover this call: " + why)
}

// Check reports whether the token bytes raw allow this call, whose findings are findings, at now: the request id
// it names on success.
func (c RemoteChecker) Check(raw []byte, findings []policy.Finding, now time.Time) (string, error) {
	now = c.at(now)
	var tok RemoteToken
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tok); err != nil || tok.Kind != RemoteTokenKind || tok.Version != 1 || !ValidRequestID(tok.RequestID) {
		return "", errRemote("not a remote token")
	}
	rec, err := LoadRequest(c.DataDir, tok.RequestID)
	if err != nil {
		return "", errRemote("no record of the request")
	}
	if rec.State != StateApplied || rec.EffectiveState(now) != StateApplied || rec.Test {
		return "", errRemote("the request is not approved and unused")
	}
	if strings.TrimSpace(c.MachineID) == "" || rec.MachineID != c.MachineID || tok.MachineID != c.MachineID {
		return "", errRemote("the request is not this machine's")
	}
	digest, err := CommandDigest(c.Call)
	if err != nil {
		return "", errRemote("the call cannot be digested")
	}
	stored, err := CommandDigest(rec.call())
	if err != nil || stored != rec.CommandDigest || digest != rec.CommandDigest || tok.CommandDigest != rec.CommandDigest {
		return "", errRemote("the call is not the call approved")
	}
	if !sameCovers(tok.Covers, rec.Covers) || !sameCovers(rec.Covers, coversOf(findings)) {
		return "", errRemote("the findings are not the ones approved")
	}
	if tok.Nonce != rec.Nonce || tok.ExpiresAt != rec.TokenExpiresAt {
		return "", errRemote("the token is not the one written for the request")
	}
	exp, eerr := time.Parse(time.RFC3339, tok.ExpiresAt)
	if eerr != nil || !now.Before(exp) || !now.Before(rec.Expiry()) {
		return "", errRemote("the approval expired")
	}
	if rec.Assertion == nil || rec.PriorSignCount == nil {
		return "", errRemote("the record holds no checked answer")
	}
	t, terr := LoadTrust(c.DataDir)
	if ce := trustV2(rec.Request, t, terr); ce != nil {
		return "", errRemote(ce.Reason)
	}
	prior := *rec.PriorSignCount
	if _, err := CheckApproval(ApprovalCheck{Record: rec.Request, MachineID: c.MachineID, Trust: t, Assertion: *rec.Assertion, Now: now, signFloor: &prior}); err != nil {
		return "", errRemote("the answer no longer passes " + asCheckError(err).Check)
	}
	return rec.RequestID, nil
}

// Spend uses the approval of request id once: applied to consumed, by the one state machine. A second use, by
// this or any other process, finds it consumed and is refused.
func (c RemoteChecker) Spend(id string, now time.Time) error {
	now = c.at(now)
	if _, err := transitionWait(c.DataDir, HookLockWait, id, StateApplied, StateConsumed, now, nil); err != nil {
		if errors.Is(err, ErrMoved) {
			return errors.New("the phone approval was already used")
		}
		if errors.Is(err, ErrMoveExpired) {
			return errors.New("the phone approval expired")
		}
		return errors.New("the phone approval could not be recorded as used")
	}
	_ = appendAudit(c.DataDir, AuditEvent{At: now.UTC().Format(time.RFC3339), Event: "consumed", RequestID: id, Source: "hook"})
	return nil
}
