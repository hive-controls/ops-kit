package approvals

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// Credential is one passkey pinned in the trust file by `opskit approvals enroll`. Every field but RevokedAt and
// SignCount is set once, at enrolment. A revoked credential stays in the file with its RevokedAt set: revoking never
// removes an entry, and a revoked credential fails check V3 at once.
type Credential struct {
	ID            string    `json:"id"` // the WebAuthn credential id, base64url
	Label         string    `json:"label"`
	Alg           int       `json:"alg"`             // COSE algorithm number: -7, -8 or -257
	PublicKeySPKI string    `json:"public_key_spki"` // SubjectPublicKeyInfo DER, base64url
	RPID          string    `json:"rp_id"`
	Origin        string    `json:"origin"`
	EnrolledAt    string    `json:"enrolled_at"`
	EnrolmentID   string    `json:"enrolment_id"`
	Flags         AuthFlags `json:"flags"` // as the proof of possession reported them
	SignCount     uint32    `json:"sign_count"`
	Transports    []string  `json:"transports"`
	RevokedAt     string    `json:"revoked_at,omitempty"`
}

// ShortID names a credential on the screen and in `opskit approvals revoke`: the first 8 hex characters of the
// SHA-256 of its credential id bytes.
func (c Credential) ShortID() string {
	raw, ok := decodeB64(c.ID)
	if !ok {
		raw = []byte(c.ID)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:4])
}

// Revoked reports whether the credential was revoked.
func (c Credential) Revoked() bool { return c.RevokedAt != "" }

// KeyFingerprint is what a person compares at enrolment: the SHA-256 of the key's SubjectPublicKeyInfo DER, in
// lowercase hex, in groups of four characters. The enrolment page computes it from the same bytes.
func KeyFingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	h := hex.EncodeToString(sum[:])
	parts := make([]string, 0, len(h)/4)
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

// CredentialEntry is one entry of the trust file's credentials list: the credential, or why it cannot be read
// (an entry this opskit cannot read is kept in the file and approves nothing).
type CredentialEntry struct {
	Credential Credential
	Err        error
	// Duplicate is set when another readable entry has the same id bytes (only a hand-written file has that):
	// such an id approves nothing (CheckApproval, V3), and `doctor` and `status` count it as duplicate.
	Duplicate bool
}

// CredentialEntries reads every entry of the trust file's credentials list, in file order.
func (t Trust) CredentialEntries() []CredentialEntry {
	out := make([]CredentialEntry, 0, len(t.Credentials))
	seen := map[string]int{}
	for _, raw := range t.Credentials {
		var c Credential
		if err := json.Unmarshal(raw, &c); err != nil {
			out = append(out, CredentialEntry{Err: errors.New("the entry is not a credential this opskit reads")})
			continue
		}
		id, ok := decodeB64(c.ID)
		if !ok || c.ID == "" {
			out = append(out, CredentialEntry{Credential: c, Err: errors.New("the entry's id is not base64url")})
			continue
		}
		seen[string(id)]++
		out = append(out, CredentialEntry{Credential: c})
	}
	for i := range out {
		if out[i].Err == nil {
			id, _ := decodeB64(out[i].Credential.ID)
			out[i].Duplicate = seen[string(id)] > 1
		}
	}
	return out
}

// lookupCredential returns the readable entries whose id has the bytes id (bytes are compared, not spellings): the
// first revoked one when any is revoked, so revocation wins, else the first; and how many entries match.
func (t Trust) lookupCredential(id []byte) (Credential, int) {
	var found Credential
	n := 0
	for _, e := range t.CredentialEntries() {
		if e.Err != nil {
			continue
		}
		pinned, _ := decodeB64(e.Credential.ID)
		if len(pinned) != len(id) || subtle.ConstantTimeCompare(pinned, id) != 1 {
			continue
		}
		if n == 0 || (e.Credential.Revoked() && !found.Revoked()) {
			found = e.Credential
		}
		n++
	}
	return found, n
}

// findCredential returns the pinned credential whose id has the bytes id, a revoked one when any entry with those
// bytes is revoked.
func (t Trust) findCredential(id []byte) (Credential, bool) {
	c, n := t.lookupCredential(id)
	return c, n > 0
}

// backupsDirName is the folder, inside the approvals folder (a guard folder), of the trust file's backups.
const backupsDirName = "backups"

// writeTrustRaw writes raw as the trust file by compare-and-swap (expectedSHA256 as LoadTrust returned it, "" for
// no file), with a 0600 backup of the file it replaces in <data-dir>/approvals/backups.
func writeTrustRaw(dataDir string, raw map[string]json.RawMessage, expectedSHA256 string) error {
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	backups := filepath.Join(Dir(dataDir), backupsDirName)
	if err := ensureDir(dataDir, backups); err != nil {
		return err
	}
	return trustWriteErr(atomicfile.WriteAtomic(TrustPath(dataDir), out, 0o600, atomicfile.WriteOptions{
		CheckCAS: true, ExpectedSHA256: expectedSHA256, Backup: true, BackupDir: backups, MaxBackups: atomicfile.DefaultMaxBackups,
	}))
}

// readTrustForWrite reads the trust file for a rewrite: refused on a symbolic link on the way or a file this
// opskit cannot read, so it is never rewritten. A missing file is an empty object of TrustVersion.
func readTrustForWrite(dataDir string) (map[string]json.RawMessage, int, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, 0, errors.New("no data directory")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, 0, err
	}
	path := TrustPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, path); err != nil {
		return nil, 0, errLinkOnTheWay(TrustFileName)
	}
	data, _, exists, err := readRegular(path, maxTrustFileBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("%w; it was not changed (fix or remove it first)", err)
	}
	if !exists {
		return map[string]json.RawMessage{}, TrustVersion, nil
	}
	cur, err := parseTrust(data)
	if err != nil {
		return nil, 0, fmt.Errorf("%w; it was not changed (fix or remove it first)", err)
	}
	return cur.Raw, max(cur.Version, TrustVersion), nil
}

// PinCredential adds c to the trust file's credentials by compare-and-swap: every other key and entry is kept, the
// version is never lowered, and the replaced file is backed up (0600). It refuses a credential whose id bytes are
// already in the file, revoked or not. Only the human-gated `opskit approvals enroll` calls it, after the person
// at the terminal confirmed.
func PinCredential(dataDir string, c Credential, expectedSHA256 string, now time.Time) (Trust, error) {
	id, ok := decodeB64(c.ID)
	if !ok || len(id) == 0 {
		return Trust{}, errors.New("the credential id is not base64url")
	}
	release, err := LockTrust(dataDir)
	if err != nil {
		return Trust{}, err
	}
	defer release()
	raw, version, err := readTrustForWrite(dataDir)
	if err != nil {
		return Trust{}, err
	}
	var list []json.RawMessage
	if v, ok := raw[trustKeyCredentials]; ok && string(v) != "null" {
		if err := json.Unmarshal(v, &list); err != nil {
			return Trust{}, errors.New("trust file: credentials is not a list; it was not changed (fix or remove it first)")
		}
	}
	if _, dup := (Trust{Credentials: list}).findCredential(id); dup {
		return Trust{}, errors.New("this passkey is already in the trust file; nothing was pinned")
	}
	entry, err := json.Marshal(c)
	if err != nil {
		return Trust{}, err
	}
	list = append(list, entry)
	if err := setTrustKeys(raw, version, now, trustKeyCredentials, list); err != nil {
		return Trust{}, err
	}
	if err := writeTrustRaw(dataDir, raw, expectedSHA256); err != nil {
		return Trust{}, err
	}
	return LoadTrust(dataDir)
}

// RevokeCredentials marks every credential that match selects as revoked at now, by compare-and-swap with a
// backup. An entry already revoked keeps its first revocation time, and no entry is ever removed. It returns the
// credentials it revoked now (none when nothing matched or all were already revoked; the file is then not
// written). It needs no human gate: it only lowers what can be approved. It holds the trust file's lock.
func RevokeCredentials(dataDir string, match func(Credential) bool, expectedSHA256 string, now time.Time) ([]Credential, error) {
	release, err := LockTrust(dataDir)
	if err != nil {
		return nil, err
	}
	defer release()
	return revokeCredentialsLocked(dataDir, match, expectedSHA256, now)
}

// revokeCredentialsLocked is RevokeCredentials for a caller that holds the trust file's lock.
func revokeCredentialsLocked(dataDir string, match func(Credential) bool, expectedSHA256 string, now time.Time) ([]Credential, error) {
	raw, version, err := readTrustForWrite(dataDir)
	if err != nil {
		return nil, err
	}
	var list []json.RawMessage
	if v, ok := raw[trustKeyCredentials]; ok && string(v) != "null" {
		if err := json.Unmarshal(v, &list); err != nil {
			return nil, errors.New("trust file: credentials is not a list; it was not changed (fix or remove it first)")
		}
	}
	stamp := now.UTC().Format(time.RFC3339)
	var revoked []Credential
	for i, e := range (Trust{Credentials: list}).CredentialEntries() {
		if e.Err != nil || e.Credential.Revoked() || !match(e.Credential) {
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(list[i], &m); err != nil {
			continue
		}
		m[credentialKeyRevokedAt], _ = json.Marshal(stamp)
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		list[i] = b
		c := e.Credential
		c.RevokedAt = stamp
		revoked = append(revoked, c)
	}
	if len(revoked) == 0 {
		return nil, nil
	}
	if err := setTrustKeys(raw, version, now, trustKeyCredentials, list); err != nil {
		return nil, err
	}
	if err := writeTrustRaw(dataDir, raw, expectedSHA256); err != nil {
		return nil, err
	}
	return revoked, nil
}

// ErrNoCredential is returned by Revoke when nothing in the trust file matches.
var ErrNoCredential = errors.New("no such passkey in the trust file")

// Revoke revokes the passkey that selector names (its short id or its full credential id), or every passkey when
// all is set, and writes a "revoked" audit line for each. A short id that names more than one passkey is refused.
// It returns the passkeys revoked now; one already revoked is reported as unchanged (an empty list, no error).
// It holds the trust file's lock from its read to a second read after the write, and reports a passkey revoked only
// when that second read shows its revoked_at.
func Revoke(dataDir, selector string, all bool, now time.Time) ([]Credential, error) {
	release, err := LockTrust(dataDir)
	if errors.Is(err, ErrTrustBusy) {
		return nil, fmt.Errorf("%w\ndeleting %s also switches phone approval off", err, TrustFileName)
	}
	if err != nil {
		return nil, err
	}
	revoked, err := revokeLocked(dataDir, selector, all, now)
	release()
	if err != nil {
		return nil, err
	}
	for _, c := range revoked {
		_ = appendAudit(dataDir, AuditEvent{At: c.RevokedAt, Event: "revoked", Credential: c.ShortID(), Source: "cli"})
	}
	return revoked, nil
}

func revokeLocked(dataDir, selector string, all bool, now time.Time) ([]Credential, error) {
	t, err := LoadTrust(dataDir)
	if err != nil {
		return nil, fmt.Errorf("%w; it was not changed (fix or remove it first)", err)
	}
	selector = strings.TrimSpace(selector)
	matches := func(c Credential) bool { return all || c.ShortID() == selector || c.ID == selector }
	// Passkeys are counted by their id bytes: every entry of a duplicated id is one passkey, and revoking it marks
	// them all.
	ids := map[string]bool{}
	for _, e := range t.CredentialEntries() {
		if e.Err == nil && matches(e.Credential) {
			id, _ := decodeB64(e.Credential.ID)
			ids[string(id)] = true
		}
	}
	n := len(ids)
	switch {
	case n == 0:
		return nil, ErrNoCredential
	case n > 1 && !all:
		return nil, fmt.Errorf("%q names more than one passkey; give the full credential id", selector)
	}
	revoked, err := revokeCredentialsLocked(dataDir, matches, t.SHA256, now)
	if err != nil {
		return nil, err
	}
	after, err := LoadTrust(dataDir)
	if err != nil {
		return nil, fmt.Errorf("the trust file cannot be read back after the revoke: %w", err)
	}
	for _, c := range revoked {
		id, _ := decodeB64(c.ID)
		if got, ok := after.findCredential(id); !ok || !got.Revoked() {
			return nil, fmt.Errorf("passkey %s is not marked revoked in the trust file after the write; run revoke again", c.ShortID())
		}
	}
	return revoked, nil
}

func setTrustKeys(raw map[string]json.RawMessage, version int, now time.Time, key string, value any) error {
	for k, v := range map[string]any{trustKeyVersion: version, trustKeyUpdatedAt: now.UTC().Format(time.RFC3339), key: value} {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		raw[k] = b
	}
	return nil
}

// RequestChallenge recomputes a request's challenge from the record's own inputs, with machineID, this machine's
// id from its own configuration: the command digest from the raw call (CommandDigest), never the digest or the
// challenge stored in the record or sent by a server. It is the Challenge function the hook uses, with the same
// inputs, so the two cannot differ.
func RequestChallenge(r Request, machineID string) ([32]byte, error) {
	nonce, err := hex.DecodeString(r.Nonce)
	if err != nil || len(nonce) != 16 {
		return [32]byte{}, errors.New("the record's nonce is not 16 bytes of hex")
	}
	exp, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if err != nil {
		return [32]byte{}, errors.New("the record's expiry is not an RFC 3339 time")
	}
	if len(r.Covers) == 0 {
		return [32]byte{}, errors.New("the record covers no finding")
	}
	if err := checkCovers(r.Covers); err != nil {
		return [32]byte{}, err
	}
	if strings.IndexByte(r.RequestID, 0) >= 0 || strings.IndexByte(machineID, 0) >= 0 {
		return [32]byte{}, ErrNULInInput
	}
	cmd := CommandInput{Tool: r.Tool, Command: r.Command, Paths: r.Paths, Cwd: r.Cwd, RepoRoot: r.RepoRoot, Harness: r.Harness, SessionID: r.SessionID}
	digest, err := CommandDigest(cmd)
	if err != nil {
		return [32]byte{}, err
	}
	return Challenge(ChallengeInput{RequestID: r.RequestID, MachineID: machineID, Covers: r.Covers, CommandDigest: digest, ExpiresAt: exp, Nonce: nonce}), nil
}

// ApprovalCheck is what CheckApproval needs: the machine's own record of the request, this machine's id from its
// own configuration, the trust file as LoadTrust read it now, the assertion exactly as the server returned it, and
// the local clock.
type ApprovalCheck struct {
	Record    Request
	MachineID string
	Trust     Trust
	Assertion cockpitapi.ApprovalAssertion
	Now       time.Time
	// signFloor, when set, replaces the pinned credential's counter for V9: a check again of an answer this
	// machine already took (after its counter was written back, or at the retry) holds the answer's counter
	// against the counter the trust file had when the answer was first checked.
	signFloor *uint32
}

// Verified is what a passed check saw, for the audit line and the counter update.
type Verified struct {
	Credential Credential
	Flags      AuthFlags
	SignCount  uint32
}

// CheckApproval checks a person's passkey answer to one request: V1's machine and time part, then V3 to V10. On a
// failure the error is a *CheckError naming the first check that failed. It reads and writes nothing: the caller
// passes the trust file it just read, so a credential revoked a moment ago fails V3. It does not look up the
// record, check its state or check V2; the daemon does (ADR-0008 Decision 5, slice S6).
func CheckApproval(in ApprovalCheck) (Verified, error) {
	v, fails := checkApproval(in)
	if len(fails) > 0 {
		return Verified{}, fails[0]
	}
	return v, nil
}

// checkApproval runs every check it can and returns each failure in check order (the tests assert that one broken
// part fails one check and nothing else).
func checkApproval(in ApprovalCheck) (Verified, []*CheckError) {
	var fails []*CheckError
	r := in.Record
	exp, expErr := time.Parse(time.RFC3339, r.ExpiresAt)
	switch {
	case !ValidRequestID(r.RequestID):
		fails = append(fails, fail(CheckV1, "the record has no valid request id"))
	case strings.TrimSpace(in.MachineID) == "" || r.MachineID != in.MachineID:
		fails = append(fails, fail(CheckV1, "the request is not this machine's"))
	case expErr != nil:
		fails = append(fails, fail(CheckV1, "the record's expiry cannot be read"))
	case !in.Now.Before(exp):
		fails = append(fails, fail(CheckV1, "the request expired by this machine's clock"))
	}
	challenge, chErr := RequestChallenge(r, in.MachineID)
	if chErr != nil && len(fails) == 0 {
		fails = append(fails, fail(CheckV1, chErr.Error()))
	}

	id, idOK := decodeB64(in.Assertion.CredentialID)
	var cred Credential
	matches := 0
	switch {
	case !idOK || len(id) == 0 || len(id) > cockpitapi.ApprovalMaxCredentialIDBytes:
		fails = append(fails, fail(CheckV3, fmt.Sprintf("the credential id is not base64url of 1 to %d bytes", cockpitapi.ApprovalMaxCredentialIDBytes)))
	case !in.Trust.Present:
		fails = append(fails, fail(CheckV3, "there is no trust file, so no passkey is pinned"))
	default:
		cred, matches = in.Trust.lookupCredential(id)
		switch {
		case matches == 0:
			fails = append(fails, fail(CheckV3, "the passkey is not pinned on this machine"))
		case cred.Revoked():
			fails = append(fails, fail(CheckV3, "the passkey was revoked on this machine"))
		case matches > 1:
			fails = append(fails, fail(CheckV3, "the passkey's id appears more than once in the trust file"))
		}
	}
	if matches != 1 || cred.Revoked() || chErr != nil {
		return Verified{}, fails
	}
	if in.signFloor != nil {
		cred.SignCount = *in.signFloor
	}
	w := wantFor(cred, challenge)
	seen, more := runAssertion(w, in.Assertion)
	fails = append(fails, more...)
	if len(fails) > 0 {
		return Verified{}, fails
	}
	return Verified{Credential: cred, Flags: seen.flags, SignCount: seen.signCount}, nil
}

// wantFor is what an assertion by the pinned credential c must show for challenge.
func wantFor(c Credential, challenge [32]byte) assertionWant {
	w := assertionWant{challenge: challenge, origin: c.Origin, rpID: c.RPID, alg: c.Alg, signCount: c.SignCount}
	be := c.Flags.BackupEligible
	w.backupEligible = &be
	spki, ok := decodeB64(c.PublicKeySPKI)
	if !ok {
		w.keyErr = "the pinned public key is not base64url"
		return w
	}
	key, err := parsePublicKey(spki, c.Alg)
	if err != nil {
		w.keyErr = err.Error()
		return w
	}
	w.key = key
	return w
}
