package approvals

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// Layout of <data-dir>/approvals (a guard folder: internal/policy ApprovalsDirName).
const (
	InboxDirName    = "inbox"    // requests the hook wrote, for the daemon to read
	RequestsDirName = "requests" // the machine's own records of requests, with their state
	AuditFileName   = "audit.jsonl"
	RequestVersion  = 1
	auditTailBytes  = 256 << 10
)

// Dir is the approvals folder.
func Dir(dataDir string) string { return filepath.Join(dataDir, policy.ApprovalsDirName) }

// InboxDir is the folder the hook writes requests into.
func InboxDir(dataDir string) string { return filepath.Join(Dir(dataDir), InboxDirName) }

// RequestsDir is the folder of the machine's request records.
func RequestsDir(dataDir string) string { return filepath.Join(Dir(dataDir), RequestsDirName) }

// AuditPath is the append-only log.
func AuditPath(dataDir string) string { return filepath.Join(Dir(dataDir), AuditFileName) }

// Request states. A request in the inbox that no record names is StatePending.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateDenied   = "denied"
	StateApplied  = "applied"
	StateConsumed = "consumed"
	StateExpired  = "expired"
	StateRejected = "rejected"
)

// Request is one phone-approval request: the inbox file the hook writes, and the record of it. The daemon (a later
// slice) trusts only RequestID and Nonce from an inbox file and works out everything else again from the raw
// inputs; the other derived fields are here so that `opskit approvals list` and `show` can print them.
type Request struct {
	Version       int       `json:"version"`
	RequestID     string    `json:"request_id"`
	CreatedAt     string    `json:"created_at"`
	ExpiresAt     string    `json:"expires_at"`
	MachineID     string    `json:"machine_id"`
	Harness       string    `json:"harness"`
	SessionID     string    `json:"session_id"`
	Tool          string    `json:"tool"`
	Dialect       string    `json:"dialect"`
	Command       string    `json:"command"`
	Paths         []string  `json:"paths"`
	Cwd           string    `json:"cwd"`
	RepoRoot      string    `json:"repo_root"`
	Nonce         string    `json:"nonce"` // 16 bytes, hex
	Covers        []Covered `json:"covers"`
	CommandDigest string    `json:"command_digest"`
	CooldownKey   string    `json:"cooldown_key"`
	Challenge     string    `json:"challenge"` // base64url
	ApprovalCode  string    `json:"approval_code"`

	// Record fields: absent in an inbox file, and cleared when one is read from there (handOff), so only a record
	// in requests/ can carry them. Only Transition writes a record.
	State     string `json:"state,omitempty"`
	DecidedAt string `json:"decided_at,omitempty"`
	Source    string `json:"source,omitempty"` // who decided: "cli" for opskit approvals deny, "phone", "machine"
	// Check names the check that failed (V1 to V10) when the state is rejected.
	Check string `json:"check,omitempty"`
	// Reason says in words why the machine dropped or rejected the request; it never repeats a value.
	Reason string `json:"reason,omitempty"`
	// Test marks a request made by `opskit approvals test`: its answer is checked in full and mints no token.
	Test bool `json:"test,omitempty"`
	// Upload is the body of the upload, built once when the record was made and sent unchanged on every retry.
	Upload json.RawMessage `json:"upload,omitempty"`
	// UploadedAt is when the Cockpit first took the upload.
	UploadedAt string `json:"uploaded_at,omitempty"`
	// Assertion is the passkey's answer as this machine checked it (pending to approved), kept for the remote
	// token's check at the retry.
	Assertion *cockpitapi.ApprovalAssertion `json:"assertion,omitempty"`
	// Credential is the short id of the passkey that approved.
	Credential string `json:"credential,omitempty"`
	// PriorSignCount is the passkey's counter in the trust file when this machine first checked the answer, and
	// SignCount the counter the answer carried: a repeat of a step after a crash re-checks against the first.
	PriorSignCount *uint32 `json:"prior_sign_count,omitempty"`
	SignCount      uint32  `json:"sign_count,omitempty"`
	// TokenExpiresAt is the remote token's expiry, min(request expiry, approval + token lifetime).
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
	// Reported lists the statuses the Cockpit took, in order; one it refused is "refused:<state>", one for a
	// request it no longer holds "missing:<state>". NoReport is set for a request the machine dropped: the
	// Cockpit is told nothing about it.
	Reported []string `json:"reported,omitempty"`
	NoReport bool     `json:"no_report,omitempty"`
}

// handOff is r as the hook hands it off: the raw call, the times, the nonce and the hook's own copies of the
// digests, with every record field cleared. A file read from the inbox never carries a decision or a body.
func (r Request) handOff() Request {
	return Request{
		Version: r.Version, RequestID: r.RequestID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, MachineID: r.MachineID,
		Harness: r.Harness, SessionID: r.SessionID, Tool: r.Tool, Dialect: r.Dialect, Command: r.Command, Paths: r.Paths,
		Cwd: r.Cwd, RepoRoot: r.RepoRoot, Nonce: r.Nonce, Covers: r.Covers, CommandDigest: r.CommandDigest,
		CooldownKey: r.CooldownKey, Challenge: r.Challenge, ApprovalCode: r.ApprovalCode,
	}
}

// call is the exact call the request is for.
func (r Request) call() CommandInput {
	return CommandInput{Tool: r.Tool, Command: r.Command, Paths: r.Paths, Cwd: r.Cwd, RepoRoot: r.RepoRoot, Harness: r.Harness, SessionID: r.SessionID}
}

// Expiry is the request's expiry time (zero when it does not parse).
func (r Request) Expiry() time.Time {
	t, _ := time.Parse(time.RFC3339, r.ExpiresAt)
	return t
}

var requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidRequestID reports whether id has the shape of a request id: 32 lowercase hex characters.
func ValidRequestID(id string) bool { return requestIDPattern.MatchString(id) }

func randomHex(n int) (string, []byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(b), b, nil
}

// newRequest builds a request with a fresh id and nonce, and computes its digests and challenge.
func newRequest(in Input, covers []Covered, ttl time.Duration) (Request, error) {
	id, _, err := randomHex(16)
	if err != nil {
		return Request{}, err
	}
	nonceHex, nonce, err := randomHex(16)
	if err != nil {
		return Request{}, err
	}
	now := in.Now.UTC().Truncate(time.Second)
	exp := now.Add(ttl)
	cmd := in.commandInput()
	digest, err := CommandDigest(cmd)
	if err != nil {
		return Request{}, err
	}
	r := Request{
		Version: RequestVersion, RequestID: id, CreatedAt: now.Format(time.RFC3339), ExpiresAt: exp.Format(time.RFC3339),
		MachineID: in.MachineID, Harness: in.Harness, SessionID: in.SessionID, Tool: in.Tool, Dialect: dialectName(in.Dialect),
		Command: in.Command, Paths: append([]string{}, in.Paths...), Cwd: in.Cwd, RepoRoot: in.RepoRoot, Nonce: nonceHex,
		Covers: covers, CommandDigest: digest, CooldownKey: CooldownDigest(cmd),
	}
	ch := Challenge(ChallengeInput{RequestID: id, MachineID: in.MachineID, Covers: covers, CommandDigest: r.CommandDigest, ExpiresAt: exp, Nonce: nonce})
	r.Challenge, r.ApprovalCode = ChallengeText(ch), ApprovalCode(ch)
	return r, nil
}

func dialectName(d policy.Dialect) string {
	if d == policy.DialectBash {
		return "bash"
	}
	return string(d)
}

// ensureDir makes dir (0700) under the data directory and refuses a symbolic link anywhere on the way.
func ensureDir(dataDir, dir string) error {
	name := filepath.Base(dir)
	if rel, err := filepath.Rel(dataDir, dir); err == nil {
		name = filepath.ToSlash(rel)
	}
	if err := paths.RejectSymlinks(dataDir, dir); err != nil {
		return errLinkOnTheWay(name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%s: cannot be made (%v)", name, pathErrCause(err))
	}
	if err := paths.RejectSymlinks(dataDir, dir); err != nil {
		return errLinkOnTheWay(name)
	}
	return nil
}

// writeInbox writes r to the inbox: atomically, 0600, never over an existing file.
func writeInbox(dataDir string, r Request) error {
	dir := InboxDir(dataDir)
	if err := ensureDir(dataDir, dir); err != nil {
		return err
	}
	return writeJSONFile(dir, r.RequestID, r, "")
}

func writeJSONFile(dir, id string, v any, expectedSHA string) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteAtomic(filepath.Join(dir, id+".json"), append(b, '\n'), 0o600, atomicfile.WriteOptions{CheckCAS: true, ExpectedSHA256: expectedSHA})
}

// Record is a request as the machine knows it now.
type Record struct {
	Request
	InInbox bool // the inbox file is still there (not yet taken by the daemon)
	sha     string
}

// EffectiveState is the record's state at now: a pending request past its expiry is expired.
func (r Record) EffectiveState(now time.Time) string {
	st := r.State
	if st == "" {
		st = StatePending
	}
	if (st == StatePending || st == StateApproved || st == StateApplied) && !r.Expiry().IsZero() && !now.Before(r.Expiry()) {
		return StateExpired
	}
	if st == StateApplied {
		if t, err := time.Parse(time.RFC3339, r.TokenExpiresAt); err == nil && !now.Before(t) {
			return StateExpired
		}
	}
	return st
}

// readRequestFile reads one request file: a regular file of at most maxRequestFileBytes whose id matches its name.
// A file read from the inbox is the hook's hand-off and never carries a decision: its state, decision time and
// source are cleared, so only a record in requests/ can say a request was decided.
func readRequestFile(dataDir, path string, inbox bool) (Request, string, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return Request{}, "", os.ErrNotExist
	}
	if err := paths.RejectSymlinks(dataDir, path); err != nil {
		return Request{}, "", errLinkOnTheWay(filepath.Base(path))
	}
	data, sha, exists, err := readRegular(path, maxRequestFileBytes)
	if err != nil {
		return Request{}, "", err
	}
	if !exists {
		return Request{}, "", os.ErrNotExist
	}
	var r Request
	if err := json.Unmarshal(data, &r); err != nil {
		return Request{}, "", fmt.Errorf("%s: not a request: %w", filepath.Base(path), err)
	}
	if !ValidRequestID(r.RequestID) || filepath.Base(path) != r.RequestID+".json" {
		return Request{}, "", fmt.Errorf("%s: its request id does not match its name", filepath.Base(path))
	}
	if inbox {
		r = r.handOff()
	}
	return r, sha, nil
}

// ListRecords returns every request the machine has, newest first: each record in requests/, and each inbox file
// no record names.
func ListRecords(dataDir string) ([]Record, error) {
	byID := map[string]*Record{}
	for _, d := range []struct {
		dir   string
		inbox bool
	}{{RequestsDir(dataDir), false}, {InboxDir(dataDir), true}} {
		if _, err := os.Lstat(d.dir); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := paths.RejectSymlinks(dataDir, d.dir); err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(d.dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".json") || !ValidRequestID(strings.TrimSuffix(name, ".json")) {
				continue
			}
			r, sha, err := readRequestFile(dataDir, filepath.Join(d.dir, name), d.inbox)
			if err != nil {
				return nil, err
			}
			if cur, ok := byID[r.RequestID]; ok {
				cur.InInbox = cur.InInbox || d.inbox
				continue
			}
			byID[r.RequestID] = &Record{Request: r, InInbox: d.inbox, sha: sha}
		}
	}
	out := make([]Record, 0, len(byID))
	for _, r := range byID {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].RequestID < out[j].RequestID
	})
	return out, nil
}

// MaxRecordFiles bounds what one read of the records on the hook's path reads (ruling 9): with more files than
// this in requests/ and the inbox together, nothing is read and nothing is offered. The daemon prunes decided
// records and stale inbox files (Prune), so a machine in use stays far below it.
const MaxRecordFiles = 64

// ErrTooManyRecords is returned when the records are over MaxRecordFiles.
var ErrTooManyRecords = fmt.Errorf("more than %d approval files are waiting; nothing is offered until the daemon prunes them", MaxRecordFiles)

// countEntries counts the entries of dir, reading at most limit+1 of them.
func countEntries(dir string, limit int) (int, error) {
	f, err := os.Open(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	return len(names), nil
}

// listRecordsBounded is ListRecords for the hook's path: it refuses, before reading any file, a records folder and
// inbox that together hold more than MaxRecordFiles entries.
func listRecordsBounded(dataDir string) ([]Record, error) {
	total := 0
	for _, dir := range []string{RequestsDir(dataDir), InboxDir(dataDir)} {
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := paths.RejectSymlinks(dataDir, dir); err != nil {
			return nil, err
		}
		n, err := countEntries(dir, MaxRecordFiles-total)
		if err != nil {
			return nil, err
		}
		total += n
		if total > MaxRecordFiles {
			return nil, ErrTooManyRecords
		}
	}
	return ListRecords(dataDir)
}

// ListRequests returns the records in requests/ only (never the inbox), newest first: what the daemon's sweeps
// read, so a flooded inbox costs them nothing.
func ListRequests(dataDir string) ([]Record, error) {
	dir := RequestsDir(dataDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := paths.RejectSymlinks(dataDir, dir); err != nil {
		return nil, errLinkOnTheWay("approvals/" + RequestsDirName)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || !ValidRequestID(strings.TrimSuffix(name, ".json")) {
			continue
		}
		r, sha, err := readRequestFile(dataDir, filepath.Join(dir, name), false)
		if err != nil {
			return nil, err
		}
		out = append(out, Record{Request: r, sha: sha})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].RequestID < out[j].RequestID
	})
	return out, nil
}

// LoadRequest returns the record of id in requests/ only, never an inbox file: os.ErrNotExist when there is none.
func LoadRequest(dataDir, id string) (Record, error) {
	if !ValidRequestID(id) {
		return Record{}, fmt.Errorf("%q is not a request id", id)
	}
	r, sha, err := readRequestFile(dataDir, filepath.Join(RequestsDir(dataDir), id+".json"), false)
	if err != nil {
		return Record{}, err
	}
	return Record{Request: r, sha: sha}, nil
}

// ErrNoRequest is returned for a request id the machine has no request for.
var ErrNoRequest = errors.New("no such request on this machine")

// LoadRecord returns one request by id.
func LoadRecord(dataDir, id string) (Record, error) {
	if !ValidRequestID(id) {
		return Record{}, fmt.Errorf("%q is not a request id (32 lowercase hex characters)", id)
	}
	rec := Record{}
	found := false
	if r, sha, err := readRequestFile(dataDir, filepath.Join(RequestsDir(dataDir), id+".json"), false); err == nil {
		rec, found = Record{Request: r, sha: sha}, true
	} else if !errors.Is(err, os.ErrNotExist) {
		return Record{}, err
	}
	if r, _, err := readRequestFile(dataDir, filepath.Join(InboxDir(dataDir), id+".json"), true); err == nil {
		if !found {
			rec = Record{Request: r}
			found = true
		}
		rec.InInbox = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return Record{}, err
	}
	if !found {
		return Record{}, ErrNoRequest
	}
	return rec, nil
}

// DenyLocal refuses a request at this machine (`opskit approvals deny`): it records the request as denied, removes
// its inbox file so it is never sent, and starts the refusal cooldown for its command. It only reduces what can
// happen, so it needs no human gate. Only a request still waiting (in the inbox, or pending) can be refused: one
// already decided is left as it is; the returned bool says whether this call changed it.
func DenyLocal(dataDir, id string, now time.Time) (Record, bool, error) {
	rec, err := LoadRecord(dataDir, id)
	if err != nil {
		return Record{}, false, err
	}
	from := rec.State
	if from != "" && from != StatePending {
		return rec, false, nil
	}
	stamp := now.UTC().Format(time.RFC3339)
	inbox := rec.Request
	out, err := Transition(dataDir, id, from, StateDenied, now, func(r *Request) error {
		if from == "" {
			*r = inbox
		}
		r.DecidedAt, r.Source = stamp, "cli"
		return nil
	})
	if errors.Is(err, ErrMoved) {
		again, lerr := LoadRecord(dataDir, id)
		if lerr != nil {
			return Record{}, false, lerr
		}
		return again, false, nil
	}
	if err != nil {
		return Record{}, false, err
	}
	if rec.InInbox {
		if err := os.Remove(filepath.Join(InboxDir(dataDir), id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Record{}, false, err
		}
	}
	out.InInbox = false
	if err := appendAudit(dataDir, AuditEvent{At: stamp, Event: "denied", RequestID: id, CooldownKey: out.CooldownKey, Source: "cli"}); err != nil {
		return out, true, err
	}
	return out, true, nil
}

// AuditEvent is one line of audit.jsonl. Its events are those of ADR-0008 "The flow that will be built", step 10:
// requested, dropped, uploaded, approved-verified, token-written, consumed, expired, denied, rejected, enrolled,
// revoked, pinned; and ignored (a decided request from the Cockpit this machine does not act on) and disagreement
// (a status the Cockpit refused). No event holds a command text, a path, an assertion or a token.
type AuditEvent struct {
	At          string     `json:"at"`
	Event       string     `json:"event"`
	RequestID   string     `json:"request_id,omitempty"`
	Credential  string     `json:"credential,omitempty"` // a passkey's short id (Credential.ShortID)
	CooldownKey string     `json:"cooldown_key,omitempty"`
	Source      string     `json:"source,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Check       string     `json:"check,omitempty"`
	State       string     `json:"state,omitempty"`
	Flags       *AuthFlags `json:"flags,omitempty"`
	SignCount   *uint32    `json:"sign_count,omitempty"`
}

// Audit appends one event to audit.jsonl (0600, append only).
func Audit(dataDir string, ev AuditEvent) error { return appendAudit(dataDir, ev) }

func appendAudit(dataDir string, ev AuditEvent) error {
	dir := Dir(dataDir)
	if err := ensureDir(dataDir, dir); err != nil {
		return err
	}
	path := AuditPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, path); err != nil {
		return err
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(b, '\n'))
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// readAuditTail returns the events of the last auditTailBytes of the log (a line cut by that limit is skipped). A
// missing log is empty; a line that does not parse is an error, so a broken log offers nothing.
func readAuditTail(dataDir string) ([]AuditEvent, error) {
	path := AuditPath(dataDir)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := paths.RejectSymlinks(dataDir, path); err != nil {
		return nil, errLinkOnTheWay(AuditFileName)
	}
	f, exists, err := openRegular(path, -1)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	cut := false
	if info.Size() > auditTailBytes {
		if _, err := f.Seek(info.Size()-auditTailBytes, io.SeekStart); err != nil {
			return nil, err
		}
		cut = true
	}
	var out []AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), auditTailBytes+1)
	first := true
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if first && cut {
			first = false
			continue
		}
		first = false
		if len(line) == 0 {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("%s: a line does not parse", AuditFileName)
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}

// WaitOutcome is what `opskit approvals wait` reports.
type WaitOutcome struct {
	State string // approved, denied, expired, consumed, rejected, or pending when the wait timed out
	Line  string
}

// WaitOnce reads a request's state once and says whether waiting is over.
func WaitOnce(dataDir, id string, now time.Time) (WaitOutcome, bool, error) {
	rec, err := LoadRecord(dataDir, id)
	if err != nil {
		return WaitOutcome{}, true, err
	}
	switch st := rec.EffectiveState(now); st {
	case StateApproved, StateApplied:
		return WaitOutcome{State: st, Line: "approved: retry the identical command now"}, true, nil
	case StateDenied:
		who := "the owner"
		if rec.Source == "cli" {
			who = "a person at this machine"
		}
		return WaitOutcome{State: st, Line: fmt.Sprintf("refused by %s at %s; ask a person", who, rec.DecidedAt)}, true, nil
	case StateExpired:
		return WaitOutcome{State: st, Line: "expired: no answer came in time; the command was not allowed"}, true, nil
	case StateConsumed:
		return WaitOutcome{State: st, Line: "approved and already used"}, true, nil
	case StateRejected:
		return WaitOutcome{State: st, Line: "the machine rejected the answer it received; the command was not allowed"}, true, nil
	default:
		return WaitOutcome{State: StatePending, Line: "still waiting for an answer"}, false, nil
	}
}
