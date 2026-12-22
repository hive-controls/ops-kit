package approvals

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// The daemon's intake of the inbox (ADR-0008 Decision 3.2 and the flow's step 4). An inbox file is hostile input:
// any process of the user can write one. The daemon takes from it the request id and the nonce, and the raw call
// (the tool, the exact text, the paths, the folder, the repository, the harness and the session) as the thing
// to work out again; everything else it works out itself, and a file whose own copies disagree is dropped.

// Derived is what the machine works out again from an inbox file's raw call.
type Derived struct {
	// Findings are those of the policy floor run again on the call, with the repository's effective policy and no
	// overrides folder.
	Findings []policy.Finding
	// Dialect is the shell the hook's dialect table names for the harness and tool, and ShellMeasured whether
	// that row is measured.
	Dialect       policy.Dialect
	ShellMeasured bool
	// RepoRoot is the repository root found again from the call's folder.
	RepoRoot string
}

// DeriveFunc works out a call again. The daemon is given the hook's own code for it (hookrt.Rederive): the same
// policy loading, repository search, dialect table and policy.Decide, so the two cannot differ.
type DeriveFunc func(call CommandInput) (Derived, error)

// IntakeOptions is what one pass of the intake needs.
type IntakeOptions struct {
	DataDir   string
	MachineID string // this machine's id, from its own configuration
	Trust     Trust  // as LoadTrust read it for this pass, without error
	State     State  // the state this pass runs in: armed or live
	Derive    DeriveFunc
	Now       time.Time
}

// MaxInboxPerPass bounds how many inbox files one pass reads.
const MaxInboxPerPass = 16

// maxCreatedSkew is how far in the future an inbox file's creation time may be by the daemon's clock.
const maxCreatedSkew = 5 * time.Second

// IntakeResult says what one pass did: the ids it recorded and the ids it dropped, with why.
type IntakeResult struct {
	Recorded []string
	Dropped  map[string]string
}

// Intake reads at most MaxInboxPerPass inbox files and, for each, either records a pending request built by this
// machine or drops the file with an audit line. A file is removed from the inbox either way, once its outcome is
// written, so every step is safe to repeat: a record that already exists for the id only removes the file.
func Intake(o IntakeOptions) (IntakeResult, error) {
	res := IntakeResult{Dropped: map[string]string{}}
	entries, err := readFolder(o.DataDir, InboxDir(o.DataDir), inboxFolderName)
	if err != nil {
		return res, err
	}
	var ids []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !requestFileName(name) {
			continue
		}
		ids = append(ids, strings.TrimSuffix(name, ".json"))
		if len(ids) == MaxInboxPerPass {
			break
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		reason, err := intakeOne(o, id)
		if err != nil {
			return res, err
		}
		if reason != "" {
			res.Dropped[id] = reason
		} else {
			res.Recorded = append(res.Recorded, id)
		}
	}
	return res, nil
}

func removeInbox(dataDir, id string) error {
	_, err := removeName(dataDir, InboxDir(dataDir), inboxFolderName, id+".json", requestFileName)
	return err
}

// intakeOne handles one inbox file. It returns the reason the file was dropped, "" when it was recorded (or a
// record already held its id).
func intakeOne(o IntakeOptions, id string) (string, error) {
	now := o.Now
	stamp := now.UTC().Format(time.RFC3339)
	drop := func(reason string) (string, error) {
		_ = appendAudit(o.DataDir, AuditEvent{At: stamp, Event: "dropped", RequestID: id, Reason: reason, Source: "daemon"})
		return reason, removeInbox(o.DataDir, id)
	}
	if _, _, err := readRequestFile(o.DataDir, filepath.Join(RequestsDir(o.DataDir), id+".json"), false); err == nil {
		return "", removeInbox(o.DataDir, id) // already recorded (or refused at the terminal): the file is spent
	} else if !errors.Is(err, os.ErrNotExist) {
		return drop("the record of this id cannot be read")
	}
	in, _, err := readRequestFile(o.DataDir, filepath.Join(InboxDir(o.DataDir), id+".json"), true)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return drop("the inbox file is not a regular request file of at most the size cap")
	}
	req, reason := rederive(o, in)
	if reason != "" {
		return drop(reason)
	}
	_, terr := Transition(o.DataDir, id, "", StatePending, now, func(r *Request) error { *r = req; return nil })
	if errors.Is(terr, ErrMoved) {
		return "", removeInbox(o.DataDir, id)
	}
	if terr != nil {
		return "", terr
	}
	return "", removeInbox(o.DataDir, id)
}

// rederive builds the record of an inbox file from this machine's own reading: it returns the request, or the
// reason the file is dropped. Only the id, the nonce and the raw call come from the file, and the session mark
// (DaemonSession), which is kept as the hook said it and decides nothing; its times are bounded by
// this machine's clock and trust file; its own copies of the digests and the challenge must equal what this machine
// computes.
func rederive(o IntakeOptions, in Request) (Request, string) {
	now := o.Now
	if in.Version != RequestVersion {
		return Request{}, "the inbox file has another version"
	}
	nonce, err := hex.DecodeString(in.Nonce)
	if err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != in.Nonce {
		return Request{}, "the inbox file's nonce is not 16 bytes of lower-case hex"
	}
	created, cerr := time.Parse(time.RFC3339, in.CreatedAt)
	exp, eerr := time.Parse(time.RFC3339, in.ExpiresAt)
	switch {
	case cerr != nil || eerr != nil || !strings.HasSuffix(in.CreatedAt, "Z") || !strings.HasSuffix(in.ExpiresAt, "Z"):
		return Request{}, "the inbox file's times are not RFC 3339 UTC"
	case created.Truncate(time.Second) != created || exp.Truncate(time.Second) != exp:
		return Request{}, "the inbox file's times are not whole seconds"
	case exp.Sub(created) != o.Trust.RequestTTL || exp.Sub(created) > MaxRequestTTL:
		return Request{}, "the inbox file's lifetime is not the trust file's request lifetime"
	case created.After(now.Add(maxCreatedSkew)):
		return Request{}, "the inbox file was created in the future by this machine's clock"
	case !now.Before(exp):
		return Request{}, "the inbox file expired before the daemon read it"
	}
	if strings.TrimSpace(o.MachineID) == "" {
		return Request{}, "no machine id is configured"
	}
	if o.Derive == nil {
		return Request{}, "this daemon cannot work out a call again"
	}
	call := in.call()
	if err := checkNoNUL(call); err != nil {
		return Request{}, "a field of the inbox file holds a NUL byte"
	}
	if strings.TrimSpace(call.RepoRoot) == "" || !repoKnown(o.DataDir, call.RepoRoot) {
		return Request{}, "the repository is not one this machine knows (repos.json)"
	}
	d, err := o.Derive(call)
	if err != nil {
		return Request{}, "the call cannot be worked out again: " + oneLine(err.Error())
	}
	if NormalizePath(d.RepoRoot) != NormalizePath(call.RepoRoot) {
		return Request{}, "the call's folder is not in the repository the inbox file names"
	}
	input := Input{
		State: o.State, Trust: o.Trust, Findings: d.Findings, Dialect: d.Dialect, ShellMeasured: d.ShellMeasured,
		Tool: call.Tool, Command: call.Command, Paths: call.Paths, Cwd: call.Cwd, RepoRoot: call.RepoRoot,
		Harness: call.Harness, SessionID: call.SessionID, MachineID: o.MachineID, Now: now,
	}
	local, err := readLocalExcept(o.DataDir, CooldownDigest(call), now, in.RequestID)
	if err != nil {
		return Request{}, "the approval records cannot be read"
	}
	if reason, ok := Check(input, local); !ok {
		return Request{}, reason
	}
	if local.Pending != nil {
		return Request{}, "another request is already waiting; one request at a time"
	}
	covers := coversOf(d.Findings)
	digest, err := CommandDigest(call)
	if err != nil {
		return Request{}, "a field of the inbox file holds a NUL byte"
	}
	ch := Challenge(ChallengeInput{RequestID: in.RequestID, MachineID: o.MachineID, Covers: covers, CommandDigest: digest, ExpiresAt: exp, Nonce: nonce})
	out := Request{
		Version: RequestVersion, RequestID: in.RequestID, CreatedAt: in.CreatedAt, ExpiresAt: in.ExpiresAt,
		MachineID: o.MachineID, Harness: call.Harness, SessionID: call.SessionID, Tool: call.Tool, Dialect: dialectName(d.Dialect),
		Command: call.Command, Paths: append([]string{}, call.Paths...), Cwd: call.Cwd, RepoRoot: call.RepoRoot, Nonce: in.Nonce,
		Covers: covers, CommandDigest: digest, CooldownKey: CooldownDigest(call), Challenge: ChallengeText(ch), ApprovalCode: ApprovalCode(ch),
		DaemonSession: in.DaemonSession,
	}
	if in.CommandDigest != out.CommandDigest || in.Challenge != out.Challenge || in.ApprovalCode != out.ApprovalCode ||
		in.CooldownKey != out.CooldownKey || in.MachineID != out.MachineID || !sameCovers(in.Covers, out.Covers) || in.Dialect != out.Dialect {
		return Request{}, "the inbox file's digests or challenge are not the ones this machine computes"
	}
	body, err := BuildUpload(out, o.Trust)
	if err != nil {
		return Request{}, oneLine(err.Error())
	}
	out.Upload = body
	return out, ""
}

func coversOf(fs []policy.Finding) []Covered {
	out := make([]Covered, 0, len(fs))
	for _, f := range fs {
		out = append(out, Covered{RuleID: f.RuleID, ActionKey: f.ActionKey, ActionDigest: f.ActionDigest})
	}
	return out
}

// coverKeys is a list of covered findings as a sorted set of rule id and action digest.
func coverKeys(cs []Covered) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cs {
		k := c.RuleID + "\x00" + c.ActionDigest
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func sameCovers(a, b []Covered) bool {
	ka, kb := coverKeys(a), coverKeys(b)
	if len(ka) != len(kb) {
		return false
	}
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

// repoKnown reports whether root is a repository in this machine's repos.json, compared after the canonical
// form repos.json keeps (absolute, links resolved, cleaned; case-insensitive on Windows).
func repoKnown(dataDir, root string) bool {
	reg, err := repos.Load(dataDir)
	if err != nil {
		return false
	}
	want := canonicalRoot(root)
	if want == "" {
		return false
	}
	for _, e := range reg.Repos {
		got := canonicalRoot(e.Root)
		if got == want || runtime.GOOS == "windows" && strings.EqualFold(got, want) {
			return true
		}
	}
	return false
}

func canonicalRoot(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || !filepath.IsAbs(p) {
		return ""
	}
	abs := filepath.Clean(p)
	if resolved, err := paths.EvalExistingPrefix(abs); err == nil {
		abs = filepath.Clean(resolved)
	}
	return NormalizePath(abs)
}

// ruleWords says each phone rule in words, for the screen.
var ruleWords = map[string]string{
	"git-force-push":           "force push",
	"git-protected-push":       "push to a protected branch",
	"git-destructive-worktree": "throw away work in the working tree",
	"git-no-verify":            "skip the git hooks (--no-verify)",
	"destructive-fs":           "delete files",
	testRuleID:                 "a test of phone approval; nothing runs",
}

// RuleWords is a rule in words for the screen, or the rule id itself.
func RuleWords(rule string) string {
	if w, ok := ruleWords[rule]; ok {
		return w
	}
	return rule
}

// Hints are the 1.10 fields of an upload: the RP ID of the newest usable passkey and the ids of the usable
// passkeys pinned for that RP ID, newest first, at most cockpitapi.ApprovalMaxCredentialIDs. A usable passkey
// is one the trust file holds readable, not revoked and not duplicated. None means nothing is offered.
func Hints(t Trust) (rpID string, ids []string, err error) {
	usable := t.UsableCredentials()
	if len(usable) == 0 {
		return "", nil, errors.New("no phone is enrolled on this machine")
	}
	rpID = usable[0].RPID
	for _, c := range usable {
		if c.RPID == rpID && len(ids) < cockpitapi.ApprovalMaxCredentialIDs {
			ids = append(ids, c.ID)
		}
	}
	return rpID, ids, nil
}

// BuildUpload is the body of the upload of r, built once: the rules in words, the exact command, the
// repository's folder name and the folder within it (never an absolute path), the start of the session id, the
// approval code, the challenge, the machine's times and the 1.10 hints from the trust file. It is checked with the
// contract's own rules.
func BuildUpload(r Request, t Trust) (json.RawMessage, error) {
	rpID, ids, err := Hints(t)
	if err != nil {
		return nil, err
	}
	root, cwd := NormalizePath(r.RepoRoot), NormalizePath(r.Cwd)
	folder := ""
	switch {
	case cwd == root:
	case strings.HasPrefix(cwd, strings.TrimSuffix(root, "/")+"/"):
		folder = strings.TrimPrefix(cwd, strings.TrimSuffix(root, "/")+"/")
	default:
		return nil, errors.New("the call's folder is not inside its repository")
	}
	if len(r.SessionID) < cockpitapi.ApprovalSessionHintBytes {
		return nil, errors.New("the session id is shorter than the session hint")
	}
	rules := make([]cockpitapi.ApprovalRule, 0, len(r.Covers))
	seen := map[string]bool{}
	for _, c := range r.Covers {
		if seen[c.RuleID] {
			continue
		}
		seen[c.RuleID] = true
		rules = append(rules, cockpitapi.ApprovalRule{RuleID: c.RuleID, Words: RuleWords(c.RuleID)})
	}
	u := cockpitapi.ApprovalUpload{
		ApprovalCode: r.ApprovalCode, Challenge: r.Challenge, CommandDigest: r.CommandDigest, CommandText: r.Command,
		CreatedAt: r.CreatedAt, CredentialIDs: ids, ExpiresAt: r.ExpiresAt, Folder: folder, Harness: r.Harness,
		MachineID: r.MachineID, RepoName: path.Base(root), RequestID: r.RequestID, RPID: rpID, Rules: rules,
		SessionHint: r.SessionID[:cockpitapi.ApprovalSessionHintBytes],
	}
	if err := u.Validate(); err != nil {
		return nil, fmt.Errorf("the upload would break the contract (%v)", err)
	}
	return json.Marshal(u)
}

// UsableCredentials are the passkeys that count for phone approval: readable, not revoked, not duplicated and with
// a public key this opskit can check an answer against (its algorithm's key, as the check reads it), newest
// enrolment first. An entry whose key cannot be read could never pass the check, so it neither arms the machine
// nor is offered to a phone.
func (t Trust) UsableCredentials() []Credential {
	var out []Credential
	for _, e := range t.CredentialEntries() {
		if e.Err == nil && !e.Duplicate && !e.Credential.Revoked() && KeyReadable(e.Credential) {
			out = append(out, e.Credential)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EnrolledAt > out[j].EnrolledAt })
	return out
}

// KeyReadable reports whether c's public key is one the answer check reads for c's algorithm (parsePublicKey). An
// entry whose key is not approves nothing: it is not usable (UsableCredentials), and doctor and status say why.
func KeyReadable(c Credential) bool {
	spki, ok := decodeB64(c.PublicKeySPKI)
	if !ok {
		return false
	}
	_, err := parsePublicKey(spki, c.Alg)
	return err == nil
}
