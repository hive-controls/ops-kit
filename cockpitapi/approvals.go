package cockpitapi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Phone approval (contract 1.9, with the upload's RPID and CredentialIDs from
// 1.10; capability CapabilityApprovals; the design is
// docs/adr/0008-remote-approval-queue.md).
//
// When the policy floor denies a command that a person may approve from a
// phone, the machine uploads a request. A signed-in person approves it with a
// passkey or refuses it. The server only carries the answer: it never checks a
// passkey signature. The machine checks the answer itself, against a challenge
// it computed and a key pinned at its own terminal, and reports what it did.
// The server's copy of a request is a display and an independent record; no
// machine trusts it.
//
// # Who may call what (the tiers)
//
// The bearer tiers are those of routes.go: read, machine and admin. This
// contract adds one tier that is not a bearer token:
//
//   - person: a signed-in browser session (the session cookie of
//     RouteSession) on a request that carries an Origin header equal to the
//     server's public origin. A request with an Authorization header is never
//     the person tier, whatever else it carries: no bearer token is a person,
//     the admin token included, because every bearer token on an agent's
//     machine can be read by its agents.
//
// The server's public origin is configured on the server (the scheme, the host
// and the port at which a browser reaches it), not taken from the request, and
// an Origin header matches it only when it is that same ASCII origin exactly
// (RFC 6454): the scheme, the host and the port, with no path. A session that
// has ended is 401 like no session; the page then signs in again and the
// person taps again. A page never replays a decision on its own.
//
// The person routes (approve, deny, enrolment complete) are person-only. A
// server checks their tier in this order and answers the first that fails:
//  1. An Authorization header with a token the server does not know is 401.
//     One with a known token (read, machine or admin) is 403.
//  2. No valid session cookie is 401.
//  3. A session cookie with no Origin header, or with an Origin that is not the
//     server's public origin, is 403.
//
// The machine routes (upload, status, enrolment create) take the machine tier,
// bound to its machine_id as every machine write is (doc.go, "Machine
// identity"). The upload also takes the admin tier, but only for a MachineID
// that holds no machine token at that moment; for a MachineID that holds one,
// the admin tier is 403 and nothing is stored. This is a binding check
// (RouteApprovals, step 3, which also says what "holds" means; ids are
// compared as doc.go's "Machine identity" says). The server records who
// uploaded in Approval.Uploader, from the credential alone, and the pending
// and hourly limits count each uploader apart (limits.go), so an admin upload
// never uses up a machine's own pending slots or hourly count, not even one
// made before the id got its token. A screen marks an admin upload plainly as
// not from an enrolled machine, and no machine ever acts on a request it did
// not upload itself, so an admin upload approves nothing. On
// status and enrolment create the admin tier is 403: on approvals the admin
// token reads, uploads for a machine id with no token, and does nothing more
// (ADR-0008, A11), because a status (denied, say) would let a bearer token
// decide. No credential or an unknown one is 401; the read tier and a session
// cookie without a bearer token are 403.
//
// The read routes (the two GETs of approvals and the GET of an enrolment) take
// the read tier or any tier above it (machine, admin), or a session cookie (no
// Origin needed on a GET). No credential or an unknown one is 401.
//
// A server checks every route in the order its route constant gives, and the
// first check that fails is the answer. Two servers that answer one request in
// a different order would be two contracts.
//
// # The states of a request
//
// A request is in one of the ApprovalState* states. These are the only moves,
// and who may cause each (ApprovalMoveAllowed is this table as a function):
//
//	from      to        by       how
//	pending   approved  person   RouteApprovals/{id}/approve with an assertion
//	pending   denied    person   RouteApprovals/{id}/deny
//	pending   denied    machine  status "denied" (opskit approvals deny at the terminal)
//	pending   expired   time     the server's clock is at or after ExpiresAt (or ReceivedAt + ApprovalMaxTTLSeconds)
//	pending   expired   machine  status "expired" (the machine's clock reached it first)
//	approved  applied   machine  status "applied": the machine checked the answer and wrote its token
//	approved  rejected  machine  status "rejected" with the check that failed (V1 to V10)
//	applied   consumed  machine  status "consumed": the agent's retry used the token
//	applied   expired   machine  status "expired": the token lapsed unused
//
// Nothing else moves. In particular:
//   - The first decision wins: once a request has left pending, approve and
//     deny are 409. Approve after deny is 409, and so is deny after approve.
//     A server checks the state and makes the move as one step, so two
//     decisions that arrive together cannot both succeed.
//   - A request never returns to pending.
//   - denied, consumed, expired and rejected are final.
//   - Time moves only a pending request. A pending request reads expired once
//     the server's clock is at or after its ExpiresAt, or at or after its
//     ReceivedAt plus ApprovalMaxTTLSeconds, whichever comes first; its
//     DecidedAt is then the earlier of those two times. So a pending slot is
//     held for at most ApprovalMaxTTLSeconds of the server's clock, whatever
//     the machine's clock said. A server needs no timer: every read and every
//     check that depends on the state applies this rule.
//   - An approved or applied request stays so until its machine reports, and
//     a machine that never reports (one that was retired, say) leaves it so for
//     good. A screen shows such a request with the machine's last-seen time.
//   - The server's clock and the machine's can differ. The machine judges its
//     own expiry (check V1) whatever the server reported, so a skew makes the
//     server either refuse an approval a little early or carry one the
//     machine then rejects; it never approves anything.
//
// # What the machine and the screen do with the record
//
//   - A machine finds a request by its RequestID alone, in its own records. It
//     accepts an assertion only when the challenge in the assertion's
//     ClientDataJSON is that request's own Challenge, and it ignores a request
//     it has no record of. A server refuses a Challenge that another request
//     already holds (RouteApprovals), so one challenge is never on two cards.
//   - A denied request whose MachineStatus ends in "denied" was refused at the
//     machine (opskit approvals deny), not by a person; its Reason is absent.
//     A screen says which of the two it was.
//   - A 409 on a status means the server's record differs from the machine's.
//     The machine's own record stands: it does not retry that status, writes
//     the disagreement to its audit log, and opskit doctor reports it.
//   - Approve is not repeatable: a page whose reply was lost and that sends
//     approve again gets 409. On 409 the page reads the request and compares
//     the stored assertion with its own.
//   - A person reaches an open enrolment by its id: the terminal that made it
//     prints a link to it. There is no list of enrolments and no wake event for
//     one.
//
// # Bodies and times
//
// As everywhere in this contract (doc.go), unknown JSON keys in a request body
// are ignored. A server does not store them and does not return them, and the
// equality of a retry (an upload or an intent whose id the server holds)
// compares the fields of the type, not the bytes. An absent or null array is
// stored and returned as an empty one: EnrolmentCompletion.Transports comes
// back as []. "Exactly as sent" in this file means every field of the type,
// byte for byte.
//
// The times a body carries are RFC 3339 in UTC ending in "Z" (whole seconds or
// fractional, as the machine writes them), and a server returns them as sent.
// The times a server sets (ReceivedAt, DecidedAt, CompletedAt, a status's own
// At aside) are RFC 3339 in UTC, with or without fractional seconds; a client
// parses either.
//
// A server keeps every request and every enrolment for at least 7 days after
// its ReceivedAt. After that it may delete one, and a read of it is then 404.
// No machine depends on the server's copy: each keeps its own record.
//
// # Limits
//
// The server enforces ApprovalMaxPendingPerMachine and ApprovalMaxPerHour on
// uploads, and EnrolmentMaxOpenPerMachine and EnrolmentMaxPerHour on enrolment
// intents (see the route constants for which counts and in what order). These
// are the server's mirror of the machine's own limits. The machine keeps at
// most one request pending at a time; that number is the machine's policy and
// not part of this contract, and a server never relies on it.
//
// # What the conformance suite cannot check
//
// It cannot make a real passkey signature, and it does not need one: the
// server only carries the assertion, so the suite sends well-formed but
// meaningless base64url bytes and checks that they come back byte for byte.

// The states of a request (Approval.State).
const (
	// ApprovalStatePending: uploaded, waiting for a person.
	ApprovalStatePending = "pending"
	// ApprovalStateApproved: a person sent a passkey assertion. The server has
	// not checked it and cannot; only the machine can.
	ApprovalStateApproved = "approved"
	// ApprovalStateDenied: a person refused it, or the machine reported a
	// refusal made at its own terminal.
	ApprovalStateDenied = "denied"
	// ApprovalStateApplied: the machine checked the assertion and wrote a
	// single-use token for the one command.
	ApprovalStateApplied = "applied"
	// ApprovalStateConsumed: the token was used by the agent's retry.
	ApprovalStateConsumed = "consumed"
	// ApprovalStateExpired: the request ran out of time while pending, or the
	// token lapsed unused.
	ApprovalStateExpired = "expired"
	// ApprovalStateRejected: the machine refused the assertion
	// (ApprovalStatus.Check names the check).
	ApprovalStateRejected = "rejected"
)

// Who causes a move of a request (ApprovalMoveAllowed).
const (
	ApprovalByPerson  = "person"
	ApprovalByMachine = "machine"
	ApprovalByTime    = "time"
)

// approvalMoves is the table of the package comment above.
var approvalMoves = map[[3]string]bool{
	{ApprovalStatePending, ApprovalStateApproved, ApprovalByPerson}:   true,
	{ApprovalStatePending, ApprovalStateDenied, ApprovalByPerson}:     true,
	{ApprovalStatePending, ApprovalStateDenied, ApprovalByMachine}:    true,
	{ApprovalStatePending, ApprovalStateExpired, ApprovalByTime}:      true,
	{ApprovalStatePending, ApprovalStateExpired, ApprovalByMachine}:   true,
	{ApprovalStateApproved, ApprovalStateApplied, ApprovalByMachine}:  true,
	{ApprovalStateApproved, ApprovalStateRejected, ApprovalByMachine}: true,
	{ApprovalStateApplied, ApprovalStateConsumed, ApprovalByMachine}:  true,
	{ApprovalStateApplied, ApprovalStateExpired, ApprovalByMachine}:   true,
}

// ApprovalMoveAllowed says whether a request in state from may move to state
// to, caused by by (ApprovalByPerson, ApprovalByMachine or ApprovalByTime). It
// is the table of moves above; anything not in it is refused, a move to the
// same state included.
func ApprovalMoveAllowed(from, to, by string) bool {
	return approvalMoves[[3]string{from, to, by}]
}

// The values of QueryState on GET RouteApprovals.
const (
	// ApprovalListPending lists the requests in state pending (one that reads
	// expired by the server's clock, the time rule above, is not pending).
	ApprovalListPending = "pending"
	// ApprovalListDecided lists the requests in every other state.
	ApprovalListDecided = "decided"
	// ApprovalListAll lists every request. It is the default when QueryState is
	// absent.
	ApprovalListAll = "all"
)

// The public-key algorithms an enrolment may name (COSE algorithm numbers,
// EnrolmentCompletion.PublicKeyAlg).
const (
	ApprovalAlgES256 = -7
	ApprovalAlgEdDSA = -8
	ApprovalAlgRS256 = -257
)

// The states of an enrolment (Enrolment.State).
const (
	// EnrolmentOpen: created by the machine, waiting for a person.
	EnrolmentOpen = "open"
	// EnrolmentCompleted: a person sent the registration and its proof.
	EnrolmentCompleted = "completed"
	// EnrolmentExpired: while it was open, the server's clock came to be at or
	// after its ExpiresAt, or at or after its ReceivedAt plus
	// EnrolmentMaxTTLSeconds. As for a request, no timer is needed: a read
	// reports it.
	EnrolmentExpired = "expired"
)

// ApprovalRule is one rule of the policy floor that the command broke and that
// the approval would cover. RuleID is the rule's id (for example
// "git-force-push"); Words says it in words for the screen ("force push"). Both
// are plain text (PlainASCII): RuleID at most ApprovalMaxRuleIDBytes, Words at
// most ApprovalMaxRuleWordsBytes.
type ApprovalRule struct {
	RuleID string `json:"rule_id"`
	Words  string `json:"words"`
}

// ApprovalUpload is the body of POST RouteApprovals: one request, as the
// machine computed it. Every field is required and is stored as sent; the
// server changes nothing of it, then or later. The rules of each field (a
// server answers 400 for any that fails, Validate):
//   - RequestID: 32 lowercase hexadecimal characters (16 bytes).
//   - MachineID: the machine identity rule of doc.go; the machine tier's own
//     machine_id (see RouteApprovals).
//   - Rules: 1 to ApprovalMaxRules entries (ApprovalRule).
//   - CommandText: the exact command, which ApprovalCommandTextOK accepts:
//     printable ASCII only, 1 to ApprovalMaxCommandBytes bytes.
//   - CommandDigest: 64 lowercase hexadecimal characters (the machine's
//     SHA-256 of the command and its context; the server does not recompute it).
//   - RepoName: the repository's folder name, never a path: plain text of 1 to
//     ApprovalMaxRepoNameBytes bytes, with no "/", "\" or ":", and not "." or
//     "..".
//   - Folder: the working folder relative to the repository, never absolute:
//     empty for the repository's own folder, otherwise plain text of at most
//     ApprovalMaxFolderBytes bytes, segments joined by "/", with no "\" or ":",
//     no leading or trailing "/" and no empty, "." or ".." segment.
//   - Harness: the harness that ran the command (for example "claude"): plain
//     text of 1 to ApprovalMaxHarnessBytes bytes. The server keeps no list of
//     harness names.
//   - SessionHint: exactly ApprovalSessionHintBytes characters of plain text,
//     the start of the harness session id, for the screen.
//   - ApprovalCode: 8 lowercase hexadecimal characters, which the machine also
//     shows its agent.
//   - Challenge: base64url (RFC 4648 section 5, no padding, zero padding bits)
//     of exactly ApprovalChallengeBytes bytes, the value the passkey signs.
//   - CreatedAt and ExpiresAt: RFC 3339 times in UTC (ending in "Z"), by the
//     machine's clock. ExpiresAt is after CreatedAt and at most
//     ApprovalMaxTTLSeconds after it (Validate checks this). The server also
//     holds ExpiresAt against its own clock on arrival: an ExpiresAt more than
//     ApprovalMaxTTLSeconds after the server's clock is 400 (RouteApprovals), and
//     an upload whose ExpiresAt is already at or before the server's clock is
//     stored, and reads as expired.
//   - RPID (contract 1.10): the relying party id the machine pinned, by the
//     rule of EnrolmentIntent.RPID: 1 to ApprovalMaxRPIDBytes bytes of
//     lowercase a-z, 0-9, "." and "-".
//   - CredentialIDs (contract 1.10): 1 to ApprovalMaxCredentialIDs entries,
//     each base64url (RFC 4648 section 5, no padding, zero padding bits) of 1
//     to ApprovalMaxCredentialIDBytes bytes, no two equal. Because the
//     encoding has no padding and zero padding bits, each byte string has one
//     spelling, so two entries are equal when their strings are.
//
// RPID and CredentialIDs are hints for the browser's passkey prompt and nothing
// more. The page passes them to navigator.credentials.get (rpId and
// allowCredentials) with the request's Challenge, so the browser offers only
// a passkey this machine holds. The machine fills them from its trust file: the
// pinned RP ID, and the credential ids of its credentials that it can read and
// that are not revoked. It builds the body once and sends that same body on
// every retry of the request, so a retry stays equal (RouteApprovals, step 5a).
// The server stores them as sent and returns them on every read, and checks
// nothing else about them: it does not compare them with any enrolment, and an
// approval whose assertion names a credential that is not in the list is still
// stored. No one trusts them back: the machine alone decides, with its own
// trust file (checks V1 to V10). They are no part of the Challenge and of no
// digest the machine computes.
//
// Plain text means PlainASCII: printable ASCII (0x20 to 0x7E) only, so no
// control, format, bidirectional or look-alike character reaches the screen.
// Fields are declared in sorted JSON-key order, as every request body here.
type ApprovalUpload struct {
	ApprovalCode  string         `json:"approval_code"`
	Challenge     string         `json:"challenge"`
	CommandDigest string         `json:"command_digest"`
	CommandText   string         `json:"command_text"`
	CreatedAt     string         `json:"created_at"`
	CredentialIDs []string       `json:"credential_ids"`
	ExpiresAt     string         `json:"expires_at"`
	Folder        string         `json:"folder"`
	Harness       string         `json:"harness"`
	MachineID     string         `json:"machine_id"`
	RepoName      string         `json:"repo_name"`
	RequestID     string         `json:"request_id"`
	RPID          string         `json:"rp_id"`
	Rules         []ApprovalRule `json:"rules"`
	SessionHint   string         `json:"session_hint"`
}

// Approval is a stored request: the upload as it was sent, and what happened to
// it. The server answers it to the upload, to the GETs, to approve and to deny.
//   - State: one of the ApprovalState* values, as a read of now reports it
//     (a pending request reads expired by the time rule of the package
//     comment).
//   - DecidedAt: the server's time at which the request left pending (for an
//     expiry by time, the earlier of ExpiresAt and ReceivedAt plus
//     ApprovalMaxTTLSeconds); empty while it is pending.
//   - Reason: the refusal's text when a person denied it with one
//     (ApprovalDenyRequest); otherwise absent.
//   - Assertion: what the person's passkey answered, exactly as sent, once a
//     person approved; otherwise absent.
//   - MachineStatus: every status the machine reported that moved the request,
//     in the order the server received them; an empty list while there is none.
//   - ReceivedAt: the server's own time of the first upload, RFC 3339 UTC.
//   - Uploader: ApprovalUploaderMachine when the first upload came with the
//     machine tier, ApprovalUploaderAdmin when it came with the admin tier.
//     The server sets it from the credential. An "uploader" key in the upload
//     body is ignored, never trusted, and is no part of a retry's equality; a
//     retry does not change it. A screen shows an admin upload plainly as not
//     from an enrolled machine.
type Approval struct {
	ApprovalUpload
	State         string             `json:"state"`
	DecidedAt     string             `json:"decided_at,omitempty"`
	Reason        string             `json:"reason,omitempty"`
	Assertion     *ApprovalAssertion `json:"assertion,omitempty"`
	MachineStatus []ApprovalStatus   `json:"machine_status"`
	ReceivedAt    string             `json:"received_at"`
	Uploader      string             `json:"uploader"`
}

// The values of Approval.Uploader.
const (
	// ApprovalUploaderMachine: the machine's own token uploaded the request.
	ApprovalUploaderMachine = "machine"
	// ApprovalUploaderAdmin: the admin token uploaded the request, for a
	// machine id that held no machine token. No machine acts on it.
	ApprovalUploaderAdmin = "admin"
)

// ApprovalListResponse is the reply of GET RouteApprovals: the requests that
// match, newest first by the server's receive order (ReceivedAt, then arrival),
// at most the limit asked for. The list has no cursor: it is the newest ones
// only. Approvals is an array, empty when nothing matches.
type ApprovalListResponse struct {
	Approvals []Approval `json:"approvals"`
}

// ApprovalAssertion is the passkey's answer, the body of POST
// RouteApprovals/{id}/approve and the proof in EnrolmentCompletion. Every field
// is base64url (RFC 4648 section 5, no padding, zero padding bits) and is
// stored and returned exactly as sent, byte for byte; the server decodes them
// only to count their bytes. The limits count decoded bytes:
//   - CredentialID: 1 to ApprovalMaxCredentialIDBytes.
//   - AuthenticatorData: 1 to ApprovalMaxAuthenticatorDataBytes.
//   - ClientDataJSON: 1 to ApprovalMaxClientDataBytes.
//   - Signature: 1 to ApprovalMaxSignatureBytes.
//   - UserHandle: 0 to ApprovalMaxUserHandleBytes; omitted when the passkey
//     gave none.
//
// The server checks nothing else of it: not the signature, not that the
// credential belongs to the machine, not the challenge in ClientDataJSON.
type ApprovalAssertion struct {
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	CredentialID      string `json:"credential_id"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}

// ApprovalDenyRequest is the body of POST RouteApprovals/{id}/deny: a JSON
// object, "{}" when the person gives no reason. Reason is any valid UTF-8 of at
// most ApprovalMaxReasonBytes bytes; the server stores it as Approval.Reason.
type ApprovalDenyRequest struct {
	Reason string `json:"reason,omitempty"`
}

// ApprovalStatus is the body of POST RouteApprovals/{id}/status, and one entry
// of Approval.MachineStatus. State is the state the machine moved the request
// to: one of ApprovalStateApplied, ApprovalStateConsumed, ApprovalStateExpired,
// ApprovalStateRejected and ApprovalStateDenied (any other value is 400).
// Check is the check that failed, "V1" to "V10", required when State is
// rejected and empty otherwise. At is the machine's time of the move, RFC 3339
// UTC; the server stores it and orders nothing by it.
type ApprovalStatus struct {
	At    string `json:"at"`
	Check string `json:"check,omitempty"`
	State string `json:"state"`
}

// EnrolmentIntent is the body of POST RouteApprovalEnrolments: the machine asks
// to register a person's passkey. Every field is required and stored as sent:
//   - EnrolmentID: 32 lowercase hexadecimal characters.
//   - MachineID: the machine identity rule of doc.go, and the machine tier's
//     own machine_id (the admin tier is 403 on enrolment create).
//   - Label: the machine's name for the screen, plain text (PlainASCII) of 1
//     to ApprovalMaxLabelBytes bytes.
//   - RPID: the relying party id the passkey will be bound to, a DNS name: 1 to
//     ApprovalMaxRPIDBytes bytes of lowercase a-z, 0-9, "." and "-".
//   - RegChallenge and PopChallenge: base64url of exactly
//     ApprovalChallengeBytes bytes each, for the registration and for its
//     proof of possession.
//   - CreatedAt and ExpiresAt: RFC 3339 UTC by the machine's clock; ExpiresAt
//     is after CreatedAt and at most EnrolmentMaxTTLSeconds after it.
type EnrolmentIntent struct {
	CreatedAt    string `json:"created_at"`
	EnrolmentID  string `json:"enrolment_id"`
	ExpiresAt    string `json:"expires_at"`
	Label        string `json:"label"`
	MachineID    string `json:"machine_id"`
	PopChallenge string `json:"pop_challenge"`
	RegChallenge string `json:"reg_challenge"`
	RPID         string `json:"rp_id"`
}

// EnrolmentCompletion is the body of POST RouteApprovalEnrolments/{id}/complete:
// the new passkey and a first assertion made with it (Proof), which the machine
// checks against PopChallenge. The base64url fields follow the rules of
// ApprovalAssertion and their limits count decoded bytes:
//   - CredentialID: 1 to ApprovalMaxCredentialIDBytes.
//   - ClientDataJSON: 1 to ApprovalMaxClientDataBytes (the registration's).
//   - PublicKeySPKI: 1 to ApprovalMaxPublicKeyBytes (SubjectPublicKeyInfo DER).
//   - PublicKeyAlg: ApprovalAlgES256, ApprovalAlgEdDSA or ApprovalAlgRS256.
//   - Transports: 0 to ApprovalMaxTransports entries, each plain text of 1 to
//     ApprovalMaxTransportBytes bytes (for example "internal", "hybrid"); the
//     server keeps no list of them. Absent or null is stored and returned as
//     an empty list.
//   - Proof: required, an ApprovalAssertion.
//
// Everything is stored and returned exactly as sent. The server checks no
// relation between the fields: the machine does.
type EnrolmentCompletion struct {
	ClientDataJSON string            `json:"client_data_json"`
	CredentialID   string            `json:"credential_id"`
	Proof          ApprovalAssertion `json:"proof"`
	PublicKeyAlg   int               `json:"public_key_alg"`
	PublicKeySPKI  string            `json:"public_key_spki"`
	Transports     []string          `json:"transports"`
}

// Enrolment is a stored enrolment: the intent as it was sent, its state
// (Enrolment*, as a read of now reports it), the server's receive time, and,
// once a person completed it, the server's time of that and the completion
// exactly as sent.
type Enrolment struct {
	EnrolmentIntent
	State       string               `json:"state"`
	ReceivedAt  string               `json:"received_at"`
	CompletedAt string               `json:"completed_at,omitempty"`
	Completion  *EnrolmentCompletion `json:"completion,omitempty"`
}

// PlainASCII says whether s is 1 to maxBytes bytes of printable ASCII (0x20
// to 0x7E): no tab, no line break, no control, format, bidirectional or
// look-alike character, nothing outside ASCII.
func PlainASCII(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ApprovalCommandTextOK says whether a command text may be uploaded:
// printable ASCII only and 1 to ApprovalMaxCommandBytes bytes. A server
// refuses anything else with 400; a machine never asks for a phone approval of
// a command this refuses. It is the one rule both use.
func ApprovalCommandTextOK(text string) bool {
	return PlainASCII(text, ApprovalMaxCommandBytes)
}

// Validate applies the shape and limit rules of ApprovalUpload. It returns nil
// when every field passes, and otherwise an error that names the first field
// that fails (a server answers 400 with it). The machine identity rule of
// MachineID is not checked here: a server applies it as for every write
// (doc.go).
func (u ApprovalUpload) Validate() error {
	switch {
	case !lowerHex(u.RequestID, 32):
		return fieldErr("request_id", "32 lowercase hexadecimal characters")
	case u.MachineID == "":
		return fieldErr("machine_id", "required")
	case len(u.Rules) == 0 || len(u.Rules) > ApprovalMaxRules:
		return fieldErr("rules", fmt.Sprintf("1 to %d rules", ApprovalMaxRules))
	}
	for _, r := range u.Rules {
		if !PlainASCII(r.RuleID, ApprovalMaxRuleIDBytes) {
			return fieldErr("rules.rule_id", fmt.Sprintf("plain text of 1 to %d bytes", ApprovalMaxRuleIDBytes))
		}
		if !PlainASCII(r.Words, ApprovalMaxRuleWordsBytes) {
			return fieldErr("rules.words", fmt.Sprintf("plain text of 1 to %d bytes", ApprovalMaxRuleWordsBytes))
		}
	}
	switch {
	case !ApprovalCommandTextOK(u.CommandText):
		return fieldErr("command_text", fmt.Sprintf("printable ASCII of 1 to %d bytes", ApprovalMaxCommandBytes))
	case !lowerHex(u.CommandDigest, 64):
		return fieldErr("command_digest", "64 lowercase hexadecimal characters")
	case !repoNameOK(u.RepoName):
		return fieldErr("repo_name", fmt.Sprintf("a folder name of 1 to %d bytes of plain text, never a path", ApprovalMaxRepoNameBytes))
	case !folderOK(u.Folder):
		return fieldErr("folder", fmt.Sprintf("a relative folder of at most %d bytes of plain text", ApprovalMaxFolderBytes))
	case !PlainASCII(u.Harness, ApprovalMaxHarnessBytes):
		return fieldErr("harness", fmt.Sprintf("plain text of 1 to %d bytes", ApprovalMaxHarnessBytes))
	case len(u.SessionHint) != ApprovalSessionHintBytes || !PlainASCII(u.SessionHint, ApprovalSessionHintBytes):
		return fieldErr("session_hint", fmt.Sprintf("exactly %d characters of plain text", ApprovalSessionHintBytes))
	case !lowerHex(u.ApprovalCode, 8):
		return fieldErr("approval_code", "8 lowercase hexadecimal characters")
	case !base64URLExactly(u.Challenge, ApprovalChallengeBytes):
		return fieldErr("challenge", fmt.Sprintf("base64url of exactly %d bytes", ApprovalChallengeBytes))
	case !rpIDOK(u.RPID):
		return rpIDErr()
	}
	if err := credentialIDsOK(u.CredentialIDs); err != nil {
		return err
	}
	return lifetime(u.CreatedAt, u.ExpiresAt, ApprovalMaxTTLSeconds)
}

// credentialIDsOK is the rule of ApprovalUpload.CredentialIDs.
func credentialIDsOK(ids []string) error {
	if len(ids) == 0 || len(ids) > ApprovalMaxCredentialIDs {
		return fieldErr("credential_ids", fmt.Sprintf("1 to %d entries", ApprovalMaxCredentialIDs))
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if n, ok := base64URLLen(id); !ok || n < 1 || n > ApprovalMaxCredentialIDBytes {
			return fieldErr("credential_ids", fmt.Sprintf("base64url of 1 to %d bytes each", ApprovalMaxCredentialIDBytes))
		}
		if seen[id] {
			return fieldErr("credential_ids", "no two entries equal")
		}
		seen[id] = true
	}
	return nil
}

// Validate applies the shape and limit rules of ApprovalAssertion.
func (a ApprovalAssertion) Validate() error {
	for _, f := range []struct {
		name, value string
		min, max    int
	}{
		{"credential_id", a.CredentialID, 1, ApprovalMaxCredentialIDBytes},
		{"authenticator_data", a.AuthenticatorData, 1, ApprovalMaxAuthenticatorDataBytes},
		{"client_data_json", a.ClientDataJSON, 1, ApprovalMaxClientDataBytes},
		{"signature", a.Signature, 1, ApprovalMaxSignatureBytes},
		{"user_handle", a.UserHandle, 0, ApprovalMaxUserHandleBytes},
	} {
		if n, ok := base64URLLen(f.value); !ok || n < f.min || n > f.max {
			return fieldErr(f.name, fmt.Sprintf("base64url of %d to %d bytes", f.min, f.max))
		}
	}
	return nil
}

// Validate applies the rule of ApprovalDenyRequest.
func (d ApprovalDenyRequest) Validate() error {
	if len(d.Reason) > ApprovalMaxReasonBytes || !utf8.ValidString(d.Reason) {
		return fieldErr("reason", fmt.Sprintf("valid UTF-8 of at most %d bytes", ApprovalMaxReasonBytes))
	}
	return nil
}

// Validate applies the shape rules of ApprovalStatus (not whether the move is
// allowed: that is ApprovalMoveAllowed, a state check).
func (s ApprovalStatus) Validate() error {
	switch s.State {
	case ApprovalStateApplied, ApprovalStateConsumed, ApprovalStateExpired, ApprovalStateDenied:
		if s.Check != "" {
			return fieldErr("check", "only with state rejected")
		}
	case ApprovalStateRejected:
		if !checkNameOK(s.Check) {
			return fieldErr("check", "V1 to V10")
		}
	default:
		return fieldErr("state", "applied, consumed, expired, rejected or denied")
	}
	if _, err := utcTime(s.At); err != nil {
		return fieldErr("at", "an RFC 3339 time in UTC")
	}
	return nil
}

// Validate applies the shape and limit rules of EnrolmentIntent (not the machine
// identity rule of MachineID, as for ApprovalUpload.Validate).
func (e EnrolmentIntent) Validate() error {
	switch {
	case !lowerHex(e.EnrolmentID, 32):
		return fieldErr("enrolment_id", "32 lowercase hexadecimal characters")
	case e.MachineID == "":
		return fieldErr("machine_id", "required")
	case !PlainASCII(e.Label, ApprovalMaxLabelBytes):
		return fieldErr("label", fmt.Sprintf("plain text of 1 to %d bytes", ApprovalMaxLabelBytes))
	case !rpIDOK(e.RPID):
		return rpIDErr()
	case !base64URLExactly(e.RegChallenge, ApprovalChallengeBytes):
		return fieldErr("reg_challenge", fmt.Sprintf("base64url of exactly %d bytes", ApprovalChallengeBytes))
	case !base64URLExactly(e.PopChallenge, ApprovalChallengeBytes):
		return fieldErr("pop_challenge", fmt.Sprintf("base64url of exactly %d bytes", ApprovalChallengeBytes))
	}
	return lifetime(e.CreatedAt, e.ExpiresAt, EnrolmentMaxTTLSeconds)
}

// Validate applies the shape and limit rules of EnrolmentCompletion.
func (c EnrolmentCompletion) Validate() error {
	for _, f := range []struct {
		name, value string
		max         int
	}{
		{"credential_id", c.CredentialID, ApprovalMaxCredentialIDBytes},
		{"client_data_json", c.ClientDataJSON, ApprovalMaxClientDataBytes},
		{"public_key_spki", c.PublicKeySPKI, ApprovalMaxPublicKeyBytes},
	} {
		if n, ok := base64URLLen(f.value); !ok || n < 1 || n > f.max {
			return fieldErr(f.name, fmt.Sprintf("base64url of 1 to %d bytes", f.max))
		}
	}
	switch c.PublicKeyAlg {
	case ApprovalAlgES256, ApprovalAlgEdDSA, ApprovalAlgRS256:
	default:
		return fieldErr("public_key_alg", "-7, -8 or -257")
	}
	if len(c.Transports) > ApprovalMaxTransports {
		return fieldErr("transports", fmt.Sprintf("at most %d", ApprovalMaxTransports))
	}
	for _, tr := range c.Transports {
		if !PlainASCII(tr, ApprovalMaxTransportBytes) {
			return fieldErr("transports", fmt.Sprintf("plain text of 1 to %d bytes each", ApprovalMaxTransportBytes))
		}
	}
	if err := c.Proof.Validate(); err != nil {
		return fmt.Errorf("proof.%w", err)
	}
	return nil
}

func fieldErr(field, want string) error { return fmt.Errorf("%s: want %s", field, want) }

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// base64URLLen decodes s as unpadded base64url with zero padding bits and
// returns the number of bytes.
func base64URLLen(s string) (int, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return 0, false
	}
	return len(b), true
}

func base64URLExactly(s string, n int) bool {
	got, ok := base64URLLen(s)
	return ok && got == n
}

func repoNameOK(s string) bool {
	return PlainASCII(s, ApprovalMaxRepoNameBytes) && !strings.ContainsAny(s, `/\:`) && s != "." && s != ".."
}

func folderOK(s string) bool {
	if s == "" {
		return true
	}
	if !PlainASCII(s, ApprovalMaxFolderBytes) || strings.ContainsAny(s, `\:`) {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func rpIDErr() error {
	return fieldErr("rp_id", fmt.Sprintf("a DNS name of 1 to %d bytes", ApprovalMaxRPIDBytes))
}

func rpIDOK(s string) bool {
	if len(s) == 0 || len(s) > ApprovalMaxRPIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func checkNameOK(s string) bool {
	for i := 1; i <= 10; i++ {
		if s == fmt.Sprintf("V%d", i) {
			return true
		}
	}
	return false
}

func utcTime(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("not UTC")
	}
	return time.Parse(time.RFC3339, s)
}

// lifetime is the rule of CreatedAt and ExpiresAt: both RFC 3339 UTC, ExpiresAt
// after CreatedAt and at most maxSeconds after it.
func lifetime(createdAt, expiresAt string, maxSeconds int) error {
	c, err := utcTime(createdAt)
	if err != nil {
		return fieldErr("created_at", "an RFC 3339 time in UTC")
	}
	e, err := utcTime(expiresAt)
	if err != nil {
		return fieldErr("expires_at", "an RFC 3339 time in UTC")
	}
	if !e.After(c) || e.Sub(c) > time.Duration(maxSeconds)*time.Second {
		return fieldErr("expires_at", fmt.Sprintf("after created_at and at most %d seconds after it", maxSeconds))
	}
	return nil
}
