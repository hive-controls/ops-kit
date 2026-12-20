package cockpit_test

// The contract 1.9 family: approvals (capability approvals, cockpitapi
// approvals.go and the RouteApprovals and RouteApprovalEnrolments comments of
// routes.go), with the upload's required RPID and CredentialIDs of contract
// 1.10. Every upload of every case carries both. Like every family, it is
// gated on the capability and never on the MINOR number (cockpitapi Meta): a
// 1.9 server that advertises approvals fails the cases of 1.10's two fields,
// because a server is tested with the suite of the kit version it pins.
//
// The client has no methods for these routes, so the cases send
// them raw, built from the cockpitapi constants and types.
//
// The person routes (approve, deny, enrolment complete) need the run's signed-in
// session. A server that advertises approvals needs the login secret: without
// it the cases that use a person route fail, they do not skip.
//
// The suite cannot make a real passkey signature, and does not need to: the
// server only carries the assertion. The cases send well-formed base64url bytes
// that mean nothing and check that they come back byte for byte.
//
// Most cases upload as the admin tier, which may upload for any machine id that
// holds no machine token (and does nothing else on these routes), for a machine
// id of their own, so that the
// per-machine limits of one case never meet those of another or of an earlier
// run. Five uploads of a run are made with the machine token, as the
// conformance machine, because only the machine's own token reports a status:
// one each in the binding and status cases and three in the machine-moves case.
// (The hint-refusal case sends one more with the machine token; it is refused,
// so it counts for nothing.)
// Two enrolments of a run are the conformance machine's (the enrolment and
// expiry cases). A server takes ApprovalMaxPerHour uploads and
// EnrolmentMaxPerHour enrolments of one machine an hour, so one server takes
// two runs an hour; a third fails with one plain line that says so.
//
// The pending and hourly limits are shown to hold for admin uploads only (every
// case that fills them uploads as the admin tier for an id of its own), and
// that they count each uploader apart is held by no case: the suite's one
// machine holds a token from the start, so the admin tier never uploads for
// it. A fake-only self-test holds the per-uploader count.
//
// What the family does not cover, and why:
//   - the exact Retry-After of the hourly limit (it depends on when the server
//     received the earlier uploads; the case checks it is 1 to 3600 seconds);
//   - every shape rule of every field: the cases send a wrong command text, a
//     wrong digest and challenge length, a lifetime over the maximum, and
//     every rule of RPID and CredentialIDs; the other rules (cockpitapi
//     Validate) are unit-tested in the cockpitapi package, not against a
//     server;
//   - an upload whose expiry has already come when it arrives (it is stored
//     as expired; a case cannot make the network that slow on purpose);
//   - that a pending request reads expired at ReceivedAt plus
//     ApprovalMaxTTLSeconds (that takes 15 minutes); the case for times far in
//     the future checks the rule that makes it hold on arrival instead (an
//     ExpiresAt more than ApprovalMaxTTLSeconds after the server's clock is 400);
//   - the hourly limit of enrolments (EnrolmentMaxPerHour): a case would have
//     to use up the conformance machine's hour, since only a machine token
//     makes an enrolment;
//   - that a status for another machine's request is 403 on a request the
//     conformance machine cannot see being made (the admin uploads one for it);
//   - that a server without the capability answers 404 on these routes (a run
//     against a server that advertises it cannot see that; the self-tests
//     check that the suite calls none of them on such a server);
//   - any other path under the two routes.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

var (
	approvalsCaps       = []string{cockpitapi.CapabilityApprovals}
	approvalsStreamCaps = []string{cockpitapi.CapabilityApprovals, cockpitapi.CapabilityStreamTyped}
)

func (s *suite) approvalsFamily(t *testing.T) { s.runRoomCases(t, s.approvalsCases()) }

func (s *suite) approvalsCases() []roomCase {
	return []roomCase{
		{"every-route-is-served", approvalsCaps, (*suite).caseApprovalRoutes},
		{"an-upload-is-bound-to-its-machine-and-idempotent", approvalsCaps, (*suite).caseApprovalUploadBinding},
		{"only-a-person-approves-or-denies", approvalsCaps, (*suite).caseApprovalPersonOnly},
		{"the-first-decision-wins", approvalsCaps, (*suite).caseApprovalFirstDecision},
		{"a-decided-request-never-returns-to-pending", approvalsCaps, (*suite).caseApprovalNeverPending},
		{"the-assertion-and-the-command-come-back-byte-for-byte", approvalsCaps, (*suite).caseApprovalBytes},
		{"a-command-that-is-not-plain-text-is-refused", approvalsCaps, (*suite).caseApprovalPlainText},
		{"a-wrong-length-or-lifetime-is-refused", approvalsCaps, (*suite).caseApprovalLengths},
		{"the-pending-and-hourly-limits", approvalsCaps, (*suite).caseApprovalLimits},
		{"a-status-is-reported-by-its-own-machine", approvalsCaps, (*suite).caseApprovalStatus},
		{"the-machine-reports-every-move-it-may", approvalsCaps, (*suite).caseApprovalMachineMoves},
		{"one-challenge-is-never-on-two-requests", approvalsCaps, (*suite).caseApprovalChallengeOnce},
		{"the-stream-carries-an-approvals-wake-with-only-the-id", approvalsStreamCaps, (*suite).caseApprovalWake},
		{"an-enrolment-is-completed-once-by-a-person", approvalsCaps, (*suite).caseEnrolment},
		{"the-list-filters-and-its-limit", approvalsCaps, (*suite).caseApprovalList},
		{"a-request-expires-by-the-servers-clock", approvalsCaps, (*suite).caseApprovalExpiry},
		{"a-wrong-rp-id-or-credential-list-is-refused", approvalsCaps, (*suite).caseApprovalHintRefusals},
		{"the-rp-id-and-credential-ids-come-back-as-sent", approvalsCaps, (*suite).caseApprovalHintsKept},
		{"the-rp-id-and-credential-ids-are-checked-against-nothing", approvalsCaps, (*suite).caseApprovalHintsNotTrusted},
	}
}

// approvalsRoutes is every route of the family, as normalizeRoute names it.
func approvalsRoutes() []string {
	id := cockpitapi.RouteApprovals + "/{id}"
	enr := cockpitapi.RouteApprovalEnrolments + "/{id}"
	return []string{
		http.MethodPost + " " + cockpitapi.RouteApprovals,
		http.MethodGet + " " + cockpitapi.RouteApprovals,
		http.MethodGet + " " + id,
		http.MethodPost + " " + id + cockpitapi.ApprovalsApproveSuffix,
		http.MethodPost + " " + id + cockpitapi.ApprovalsDenySuffix,
		http.MethodPost + " " + id + cockpitapi.ApprovalsStatusSuffix,
		http.MethodPost + " " + cockpitapi.RouteApprovalEnrolments,
		http.MethodGet + " " + enr,
		http.MethodPost + " " + enr + cockpitapi.EnrolmentsCompleteSuffix,
	}
}

// approvalsTierProbes are the error-body probes of the family: no credential
// and an unknown one are 401 everywhere, the read tier is 403 on every write
// (the machine routes and the person routes alike). The id is one no server
// holds: the tier is checked first.
func approvalsTierProbes() []tierProbe {
	id := "/" + strings.Repeat("0", 32)
	body := []byte(`{}`)
	return []tierProbe{
		{http.MethodPost, cockpitapi.RouteApprovals, body, true},
		{http.MethodGet, cockpitapi.RouteApprovals, nil, false},
		{http.MethodGet, cockpitapi.RouteApprovals + id, nil, false},
		{http.MethodPost, cockpitapi.RouteApprovals + id + cockpitapi.ApprovalsApproveSuffix, body, true},
		{http.MethodPost, cockpitapi.RouteApprovals + id + cockpitapi.ApprovalsDenySuffix, body, true},
		{http.MethodPost, cockpitapi.RouteApprovals + id + cockpitapi.ApprovalsStatusSuffix, body, true},
		{http.MethodPost, cockpitapi.RouteApprovalEnrolments, body, true},
		{http.MethodGet, cockpitapi.RouteApprovalEnrolments + id, nil, false},
		{http.MethodPost, cockpitapi.RouteApprovalEnrolments + id + cockpitapi.EnrolmentsCompleteSuffix, body, true},
	}
}

// ---- arrangement ----------------------------------------------------------

// needPerson returns the headers of the run's person tier: the session cookie
// with the server's own Origin. Without a login secret the case fails: a
// server that advertises approvals is tested with it.
func (s *suite) needPerson(t testT) map[string]string {
	t.Helper()
	if s.login == "" {
		t.Fatalf("the server advertises %s, so %s is required: only a signed-in person approves, denies or completes an enrolment", cockpitapi.CapabilityApprovals, confLoginSecret)
	}
	_, withOrigin := s.signedIn(t)
	return withOrigin
}

func randHex(t testT, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func randB64(t testT, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// confRPID is the RP ID the suite's uploads and intents name.
const confRPID = "conformance.example.test"

// newUpload is a valid upload for machineID that expires in five minutes. Its
// two credential ids are held by no enrolment: the server checks them against
// nothing.
func (s *suite) newUpload(t testT, machineID string) cockpitapi.ApprovalUpload {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return cockpitapi.ApprovalUpload{
		ApprovalCode: randHex(t, 4), Challenge: randB64(t, cockpitapi.ApprovalChallengeBytes),
		CommandDigest: randHex(t, 32), CommandText: "git push --force origin conf-" + s.run,
		CreatedAt: now.Format(time.RFC3339), CredentialIDs: []string{randB64(t, 16), randB64(t, 32)},
		ExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339), Folder: "src", Harness: "claude",
		MachineID: machineID, RepoName: "conformance-repo", RequestID: randHex(t, 16), RPID: confRPID,
		Rules: []cockpitapi.ApprovalRule{{RuleID: "git-force-push", Words: "force push"}}, SessionHint: randHex(t, 4),
	}
}

func (s *suite) newAssertion(t testT) cockpitapi.ApprovalAssertion {
	t.Helper()
	return cockpitapi.ApprovalAssertion{AuthenticatorData: randB64(t, 37), ClientDataJSON: randB64(t, 120),
		CredentialID: randB64(t, 16), Signature: randB64(t, 64), UserHandle: randB64(t, 16)}
}

func approvalPath(id, suffix string) string {
	return cockpitapi.RouteApprovals + "/" + url.PathEscape(id) + suffix
}

func enrolmentPath(id, suffix string) string {
	return cockpitapi.RouteApprovalEnrolments + "/" + url.PathEscape(id) + suffix
}

// postUpload sends one upload with token and no other header.
func (s *suite) postUpload(t testT, token string, u cockpitapi.ApprovalUpload) rawResp {
	t.Helper()
	return s.doRaw(t, token, http.MethodPost, cockpitapi.RouteApprovals, mustJSON(t, u), nil)
}

// bodyWithUploader is u as JSON with an "uploader" key set to uploader, which
// the server must ignore: it sets the uploader from the credential.
func bodyWithUploader(t testT, u cockpitapi.ApprovalUpload, uploader string) []byte {
	t.Helper()
	var obj map[string]any
	mustUnmarshal(t, mustJSON(t, u), &obj)
	obj["uploader"] = uploader
	return mustJSON(t, obj)
}

// machineUpload uploads u with the machine token, as the conformance machine,
// and requires 201. At the hourly limit it fails with one plain line.
func (s *suite) machineUpload(t testT, u cockpitapi.ApprovalUpload) {
	t.Helper()
	r := s.postUpload(t, s.machine, u)
	if r.Status == http.StatusTooManyRequests {
		t.Fatalf("the conformance machine reached ApprovalMaxPerHour (%d uploads an hour); wait %s s (Retry-After) or use a fresh server", cockpitapi.ApprovalMaxPerHour, r.Header.Get("Retry-After"))
	}
	wantStatus(t, r, http.StatusCreated, "an upload by the conformance machine")
}

// postIntent sends one enrolment intent with token.
func (s *suite) postIntent(t testT, token string, in cockpitapi.EnrolmentIntent) rawResp {
	t.Helper()
	r := s.doRaw(t, token, http.MethodPost, cockpitapi.RouteApprovalEnrolments, mustJSON(t, in), nil)
	if token == s.machine && r.Status == http.StatusTooManyRequests {
		t.Fatalf("the conformance machine reached EnrolmentMaxPerHour (%d enrolments an hour); wait %s s (Retry-After) or use a fresh server", cockpitapi.EnrolmentMaxPerHour, r.Header.Get("Retry-After"))
	}
	return r
}

// openApprovalsStream connects to the wake stream with the machine token and
// lets its first frames pass.
func (s *suite) openApprovalsStream(t testT) *streamConn {
	t.Helper()
	c := s.machineClient()
	streamURL, err := cockpit.StreamURL(c.Config())
	if err != nil || streamURL == "" {
		t.Fatalf("StreamURL: %q, %v", streamURL, err)
	}
	if err := requireLoopback(streamURL); err != nil {
		t.Fatal(err)
	}
	conn, body, err := openStream(c.StreamHTTPClient(), streamURL, s.machine, "", nil)
	if err != nil {
		t.Fatalf("connect to the wake stream: %v", err)
	}
	if conn.status != http.StatusOK {
		t.Fatalf("the wake stream answered %d: %s", conn.status, clip(body))
	}
	t.Cleanup(func() { conn.cancel(); _ = conn.body.Close(); <-conn.done })
	conn.settle()
	return conn
}

// approvalsEvent waits up to within for an approvals event whose data names id,
// and reports whether one came.
func approvalsEvent(conn *streamConn, id string, within time.Duration) (sseEvent, bool) {
	deadline := time.Now().Add(within)
	for {
		ev, ok := conn.next(deadline)
		if !ok {
			return sseEvent{}, false
		}
		if ev.Event == cockpitapi.StreamEventApprovals && eventDataID(ev) == id {
			return ev, true
		}
	}
}

// uploadNew uploads as the admin tier for u's machine and requires 201.
func (s *suite) uploadNew(t testT, u cockpitapi.ApprovalUpload) cockpitapi.Approval {
	t.Helper()
	r := s.postUpload(t, s.admin, u)
	if r.Status != http.StatusCreated {
		t.Fatalf("an upload of a new request: status %d, want 201: %s", r.Status, clip(r.Body))
	}
	var a cockpitapi.Approval
	mustUnmarshal(t, r.Body, &a)
	return a
}

// getApproval reads one request on the read tier; ok is false on 404.
func (s *suite) getApproval(t testT, id string) (cockpitapi.Approval, bool) {
	t.Helper()
	r := s.doRaw(t, s.read, http.MethodGet, approvalPath(id, ""), nil, nil)
	if r.Status == http.StatusNotFound {
		s.errorBody(t, r)
		return cockpitapi.Approval{}, false
	}
	if r.Status != http.StatusOK {
		t.Fatalf("GET a request: status %d, want 200: %s", r.Status, clip(r.Body))
	}
	var a cockpitapi.Approval
	mustUnmarshal(t, r.Body, &a)
	return a, true
}

func (s *suite) stateOf(t testT, id string) string {
	t.Helper()
	a, ok := s.getApproval(t, id)
	if !ok {
		t.Fatalf("the request %s is not on the server", id)
	}
	return a.State
}

// approveRaw posts approve with a new assertion, and denyRaw posts deny with
// "{}", with the given token and headers.
func (s *suite) approveRaw(t testT, token, id string, hdr map[string]string) rawResp {
	t.Helper()
	return s.doRaw(t, token, http.MethodPost, approvalPath(id, cockpitapi.ApprovalsApproveSuffix), mustJSON(t, s.newAssertion(t)), hdr)
}

func (s *suite) denyRaw(t testT, token, id string, hdr map[string]string) rawResp {
	t.Helper()
	return s.doRaw(t, token, http.MethodPost, approvalPath(id, cockpitapi.ApprovalsDenySuffix), []byte(`{}`), hdr)
}

func (s *suite) statusRaw(t testT, token, id string, st cockpitapi.ApprovalStatus) rawResp {
	t.Helper()
	return s.doRaw(t, token, http.MethodPost, approvalPath(id, cockpitapi.ApprovalsStatusSuffix), mustJSON(t, st), nil)
}

func machineStatus(state, check string) cockpitapi.ApprovalStatus {
	return cockpitapi.ApprovalStatus{At: nowUTC(), Check: check, State: state}
}

// listApprovals sends GET RouteApprovals with the query.
func (s *suite) listApprovals(t testT, q url.Values) (rawResp, []cockpitapi.Approval) {
	t.Helper()
	route := cockpitapi.RouteApprovals
	if len(q) > 0 {
		route += "?" + q.Encode()
	}
	r := s.doRaw(t, s.read, http.MethodGet, route, nil, nil)
	var out cockpitapi.ApprovalListResponse
	if r.Status == http.StatusOK {
		mustUnmarshal(t, r.Body, &out)
		if out.Approvals == nil {
			t.Errorf("a list answered %q: approvals must be an array, empty when nothing matches", clip(r.Body))
		}
	}
	return r, out.Approvals
}

func requestIDs(as []cockpitapi.Approval) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.RequestID
	}
	return out
}

func (s *suite) newIntent(t testT, machineID string) cockpitapi.EnrolmentIntent {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return cockpitapi.EnrolmentIntent{CreatedAt: now.Format(time.RFC3339), EnrolmentID: randHex(t, 16),
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339), Label: "conformance", MachineID: machineID,
		PopChallenge: randB64(t, cockpitapi.ApprovalChallengeBytes), RegChallenge: randB64(t, cockpitapi.ApprovalChallengeBytes),
		RPID: confRPID}
}

func (s *suite) newCompletion(t testT) cockpitapi.EnrolmentCompletion {
	t.Helper()
	return cockpitapi.EnrolmentCompletion{ClientDataJSON: randB64(t, 100), CredentialID: randB64(t, 16), Proof: s.newAssertion(t),
		PublicKeyAlg: cockpitapi.ApprovalAlgES256, PublicKeySPKI: randB64(t, 91), Transports: []string{"internal", "hybrid"}}
}

// ---- cases ----------------------------------------------------------------

// (1) Every route of the capability answers.
func (s *suite) caseApprovalRoutes(t testT) {
	person := s.needPerson(t)
	m := s.uniq("apm")
	a := s.uploadNew(t, s.newUpload(t, m))
	if r, _ := s.listApprovals(t, url.Values{cockpitapi.QueryMachineID: {m}}); r.Status != http.StatusOK {
		t.Errorf("GET %s: status %d, want 200: %s", cockpitapi.RouteApprovals, r.Status, clip(r.Body))
	}
	if _, ok := s.getApproval(t, a.RequestID); !ok {
		t.Errorf("GET one request just uploaded: 404")
	}
	if _, ok := s.getApproval(t, randHex(t, 16)); ok {
		t.Errorf("GET a request the server does not hold: not 404")
	}
	wantStatus(t, s.approveRaw(t, "", a.RequestID, person), http.StatusOK, "approve")
	// The status route answers: the conformance machine may not report for
	// another machine's request (a served route, so 403 and not 404). A status
	// that moves a request is in a-status-is-reported-by-its-own-machine.
	wantStatus(t, s.statusRaw(t, s.machine, a.RequestID, machineStatus(cockpitapi.ApprovalStateApplied, "")), http.StatusForbidden, "status for another machine's request")
	b := s.uploadNew(t, s.newUpload(t, m))
	wantStatus(t, s.denyRaw(t, "", b.RequestID, person), http.StatusOK, "deny")

	// The enrolment routes answer (a served route refuses the read token with
	// 403, not 404); making and completing one is in the enrolment case, which
	// keeps the conformance machine's enrolments to one a case.
	wantStatus(t, s.postIntent(t, s.read, s.newIntent(t, s.machineID)), http.StatusForbidden, "an enrolment intent with the read token")
	wantStatus(t, s.doRaw(t, s.read, http.MethodGet, enrolmentPath(randHex(t, 16), ""), nil, nil), http.StatusNotFound, "GET an enrolment the server does not hold")
	wantStatus(t, s.doRaw(t, "", http.MethodPost, enrolmentPath(randHex(t, 16), cockpitapi.EnrolmentsCompleteSuffix), mustJSON(t, s.newCompletion(t)), person), http.StatusNotFound, "complete an enrolment the server does not hold")
}

// (2) An upload is the machine's own and is idempotent on its id.
func (s *suite) caseApprovalUploadBinding(t testT) {
	person := s.needPerson(t)
	other := s.uniq("apm-other")

	u := s.newUpload(t, s.machineID)
	wantStatus(t, s.postUpload(t, s.read, u), http.StatusForbidden, "an upload with the read token")
	wantStatus(t, s.doRaw(t, "", http.MethodPost, cockpitapi.RouteApprovals, mustJSON(t, u), person), http.StatusForbidden, "an upload with a session and no bearer token")
	foreign := s.newUpload(t, other)
	r := s.postUpload(t, s.machine, foreign)
	wantStatus(t, r, http.StatusForbidden, "the machine token uploading for another machine")
	s.errorBody(t, r, s.machine)
	if _, ok := s.getApproval(t, foreign.RequestID); ok {
		t.Errorf("a refused upload for another machine was stored")
	}
	// The admin tier uploads only for a machine id that holds no machine token;
	// the conformance machine holds one.
	adminOwn := s.newUpload(t, s.machineID)
	r = s.postUpload(t, s.admin, adminOwn)
	wantStatus(t, r, http.StatusForbidden, "the admin tier uploading for a machine id that holds a machine token")
	s.errorBody(t, r, s.admin)
	if _, ok := s.getApproval(t, adminOwn.RequestID); ok {
		t.Errorf("a refused admin upload for the conformance machine was stored")
	}

	// The server sets the uploader from the credential: a body that names the
	// other one changes nothing.
	first := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteApprovals, bodyWithUploader(t, u, cockpitapi.ApprovalUploaderAdmin), nil)
	if first.Status == http.StatusTooManyRequests {
		t.Fatalf("the conformance machine reached ApprovalMaxPerHour (%d uploads an hour); wait %s s (Retry-After) or use a fresh server", cockpitapi.ApprovalMaxPerHour, first.Header.Get("Retry-After"))
	}
	wantStatus(t, first, http.StatusCreated, "the machine token uploading for its own machine")
	var stored cockpitapi.Approval
	if ok2xx(first) {
		mustUnmarshal(t, first.Body, &stored)
		if !reflect.DeepEqual(stored.ApprovalUpload, u) || stored.State != cockpitapi.ApprovalStatePending || stored.MachineStatus == nil || stored.ReceivedAt == "" {
			t.Errorf("a new upload answered %+v, want the upload as sent, pending, an empty machine_status and a received_at", stored)
		}
		if stored.Uploader != cockpitapi.ApprovalUploaderMachine {
			t.Errorf("a machine upload whose body says uploader %q answered uploader %q, want %q", cockpitapi.ApprovalUploaderAdmin, stored.Uploader, cockpitapi.ApprovalUploaderMachine)
		}
	}
	again := s.postUpload(t, s.machine, u)
	wantStatus(t, again, http.StatusOK, "the same upload again (a retry)")
	if ok2xx(again) {
		var a cockpitapi.Approval
		mustUnmarshal(t, again.Body, &a)
		if !reflect.DeepEqual(a.ApprovalUpload, u) || a.ReceivedAt != stored.ReceivedAt || a.Uploader != cockpitapi.ApprovalUploaderMachine {
			t.Errorf("a retry answered %+v, want the stored request, uploader %q", a, cockpitapi.ApprovalUploaderMachine)
		}
	}
	changed := u
	changed.CommandText += " --tags"
	wantStatus(t, s.postUpload(t, s.machine, changed), http.StatusConflict, "an upload with a held id and another body")
	if a, ok := s.getApproval(t, u.RequestID); !ok || a.CommandText != u.CommandText {
		t.Errorf("a refused change of a held request changed it: %+v", a)
	}

	r = s.doRaw(t, s.admin, http.MethodPost, cockpitapi.RouteApprovals, bodyWithUploader(t, foreign, cockpitapi.ApprovalUploaderMachine), nil)
	wantStatus(t, r, http.StatusCreated, "the admin tier uploading for a machine id that holds no machine token")
	if a, ok := s.getApproval(t, foreign.RequestID); ok && a.Uploader != cockpitapi.ApprovalUploaderAdmin {
		t.Errorf("an admin upload whose body says uploader %q reads uploader %q, want %q", cockpitapi.ApprovalUploaderMachine, a.Uploader, cockpitapi.ApprovalUploaderAdmin)
	}
	// The list carries the uploader too: a screen built on it marks admin cards.
	if _, list := s.listApprovals(t, url.Values{cockpitapi.QueryMachineID: {other}}); len(list) != 1 || list[0].RequestID != foreign.RequestID || list[0].Uploader != cockpitapi.ApprovalUploaderAdmin {
		t.Errorf("the list of the admin upload's machine id carries %+v, want that one request with uploader %q", list, cockpitapi.ApprovalUploaderAdmin)
	}
	// The machine refuses its own request at the terminal (opskit approvals
	// deny): pending to denied by the machine. That also frees its pending slot
	// for the cases and runs after this one.
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, machineStatus(cockpitapi.ApprovalStateDenied, "")), http.StatusNoContent, "the machine denies its own pending request")
	a, _ := s.getApproval(t, u.RequestID)
	if n := len(a.MachineStatus); a.State != cockpitapi.ApprovalStateDenied || n == 0 || a.MachineStatus[n-1].State != cockpitapi.ApprovalStateDenied || a.Reason != "" || a.DecidedAt == "" {
		t.Errorf("a request the machine denied reads state %q, machine_status %+v, reason %q, decided_at %q; want denied, ending in denied, no reason, a decided_at", a.State, a.MachineStatus, a.Reason, a.DecidedAt)
	}
	_ = person
}

// (3) Approve and deny are the person tier's only: never a bearer token.
func (s *suite) caseApprovalPersonOnly(t testT) {
	person := s.needPerson(t)
	cookieOnly, _ := s.signedIn(t)
	wrongOrigin := map[string]string{"Cookie": cookieOnly["Cookie"], "Origin": "https://elsewhere.example.test"}
	m := s.uniq("apm")
	a := s.uploadNew(t, s.newUpload(t, m))
	garbage := "conf-" + s.run + "-not-a-token-approvals-0123456789"
	for _, try := range []struct {
		what   string
		token  string
		hdr    map[string]string
		status int
	}{
		{"no credential", "", nil, http.StatusUnauthorized},
		{"an unknown token", garbage, nil, http.StatusUnauthorized},
		{"the read token", s.read, nil, http.StatusForbidden},
		{"the machine token", s.machine, nil, http.StatusForbidden},
		{"the admin token", s.admin, nil, http.StatusForbidden},
		{"the admin token with a session and the Origin", s.admin, person, http.StatusForbidden},
		{"a session with no Origin", "", cookieOnly, http.StatusForbidden},
		{"a session with another Origin", "", wrongOrigin, http.StatusForbidden},
	} {
		r := s.approveRaw(t, try.token, a.RequestID, try.hdr)
		wantStatus(t, r, try.status, "approve with "+try.what)
		s.errorBody(t, r, s.read, s.machine, s.admin, garbage)
		r = s.denyRaw(t, try.token, a.RequestID, try.hdr)
		wantStatus(t, r, try.status, "deny with "+try.what)
		s.errorBody(t, r, s.read, s.machine, s.admin, garbage)
	}
	if st := s.stateOf(t, a.RequestID); st != cockpitapi.ApprovalStatePending {
		t.Fatalf("after refused decisions the request is %q, want pending", st)
	}
	r := s.approveRaw(t, "", a.RequestID, person)
	wantStatus(t, r, http.StatusOK, "approve with a session and the server's Origin")
	if ok2xx(r) {
		var got cockpitapi.Approval
		mustUnmarshal(t, r.Body, &got)
		if got.State != cockpitapi.ApprovalStateApproved || got.Assertion == nil || got.DecidedAt == "" {
			t.Errorf("an approval answered state %q, assertion %v, decided_at %q", got.State, got.Assertion, got.DecidedAt)
		}
	}
	b := s.uploadNew(t, s.newUpload(t, m))
	r = s.doRaw(t, "", http.MethodPost, approvalPath(b.RequestID, cockpitapi.ApprovalsDenySuffix), mustJSON(t, cockpitapi.ApprovalDenyRequest{Reason: "not now"}), person)
	wantStatus(t, r, http.StatusOK, "deny with a session and the server's Origin")
	if got, _ := s.getApproval(t, b.RequestID); got.State != cockpitapi.ApprovalStateDenied || got.Reason != "not now" || got.DecidedAt == "" {
		t.Errorf("a denial reads state %q, reason %q, decided_at %q", got.State, got.Reason, got.DecidedAt)
	}
}

// (4) The first decision wins.
func (s *suite) caseApprovalFirstDecision(t testT) {
	person := s.needPerson(t)
	m := s.uniq("apm")
	a := s.uploadNew(t, s.newUpload(t, m))
	wantStatus(t, s.denyRaw(t, "", a.RequestID, person), http.StatusOK, "deny")
	wantStatus(t, s.approveRaw(t, "", a.RequestID, person), http.StatusConflict, "approve after deny")
	wantStatus(t, s.denyRaw(t, "", a.RequestID, person), http.StatusConflict, "deny after deny")
	if st := s.stateOf(t, a.RequestID); st != cockpitapi.ApprovalStateDenied {
		t.Errorf("a denied request reads %q after a later approve", st)
	}
	b := s.uploadNew(t, s.newUpload(t, m))
	wantStatus(t, s.approveRaw(t, "", b.RequestID, person), http.StatusOK, "approve")
	wantStatus(t, s.denyRaw(t, "", b.RequestID, person), http.StatusConflict, "deny after approve")
	wantStatus(t, s.approveRaw(t, "", b.RequestID, person), http.StatusConflict, "approve after approve")
	if st := s.stateOf(t, b.RequestID); st != cockpitapi.ApprovalStateApproved {
		t.Errorf("an approved request reads %q after a later deny", st)
	}
	wantStatus(t, s.approveRaw(t, "", randHex(t, 16), person), http.StatusNotFound, "approve a request the server does not hold")
}

// A decided request never returns to pending, whatever is sent after.
func (s *suite) caseApprovalNeverPending(t testT) {
	person := s.needPerson(t)
	// The statuses a machine sends after a final state are in the machine-moves
	// case, which has the conformance machine's own requests.
	m := s.uniq("apm")
	u := s.newUpload(t, m)
	s.uploadNew(t, u)
	wantStatus(t, s.denyRaw(t, "", u.RequestID, person), http.StatusOK, "deny")
	wantStatus(t, s.postUpload(t, s.admin, u), http.StatusOK, "the same upload again after the decision")
	if st := s.stateOf(t, u.RequestID); st != cockpitapi.ApprovalStateDenied {
		t.Errorf("a denied request reads %q after the same upload again", st)
	}
	if r, got := s.listApprovals(t, url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryState: {cockpitapi.ApprovalListPending}}); r.Status != http.StatusOK || len(got) != 0 {
		t.Errorf("the pending list of a machine whose one request was denied: status %d, %v", r.Status, requestIDs(got))
	}
}

// (5) The assertion and the command text come back byte for byte.
func (s *suite) caseApprovalBytes(t testT) {
	person := s.needPerson(t)
	m := s.uniq("apm")
	u := s.newUpload(t, m)
	var all strings.Builder
	for c := byte(0x20); c <= 0x7e; c++ {
		all.WriteByte(c)
	}
	u.CommandText = "  echo \"<b>&amp;</b>\" '\\n' " + all.String() + "  "
	got := s.uploadNew(t, u)
	if got.CommandText != u.CommandText {
		t.Errorf("the upload's reply changed the command text:\n got %q\nwant %q", got.CommandText, u.CommandText)
	}
	as := s.newAssertion(t)
	wantStatus(t, s.doRaw(t, "", http.MethodPost, approvalPath(u.RequestID, cockpitapi.ApprovalsApproveSuffix), mustJSON(t, as), person), http.StatusOK, "approve")
	a, _ := s.getApproval(t, u.RequestID)
	if !reflect.DeepEqual(a.ApprovalUpload, u) {
		t.Errorf("the stored upload is not what was sent:\n got %+v\nwant %+v", a.ApprovalUpload, u)
	}
	if a.Assertion == nil || *a.Assertion != as {
		t.Errorf("the stored assertion is not what was sent:\n got %+v\nwant %+v", a.Assertion, as)
	}
	_, list := s.listApprovals(t, url.Values{cockpitapi.QueryMachineID: {m}})
	if len(list) != 1 || !reflect.DeepEqual(list[0].ApprovalUpload, u) || list[0].Assertion == nil || *list[0].Assertion != as {
		t.Errorf("the list carries %+v, want the request as sent with its assertion", list)
	}

	// An unknown key is ignored and not stored, and a retry is equal by the
	// fields of the type, whatever unknown keys it carries.
	extra := s.newUpload(t, m)
	withKey := func(key string) []byte {
		var obj map[string]any
		mustUnmarshal(t, mustJSON(t, extra), &obj)
		obj[key] = "conformance"
		return mustJSON(t, obj)
	}
	r := s.doRaw(t, s.admin, http.MethodPost, cockpitapi.RouteApprovals, withKey("x_conformance_one"), nil)
	wantStatus(t, r, http.StatusCreated, "an upload with an unknown key")
	r2 := s.doRaw(t, s.admin, http.MethodPost, cockpitapi.RouteApprovals, withKey("x_conformance_two"), nil)
	wantStatus(t, r2, http.StatusOK, "the same upload with another unknown key (a retry)")
	g := s.doRaw(t, s.read, http.MethodGet, approvalPath(extra.RequestID, ""), nil, nil)
	if strings.Contains(string(r.Body)+string(r2.Body)+string(g.Body), "x_conformance") {
		t.Errorf("an unknown key was stored or returned: %s", clip(g.Body))
	}
}

// (6) A command text that is not plain text is 400, and is not stored.
func (s *suite) caseApprovalPlainText(t testT) {
	m := s.uniq("apm")
	for what, text := range map[string]string{
		"a non-ASCII letter":       "git push --force origin café",
		"a look-alike letter":      "git рush --force",
		"a right-to-left override": "git push ‮--force",
		"a tab":                    "git push\t--force",
		"a line break":             "git push --force\nrm -rf x",
		"a control character":      "git push \x01--force",
		"unit separator 0x1F":      "git push \x1f--force",
		"DEL":                      "git push \x7f--force",
		"an empty text":            "",
		"one byte over the limit":  strings.Repeat("a", cockpitapi.ApprovalMaxCommandBytes+1),
	} {
		u := s.newUpload(t, m)
		u.CommandText = text
		r := s.postUpload(t, s.admin, u)
		wantStatus(t, r, http.StatusBadRequest, "a command text with "+what)
		s.errorBody(t, r)
		if _, ok := s.getApproval(t, u.RequestID); ok {
			t.Errorf("a refused command text with %s was stored", what)
		}
	}
	u := s.newUpload(t, m)
	u.CommandText = strings.Repeat("a", cockpitapi.ApprovalMaxCommandBytes)
	wantStatus(t, s.postUpload(t, s.admin, u), http.StatusCreated, "a command text exactly at the limit")
}

// A digest or challenge of the wrong length, and a lifetime over the maximum,
// are 400.
func (s *suite) caseApprovalLengths(t testT) {
	m := s.uniq("apm")
	type change struct {
		what string
		f    func(u *cockpitapi.ApprovalUpload)
	}
	for _, c := range []change{
		{"a digest one byte short", func(u *cockpitapi.ApprovalUpload) { u.CommandDigest = u.CommandDigest[:62] }},
		{"a digest one byte long", func(u *cockpitapi.ApprovalUpload) { u.CommandDigest += "ab" }},
		{"a challenge one byte short", func(u *cockpitapi.ApprovalUpload) { u.Challenge = randB64(t, cockpitapi.ApprovalChallengeBytes-1) }},
		{"a challenge one byte long", func(u *cockpitapi.ApprovalUpload) { u.Challenge = randB64(t, cockpitapi.ApprovalChallengeBytes+1) }},
		{"an expiry a second past the longest lifetime", func(u *cockpitapi.ApprovalUpload) {
			c, _ := time.Parse(time.RFC3339, u.CreatedAt)
			u.ExpiresAt = c.Add(time.Duration(cockpitapi.ApprovalMaxTTLSeconds+1) * time.Second).Format(time.RFC3339)
		}},
		{"an expiry before its creation", func(u *cockpitapi.ApprovalUpload) { u.ExpiresAt, u.CreatedAt = u.CreatedAt, u.ExpiresAt }},
		{"times far in the future (ExpiresAt more than the longest lifetime after the server's clock)", func(u *cockpitapi.ApprovalUpload) {
			c := time.Now().UTC().Truncate(time.Second).Add(50 * 365 * 24 * time.Hour)
			u.CreatedAt, u.ExpiresAt = c.Format(time.RFC3339), c.Add(5*time.Minute).Format(time.RFC3339)
		}},
	} {
		u := s.newUpload(t, m)
		c.f(&u)
		r := s.postUpload(t, s.admin, u)
		wantStatus(t, r, http.StatusBadRequest, "an upload with "+c.what)
		s.errorBody(t, r)
		if _, ok := s.getApproval(t, u.RequestID); ok {
			t.Errorf("a refused upload with %s was stored", c.what)
		}
	}
	u := s.newUpload(t, m)
	c, _ := time.Parse(time.RFC3339, u.CreatedAt)
	u.ExpiresAt = c.Add(time.Duration(cockpitapi.ApprovalMaxTTLSeconds) * time.Second).Format(time.RFC3339)
	wantStatus(t, s.postUpload(t, s.admin, u), http.StatusCreated, "an upload with exactly the longest lifetime")
}

// (7) A fourth pending request of one machine is 409; the eleventh in an hour
// is 429 with Retry-After. A retry counts for neither.
func (s *suite) caseApprovalLimits(t testT) {
	person := s.needPerson(t)
	m := s.uniq("apm")
	var made []cockpitapi.ApprovalUpload
	upload := func() {
		u := s.newUpload(t, m)
		s.uploadNew(t, u)
		made = append(made, u)
	}
	for i := 0; i < cockpitapi.ApprovalMaxPendingPerMachine; i++ {
		upload()
	}
	fourth := s.newUpload(t, m)
	wantStatus(t, s.postUpload(t, s.admin, fourth), http.StatusConflict, "one pending request more than the limit")
	wantStatus(t, s.postUpload(t, s.admin, made[0]), http.StatusOK, "a retry of a held request at the pending limit")
	if _, ok := s.getApproval(t, fourth.RequestID); ok {
		t.Errorf("the refused fourth pending request was stored")
	}
	denyAll := func() {
		for _, u := range made {
			if s.stateOf(t, u.RequestID) == cockpitapi.ApprovalStatePending {
				wantStatus(t, s.denyRaw(t, "", u.RequestID, person), http.StatusOK, "deny")
			}
		}
	}
	denyAll()
	for len(made) < cockpitapi.ApprovalMaxPerHour {
		upload()
		if pending := len(made) % cockpitapi.ApprovalMaxPendingPerMachine; pending == 0 {
			denyAll()
		}
	}
	denyAll()
	wantStatus(t, s.postUpload(t, s.admin, made[0]), http.StatusOK, "a retry of a held request at the hourly limit")
	over := s.newUpload(t, m)
	r := s.postUpload(t, s.admin, over)
	wantStatus(t, r, http.StatusTooManyRequests, "one upload more than the hourly limit")
	if r.Status == http.StatusTooManyRequests {
		if n, err := strconv.Atoi(r.Header.Get("Retry-After")); err != nil || n < 1 || n > 3600 {
			t.Errorf("a 429 with Retry-After %q, want whole seconds from 1 to 3600", r.Header.Get("Retry-After"))
		}
		s.errorBody(t, r)
	}
	if _, ok := s.getApproval(t, over.RequestID); ok {
		t.Errorf("the refused upload over the hourly limit was stored")
	}
}

// (8) A status comes from the request's own machine, and moves it only as the
// table allows.
func (s *suite) caseApprovalStatus(t testT) {
	person := s.needPerson(t)
	// With the typed stream, a status that moves the request publishes an
	// approvals event and a retry publishes none.
	var conn *streamConn
	if s.has(cockpitapi.CapabilityStreamTyped) {
		conn = s.openApprovalsStream(t)
	}
	u := s.newUpload(t, s.machineID)
	s.machineUpload(t, u)
	wantStatus(t, s.approveRaw(t, "", u.RequestID, person), http.StatusOK, "approve")
	applied := machineStatus(cockpitapi.ApprovalStateApplied, "")
	wantStatus(t, s.statusRaw(t, s.read, u.RequestID, applied), http.StatusForbidden, "a status with the read token")
	wantStatus(t, s.doRaw(t, "", http.MethodPost, approvalPath(u.RequestID, cockpitapi.ApprovalsStatusSuffix), mustJSON(t, applied), person), http.StatusForbidden, "a status with a session")
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, machineStatus(cockpitapi.ApprovalStateRejected, "")), http.StatusBadRequest, "rejected without the check")
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, machineStatus(cockpitapi.ApprovalStateConsumed, "")), http.StatusConflict, "consumed before applied")
	if conn != nil {
		approvalsEvent(conn, u.RequestID, 5*time.Second) // the upload's and the approval's, held by the wake case
		conn.settle()
	}
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, applied), http.StatusNoContent, "applied from its own machine")
	if conn != nil {
		if _, ok := approvalsEvent(conn, u.RequestID, 5*time.Second); !ok {
			t.Errorf("a status that moved the request published no %s event within 5s", cockpitapi.StreamEventApprovals)
		}
		conn.settle()
	}
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, applied), http.StatusNoContent, "applied again (a retry)")
	if conn != nil {
		if _, ok := approvalsEvent(conn, u.RequestID, 1500*time.Millisecond); ok {
			t.Errorf("a status equal to the state (a retry) published an %s event", cockpitapi.StreamEventApprovals)
		}
	}
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, machineStatus(cockpitapi.ApprovalStateConsumed, "")), http.StatusNoContent, "consumed")
	wantStatus(t, s.statusRaw(t, s.machine, u.RequestID, applied), http.StatusConflict, "applied after consumed")
	a, _ := s.getApproval(t, u.RequestID)
	var states []string
	for _, st := range a.MachineStatus {
		states = append(states, st.State)
	}
	if a.State != cockpitapi.ApprovalStateConsumed || !slices.Equal(states, []string{cockpitapi.ApprovalStateApplied, cockpitapi.ApprovalStateConsumed}) {
		t.Errorf("after applied, a retry and consumed: state %q, machine_status %v", a.State, states)
	}
	wantStatus(t, s.statusRaw(t, s.machine, randHex(t, 16), applied), http.StatusNotFound, "a status for a request the server does not hold")

	// The admin token reports no status (ADR-0008 A11): a status "denied" would
	// let a bearer token decide a pending request.
	other := s.newUpload(t, s.uniq("apm-other"))
	s.uploadNew(t, other)
	wantStatus(t, s.statusRaw(t, s.admin, other.RequestID, machineStatus(cockpitapi.ApprovalStateDenied, "")), http.StatusForbidden, "a status denied from the admin tier")
	if st := s.stateOf(t, other.RequestID); st != cockpitapi.ApprovalStatePending {
		t.Errorf("a refused admin status moved a pending request to %q", st)
	}
	wantStatus(t, s.approveRaw(t, "", other.RequestID, person), http.StatusOK, "approve")
	wantStatus(t, s.statusRaw(t, s.machine, other.RequestID, machineStatus(cockpitapi.ApprovalStateRejected, "V1")), http.StatusForbidden, "a status from another machine")
	wantStatus(t, s.statusRaw(t, s.admin, other.RequestID, machineStatus(cockpitapi.ApprovalStateRejected, "V1")), http.StatusForbidden, "a status from the admin tier")
	if a, _ := s.getApproval(t, other.RequestID); a.State != cockpitapi.ApprovalStateApproved || len(a.MachineStatus) != 0 {
		t.Errorf("refused statuses changed the request: state %q, machine_status %+v", a.State, a.MachineStatus)
	}
}

// The machine reports every move the table gives it: pending to expired,
// approved to rejected with the check, applied to expired (pending to denied is
// in the binding case). After a final state, every other status is 409 and the
// same one changes nothing; the first check of a rejection stands.
func (s *suite) caseApprovalMachineMoves(t testT) {
	person := s.needPerson(t)
	states := func(a cockpitapi.Approval) []string {
		var out []string
		for _, st := range a.MachineStatus {
			out = append(out, st.State)
		}
		return out
	}
	// With the typed stream, every status below that moves a request publishes
	// an approvals event (the upload's and the approve's are let pass first).
	var conn *streamConn
	if s.has(cockpitapi.CapabilityStreamTyped) {
		conn = s.openApprovalsStream(t)
	}
	before := func(id string) {
		if conn != nil {
			approvalsEvent(conn, id, 5*time.Second)
			conn.settle()
		}
	}
	moved := func(id, what string) {
		if conn != nil {
			if _, ok := approvalsEvent(conn, id, 5*time.Second); !ok {
				t.Errorf("the status %s published no %s event within 5s", what, cockpitapi.StreamEventApprovals)
			}
		}
	}

	// pending -> expired: the machine's clock reached the expiry first.
	r2 := s.newUpload(t, s.machineID)
	s.machineUpload(t, r2)
	before(r2.RequestID)
	wantStatus(t, s.statusRaw(t, s.machine, r2.RequestID, machineStatus(cockpitapi.ApprovalStateExpired, "")), http.StatusNoContent, "pending to expired, from the machine")
	moved(r2.RequestID, "pending to expired")
	if a, _ := s.getApproval(t, r2.RequestID); a.State != cockpitapi.ApprovalStateExpired || !slices.Equal(states(a), []string{cockpitapi.ApprovalStateExpired}) || a.DecidedAt == "" {
		t.Errorf("after the machine's expired: state %q, machine_status %v, decided_at %q", a.State, states(a), a.DecidedAt)
	}
	for _, st := range []string{cockpitapi.ApprovalStateApplied, cockpitapi.ApprovalStateConsumed, cockpitapi.ApprovalStateDenied} {
		wantStatus(t, s.statusRaw(t, s.machine, r2.RequestID, machineStatus(st, "")), http.StatusConflict, "a status "+st+" after expired")
	}
	wantStatus(t, s.statusRaw(t, s.machine, r2.RequestID, machineStatus(cockpitapi.ApprovalStateRejected, "V1")), http.StatusConflict, "a status rejected after expired")
	wantStatus(t, s.statusRaw(t, s.machine, r2.RequestID, machineStatus(cockpitapi.ApprovalStateExpired, "")), http.StatusNoContent, "expired again (a retry)")
	wantStatus(t, s.statusRaw(t, s.machine, r2.RequestID, machineStatus(cockpitapi.ApprovalStatePending, "")), http.StatusBadRequest, "a status that names pending")
	wantStatus(t, s.postUpload(t, s.machine, r2), http.StatusOK, "the same upload again after the request ended")
	if a, _ := s.getApproval(t, r2.RequestID); a.State != cockpitapi.ApprovalStateExpired || len(a.MachineStatus) != 1 {
		t.Errorf("refused statuses or a retry changed an expired request: state %q, machine_status %v", a.State, states(a))
	}

	// approved -> rejected, with the check that failed; a second rejection
	// with another check changes nothing.
	r3 := s.newUpload(t, s.machineID)
	s.machineUpload(t, r3)
	wantStatus(t, s.approveRaw(t, "", r3.RequestID, person), http.StatusOK, "approve")
	before(r3.RequestID)
	wantStatus(t, s.statusRaw(t, s.machine, r3.RequestID, machineStatus(cockpitapi.ApprovalStateRejected, "V5")), http.StatusNoContent, "approved to rejected(V5), from the machine")
	moved(r3.RequestID, "approved to rejected")
	wantStatus(t, s.statusRaw(t, s.machine, r3.RequestID, machineStatus(cockpitapi.ApprovalStateRejected, "V3")), http.StatusNoContent, "rejected again with another check (a retry)")
	if a, _ := s.getApproval(t, r3.RequestID); a.State != cockpitapi.ApprovalStateRejected || len(a.MachineStatus) != 1 || a.MachineStatus[0].Check != "V5" {
		t.Errorf("after rejected(V5) and rejected(V3): state %q, machine_status %+v; want rejected, one status, check V5 (the first check stands)", a.State, a.MachineStatus)
	}

	// approved -> applied -> expired: the token lapsed unused.
	r4 := s.newUpload(t, s.machineID)
	s.machineUpload(t, r4)
	wantStatus(t, s.approveRaw(t, "", r4.RequestID, person), http.StatusOK, "approve")
	before(r4.RequestID)
	wantStatus(t, s.statusRaw(t, s.machine, r4.RequestID, machineStatus(cockpitapi.ApprovalStateApplied, "")), http.StatusNoContent, "approved to applied")
	moved(r4.RequestID, "approved to applied")
	if conn != nil {
		conn.settle()
	}
	wantStatus(t, s.statusRaw(t, s.machine, r4.RequestID, machineStatus(cockpitapi.ApprovalStateExpired, "")), http.StatusNoContent, "applied to expired, from the machine")
	moved(r4.RequestID, "applied to expired")
	if a, _ := s.getApproval(t, r4.RequestID); a.State != cockpitapi.ApprovalStateExpired || !slices.Equal(states(a), []string{cockpitapi.ApprovalStateApplied, cockpitapi.ApprovalStateExpired}) {
		t.Errorf("after applied and expired: state %q, machine_status %v", a.State, states(a))
	}
}

// A challenge is on one request only: an upload that carries the Challenge of
// a request the server holds, under another id, is 409, for the same machine
// or another, and is not stored.
func (s *suite) caseApprovalChallengeOnce(t testT) {
	m := s.uniq("apm")
	held := s.newUpload(t, m)
	s.uploadNew(t, held)
	for what, machine := range map[string]string{"the same machine": m, "another machine": s.uniq("apm-other")} {
		copied := s.newUpload(t, machine)
		copied.Challenge = held.Challenge
		copied.CommandText = "git status"
		r := s.postUpload(t, s.admin, copied)
		wantStatus(t, r, http.StatusConflict, "an upload, for "+what+", with the challenge of a held request")
		s.errorBody(t, r)
		if _, ok := s.getApproval(t, copied.RequestID); ok {
			t.Errorf("an upload for %s with a held challenge was stored", what)
		}
	}
}

// (9) The stream carries an approvals wake whose data holds only the id.
func (s *suite) caseApprovalWake(t testT) {
	person := s.needPerson(t)
	conn := s.openApprovalsStream(t)
	u := s.newUpload(t, s.uniq("apm"))
	u.CommandText = "git push --force origin wake-secret-" + s.run
	s.uploadNew(t, u)
	deadline := time.Now().Add(5 * time.Second)
	var seen []sseEvent
	for {
		ev, ok := conn.next(deadline)
		if !ok {
			t.Fatalf("no %s event for the upload within 5s (read %v)", cockpitapi.StreamEventApprovals, eventNames(seen))
		}
		seen = append(seen, ev)
		if ev.Event != cockpitapi.StreamEventApprovals || eventDataID(ev) != u.RequestID {
			continue
		}
		var d cockpitapi.StreamEventData
		dec := json.NewDecoder(strings.NewReader(ev.Data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&d); err != nil {
			t.Errorf("the %s event data %q is not {\"id\": ...} alone: %v", ev.Event, ev.Data, err)
		}
		if strings.Contains(ev.Data, "wake-secret") || strings.Contains(ev.Data, u.MachineID) {
			t.Errorf("the %s event carries content: %q", ev.Event, ev.Data)
		}
		if ev.HasID && ev.ID == u.RequestID {
			t.Errorf("the SSE id is the request id; it is the stream's cursor")
		}
		break
	}
	// A decision publishes the event too.
	conn.settle()
	wantStatus(t, s.approveRaw(t, "", u.RequestID, person), http.StatusOK, "approve")
	if _, ok := approvalsEvent(conn, u.RequestID, 5*time.Second); !ok {
		t.Errorf("an approve published no %s event within 5s", cockpitapi.StreamEventApprovals)
	}
	// So does a deny (an admin upload for an id of its own: no machine upload).
	d := s.newUpload(t, s.uniq("apm"))
	s.uploadNew(t, d)
	approvalsEvent(conn, d.RequestID, 5*time.Second) // the upload's, held above
	conn.settle()
	wantStatus(t, s.denyRaw(t, "", d.RequestID, person), http.StatusOK, "deny")
	if _, ok := approvalsEvent(conn, d.RequestID, 5*time.Second); !ok {
		t.Errorf("a deny published no %s event within 5s", cockpitapi.StreamEventApprovals)
	}
}

// (10) An enrolment is the machine's own, and is completed once, by a person.
func (s *suite) caseEnrolment(t testT) {
	person := s.needPerson(t)
	cookieOnly, _ := s.signedIn(t)
	in := s.newIntent(t, s.machineID)
	post := func(token string, v cockpitapi.EnrolmentIntent) rawResp { return s.postIntent(t, token, v) }
	notHeld := func(id, what string) {
		if r := s.doRaw(t, s.read, http.MethodGet, enrolmentPath(id, ""), nil, nil); r.Status != http.StatusNotFound {
			t.Errorf("%s was stored (GET: %d)", what, r.Status)
		}
	}
	wantStatus(t, post(s.read, in), http.StatusForbidden, "an enrolment intent with the read token")
	wantStatus(t, post(s.admin, s.newIntent(t, s.uniq("apm-admin"))), http.StatusForbidden, "an enrolment intent with the admin token")
	wantStatus(t, post(s.machine, s.newIntent(t, s.uniq("apm-other"))), http.StatusForbidden, "an enrolment intent for another machine")
	far := s.newIntent(t, s.machineID)
	c0 := time.Now().UTC().Truncate(time.Second).Add(50 * 365 * 24 * time.Hour)
	far.CreatedAt, far.ExpiresAt = c0.Format(time.RFC3339), c0.Add(time.Minute).Format(time.RFC3339)
	wantStatus(t, post(s.machine, far), http.StatusBadRequest, "an enrolment intent with times far in the future")
	notHeld(far.EnrolmentID, "an intent with times far in the future")
	first := post(s.machine, in)
	if first.Status == http.StatusConflict {
		t.Fatalf("the conformance machine already has an open enrolment (EnrolmentMaxOpenPerMachine is %d); one this suite made expires within a minute: wait, or use a fresh server", cockpitapi.EnrolmentMaxOpenPerMachine)
	}
	wantStatus(t, first, http.StatusCreated, "an enrolment intent for its own machine")
	wantStatus(t, post(s.machine, in), http.StatusOK, "the same intent again (a retry)")
	changed := in
	changed.Label = "changed"
	wantStatus(t, post(s.machine, changed), http.StatusConflict, "a held enrolment id with another body")
	second := s.newIntent(t, s.machineID)
	wantStatus(t, post(s.machine, second), http.StatusConflict, "a second open enrolment of the machine")
	notHeld(second.EnrolmentID, "a second open enrolment")

	// The completion carries no transports: it is stored and returned as [].
	done := s.newCompletion(t)
	done.Transports = nil
	var body map[string]any
	mustUnmarshal(t, mustJSON(t, done), &body)
	delete(body, "transports")
	done.Transports = []string{}
	complete := func(token string, hdr map[string]string) rawResp {
		return s.doRaw(t, token, http.MethodPost, enrolmentPath(in.EnrolmentID, cockpitapi.EnrolmentsCompleteSuffix), mustJSON(t, body), hdr)
	}
	for _, try := range []struct {
		what   string
		token  string
		hdr    map[string]string
		status int
	}{
		{"no credential", "", nil, http.StatusUnauthorized},
		{"the read token", s.read, nil, http.StatusForbidden},
		{"the machine token", s.machine, nil, http.StatusForbidden},
		{"the admin token", s.admin, nil, http.StatusForbidden},
		{"a session with no Origin", "", cookieOnly, http.StatusForbidden},
	} {
		wantStatus(t, complete(try.token, try.hdr), try.status, "enrolment complete with "+try.what)
	}
	wantStatus(t, complete("", person), http.StatusOK, "enrolment complete by a person")
	wantStatus(t, complete("", person), http.StatusConflict, "a second enrolment complete")
	r := s.doRaw(t, s.read, http.MethodGet, enrolmentPath(in.EnrolmentID, ""), nil, nil)
	var e cockpitapi.Enrolment
	if r.Status == http.StatusOK {
		mustUnmarshal(t, r.Body, &e)
	}
	if e.State != cockpitapi.EnrolmentCompleted || e.EnrolmentIntent != in || e.Completion == nil || !reflect.DeepEqual(*e.Completion, done) || e.CompletedAt == "" {
		t.Errorf("a completed enrolment reads %+v, want the intent and the completion as sent, transports []", e)
	}
	if !strings.Contains(string(r.Body), `"transports":[]`) {
		t.Errorf("a completion sent without transports reads %s, want \"transports\":[]", clip(r.Body))
	}

	// Neither challenge of an enrolment is used again, by any other enrolment.
	for what, f := range map[string]func(x *cockpitapi.EnrolmentIntent){
		"the registration challenge of another enrolment": func(x *cockpitapi.EnrolmentIntent) { x.RegChallenge = in.RegChallenge },
		"its proof challenge as a registration challenge": func(x *cockpitapi.EnrolmentIntent) { x.RegChallenge = in.PopChallenge },
		"its registration challenge as a proof challenge": func(x *cockpitapi.EnrolmentIntent) { x.PopChallenge = in.RegChallenge },
	} {
		again := s.newIntent(t, s.machineID)
		f(&again)
		wantStatus(t, post(s.machine, again), http.StatusConflict, "an enrolment intent with "+what)
		notHeld(again.EnrolmentID, "an intent with "+what)
	}
}

// (11) The list filters by machine and state, newest first, within its limit.
func (s *suite) caseApprovalList(t testT) {
	person := s.needPerson(t)
	m := s.uniq("apm")
	a, b, c := s.newUpload(t, m), s.newUpload(t, m), s.newUpload(t, m)
	for _, u := range []cockpitapi.ApprovalUpload{a, b, c} {
		s.uploadNew(t, u)
	}
	s.uploadNew(t, s.newUpload(t, s.uniq("apm-other")))
	wantStatus(t, s.denyRaw(t, "", a.RequestID, person), http.StatusOK, "deny")
	wantStatus(t, s.approveRaw(t, "", b.RequestID, person), http.StatusOK, "approve")
	for _, q := range []struct {
		what  string
		query url.Values
		want  []string
	}{
		{"one machine's requests", url.Values{cockpitapi.QueryMachineID: {m}}, []string{c.RequestID, b.RequestID, a.RequestID}},
		{"one machine's, all", url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryState: {cockpitapi.ApprovalListAll}}, []string{c.RequestID, b.RequestID, a.RequestID}},
		{"pending", url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryState: {cockpitapi.ApprovalListPending}}, []string{c.RequestID}},
		{"decided", url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryState: {cockpitapi.ApprovalListDecided}}, []string{b.RequestID, a.RequestID}},
		{"a limit of 2", url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryLimit: {"2"}}, []string{c.RequestID, b.RequestID}},
		{"the largest limit", url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryLimit: {strconv.Itoa(cockpitapi.ApprovalListMaxLimit)}}, []string{c.RequestID, b.RequestID, a.RequestID}},
	} {
		r, got := s.listApprovals(t, q.query)
		if r.Status != http.StatusOK || !slices.Equal(requestIDs(got), q.want) {
			t.Errorf("list %s: status %d, %v, want %v (newest first)", q.what, r.Status, requestIDs(got), q.want)
		}
	}
	for what, q := range map[string]url.Values{
		"a limit of 0":              {cockpitapi.QueryLimit: {"0"}},
		"a limit over the most":     {cockpitapi.QueryLimit: {strconv.Itoa(cockpitapi.ApprovalListMaxLimit + 1)}},
		"a limit that is no number": {cockpitapi.QueryLimit: {"ten"}},
		"an unknown state":          {cockpitapi.QueryState: {"open"}},
		"a malformed machine id":    {cockpitapi.QueryMachineID: {".."}},
	} {
		r, _ := s.listApprovals(t, q)
		wantStatus(t, r, http.StatusBadRequest, "a list with "+what)
	}
	if r, _ := s.listApprovals(t, nil); r.Status != http.StatusOK {
		t.Errorf("a list with no query: status %d", r.Status)
	}
}

// A pending request expires by the server's clock: it reads expired, it can no
// longer be decided, and it leaves the pending list. An open enrolment too.
func (s *suite) caseApprovalExpiry(t testT) {
	person := s.needPerson(t)
	m := s.uniq("apm")
	u := s.newUpload(t, m)
	now := time.Now().UTC().Truncate(time.Second)
	u.CreatedAt, u.ExpiresAt = now.Add(-time.Second).Format(time.RFC3339), now.Add(2*time.Second).Format(time.RFC3339)
	s.uploadNew(t, u)
	in := s.newIntent(t, s.machineID)
	in.CreatedAt, in.ExpiresAt = u.CreatedAt, u.ExpiresAt
	wantStatus(t, s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteApprovalEnrolments, mustJSON(t, in), nil), http.StatusCreated, "an enrolment intent")
	deadline := time.Now().Add(10 * time.Second)
	var a cockpitapi.Approval
	for {
		a, _ = s.getApproval(t, u.RequestID)
		if a.State != cockpitapi.ApprovalStatePending || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond) // polling a deadline, not synchronising
	}
	if a.State != cockpitapi.ApprovalStateExpired || !sameInstant(a.DecidedAt, u.ExpiresAt) {
		t.Fatalf("a request past its expiry reads state %q, decided_at %q, want expired at %s", a.State, a.DecidedAt, u.ExpiresAt)
	}
	wantStatus(t, s.approveRaw(t, "", u.RequestID, person), http.StatusConflict, "approve an expired request")
	wantStatus(t, s.denyRaw(t, "", u.RequestID, person), http.StatusConflict, "deny an expired request")
	if _, got := s.listApprovals(t, url.Values{cockpitapi.QueryMachineID: {m}, cockpitapi.QueryState: {cockpitapi.ApprovalListPending}}); len(got) != 0 {
		t.Errorf("an expired request is in the pending list")
	}
	wantStatus(t, s.doRaw(t, "", http.MethodPost, enrolmentPath(in.EnrolmentID, cockpitapi.EnrolmentsCompleteSuffix), mustJSON(t, s.newCompletion(t)), person), http.StatusConflict, "complete an expired enrolment")
}

// uploadBody is u as JSON with key removed (remove) or set to value.
func uploadBody(t testT, u cockpitapi.ApprovalUpload, key string, value any, remove bool) []byte {
	t.Helper()
	var obj map[string]any
	mustUnmarshal(t, mustJSON(t, u), &obj)
	if remove {
		delete(obj, key)
	} else {
		obj[key] = value
	}
	return mustJSON(t, obj)
}

// (1.10) An upload whose RPID or CredentialIDs breaks its rule is 400 at the
// shape step and nothing is stored, on the admin tier and on the machine tier.
// Values exactly at the limits are accepted.
func (s *suite) caseApprovalHintRefusals(t testT) {
	m := s.uniq("apm")
	ids := func(n, size int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = randB64(t, size)
		}
		return out
	}
	set := func(f func(u *cockpitapi.ApprovalUpload)) func(cockpitapi.ApprovalUpload) []byte {
		return func(u cockpitapi.ApprovalUpload) []byte { f(&u); return mustJSON(t, u) }
	}
	for _, c := range []struct {
		what string
		body func(u cockpitapi.ApprovalUpload) []byte
	}{
		{"no credential_ids key", func(u cockpitapi.ApprovalUpload) []byte { return uploadBody(t, u, "credential_ids", nil, true) }},
		{"credential_ids null", func(u cockpitapi.ApprovalUpload) []byte { return uploadBody(t, u, "credential_ids", nil, false) }},
		{"an empty credential_ids list", set(func(u *cockpitapi.ApprovalUpload) { u.CredentialIDs = []string{} })},
		{"one credential id more than the limit", set(func(u *cockpitapi.ApprovalUpload) { u.CredentialIDs = ids(cockpitapi.ApprovalMaxCredentialIDs+1, 16) })},
		{"a padded credential id", set(func(u *cockpitapi.ApprovalUpload) {
			u.CredentialIDs[1] = base64.URLEncoding.EncodeToString([]byte{0x01, 0x02, 0x03, 0x04})
		})},
		{"a credential id in the standard alphabet, not base64url", set(func(u *cockpitapi.ApprovalUpload) {
			u.CredentialIDs[1] = base64.RawStdEncoding.EncodeToString([]byte{0xfb, 0xff, 0xfe, 0x01})
		})},
		{"an empty credential id", set(func(u *cockpitapi.ApprovalUpload) { u.CredentialIDs[1] = "" })},
		{"a credential id one byte over the limit", set(func(u *cockpitapi.ApprovalUpload) {
			u.CredentialIDs[1] = randB64(t, cockpitapi.ApprovalMaxCredentialIDBytes+1)
		})},
		{"two equal credential ids", set(func(u *cockpitapi.ApprovalUpload) { u.CredentialIDs[1] = u.CredentialIDs[0] })},
		{"no rp_id key", func(u cockpitapi.ApprovalUpload) []byte { return uploadBody(t, u, "rp_id", nil, true) }},
		{"an rp_id with a capital letter", set(func(u *cockpitapi.ApprovalUpload) { u.RPID = "Conformance.example.test" })},
		{"an rp_id that is a URL", set(func(u *cockpitapi.ApprovalUpload) { u.RPID = "https://" + confRPID })},
		{"an rp_id one byte over the limit", set(func(u *cockpitapi.ApprovalUpload) { u.RPID = strings.Repeat("a", cockpitapi.ApprovalMaxRPIDBytes+1) })},
	} {
		u := s.newUpload(t, m)
		r := s.doRaw(t, s.admin, http.MethodPost, cockpitapi.RouteApprovals, c.body(u), nil)
		wantStatus(t, r, http.StatusBadRequest, "an upload with "+c.what)
		s.errorBody(t, r)
		if _, ok := s.getApproval(t, u.RequestID); ok {
			t.Errorf("a refused upload with %s was stored", c.what)
		}
	}
	// The machine tier is held to the same rule; a refusal counts for nothing.
	own := s.newUpload(t, s.machineID)
	r := s.doRaw(t, s.machine, http.MethodPost, cockpitapi.RouteApprovals, uploadBody(t, own, "credential_ids", nil, true), nil)
	wantStatus(t, r, http.StatusBadRequest, "a machine upload with no credential_ids key")
	if _, ok := s.getApproval(t, own.RequestID); ok {
		t.Errorf("a refused machine upload with no credential_ids was stored")
	}

	at := s.newUpload(t, m)
	at.CredentialIDs = ids(cockpitapi.ApprovalMaxCredentialIDs, 16)
	at.CredentialIDs[0] = randB64(t, cockpitapi.ApprovalMaxCredentialIDBytes)
	at.CredentialIDs[1] = randB64(t, 1)
	at.RPID = strings.Repeat("a", cockpitapi.ApprovalMaxRPIDBytes)
	wantStatus(t, s.postUpload(t, s.admin, at), http.StatusCreated, "an upload with the most credential ids, the longest and the shortest one, and the longest rp_id")
}

// (1.10) RPID and CredentialIDs come back exactly as sent, the list in the
// order sent, from the upload's reply, the single read and the list. A retry is
// equal only with the same values: another RPID or other CredentialIDs under a
// held id is 409 and changes nothing.
func (s *suite) caseApprovalHintsKept(t testT) {
	m := s.uniq("apm")
	u := s.newUpload(t, m)
	u.CredentialIDs = []string{randB64(t, 16), randB64(t, 64), randB64(t, 1), randB64(t, 32)}
	slices.SortFunc(u.CredentialIDs, func(a, b string) int { return strings.Compare(b, a) }) // descending: a server that sorts them fails
	u.RPID = "sub-1.conformance.example.test"
	same := func(where string, a cockpitapi.Approval) {
		if a.RPID != u.RPID || !slices.Equal(a.CredentialIDs, u.CredentialIDs) {
			t.Errorf("%s carries rp_id %q, credential_ids %q; want %q, %q as sent", where, a.RPID, a.CredentialIDs, u.RPID, u.CredentialIDs)
		}
	}
	same("the upload's reply", s.uploadNew(t, u))
	if a, ok := s.getApproval(t, u.RequestID); ok {
		same("the single read", a)
	}
	_, list := s.listApprovals(t, url.Values{cockpitapi.QueryMachineID: {m}})
	if len(list) != 1 {
		t.Fatalf("the list of a machine with one request holds %d", len(list))
	}
	same("the list", list[0])

	wantStatus(t, s.postUpload(t, s.admin, u), http.StatusOK, "the same upload again (a retry)")
	for _, c := range []struct {
		what string
		f    func(x *cockpitapi.ApprovalUpload)
	}{
		{"one credential id fewer", func(x *cockpitapi.ApprovalUpload) { x.CredentialIDs = x.CredentialIDs[1:] }},
		{"one credential id more", func(x *cockpitapi.ApprovalUpload) { x.CredentialIDs = append(x.CredentialIDs, randB64(t, 16)) }},
		{"the credential ids in another order", func(x *cockpitapi.ApprovalUpload) { slices.Reverse(x.CredentialIDs) }},
		{"another rp_id", func(x *cockpitapi.ApprovalUpload) { x.RPID = confRPID }},
	} {
		changed := u
		changed.CredentialIDs = slices.Clone(u.CredentialIDs)
		c.f(&changed)
		wantStatus(t, s.postUpload(t, s.admin, changed), http.StatusConflict, "an upload with a held id and "+c.what)
	}
	if a, ok := s.getApproval(t, u.RequestID); ok {
		same("the request after refused changes", a)
	}
}

// (1.10) The server checks RPID and CredentialIDs against nothing: an upload
// whose credential ids no enrolment holds is stored, and an approval whose
// assertion names a credential that is not in the list is stored as sent. Only
// the machine decides (checks V1 to V10).
func (s *suite) caseApprovalHintsNotTrusted(t testT) {
	person := s.needPerson(t)
	u := s.newUpload(t, s.uniq("apm"))
	u.RPID = "elsewhere.example.test"
	s.uploadNew(t, u)
	as := s.newAssertion(t)
	if slices.Contains(u.CredentialIDs, as.CredentialID) {
		t.Fatalf("the random assertion's credential id is in the list")
	}
	wantStatus(t, s.doRaw(t, "", http.MethodPost, approvalPath(u.RequestID, cockpitapi.ApprovalsApproveSuffix), mustJSON(t, as), person), http.StatusOK, "approve with a credential that is not in the request's list")
	a, _ := s.getApproval(t, u.RequestID)
	if a.State != cockpitapi.ApprovalStateApproved || a.Assertion == nil || *a.Assertion != as || !slices.Equal(a.CredentialIDs, u.CredentialIDs) {
		t.Errorf("after an approval with an unlisted credential the request reads state %q, assertion %+v, credential_ids %q; want approved, the assertion as sent, the list unchanged", a.State, a.Assertion, a.CredentialIDs)
	}
}
