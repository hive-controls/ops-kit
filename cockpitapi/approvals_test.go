package cockpitapi

import (
	"encoding/base64"
	"strings"
	"testing"
)

// b64 is the unpadded base64url of n bytes counting up from start.
func b64(start byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// goldenApprovalValues are the approval values of the golden cases, and a valid
// value of each body for the rule tests below.
func goldenApprovalValues() (ApprovalUpload, ApprovalAssertion, ApprovalStatus, EnrolmentIntent, EnrolmentCompletion) {
	upload := ApprovalUpload{
		ApprovalCode: "0a1b2c3d", Challenge: b64(0, ApprovalChallengeBytes),
		CommandDigest: strings.Repeat("ab", 32), CommandText: "git push --force origin feature",
		CreatedAt: "2026-01-02T03:04:05Z", CredentialIDs: []string{b64(3, 16), b64(10, 32)}, ExpiresAt: "2026-01-02T03:09:05Z",
		Folder: "src/app", Harness: "claude", MachineID: "m1", RepoName: "example-repo",
		RequestID: strings.Repeat("0f", 16), RPID: "cockpit.example.test", Rules: []ApprovalRule{{RuleID: "git-force-push", Words: "force push"}},
		SessionHint: "1a2b3c4d",
	}
	assertion := ApprovalAssertion{AuthenticatorData: b64(1, 37), ClientDataJSON: b64(2, 120), CredentialID: b64(3, 16), Signature: b64(4, 64), UserHandle: b64(5, 16)}
	status := ApprovalStatus{At: "2026-01-02T03:05:01Z", State: ApprovalStateApplied}
	intent := EnrolmentIntent{
		CreatedAt: "2026-01-02T03:04:05Z", EnrolmentID: strings.Repeat("e1", 16), ExpiresAt: "2026-01-02T03:14:05Z",
		Label: "workstation-a", MachineID: "m1", PopChallenge: b64(6, ApprovalChallengeBytes), RPID: "cockpit.example.test",
		RegChallenge: b64(7, ApprovalChallengeBytes),
	}
	completion := EnrolmentCompletion{ClientDataJSON: b64(8, 100), CredentialID: b64(3, 16), Proof: assertion, PublicKeyAlg: ApprovalAlgES256,
		PublicKeySPKI: b64(9, 91), Transports: []string{"internal", "hybrid"}}
	return upload, assertion, status, intent, completion
}

// TestApprovalMoves pins the table of moves (approvals.go): exactly these nine,
// and no move back to pending or out of a final state.
func TestApprovalMoves(t *testing.T) {
	states := []string{ApprovalStatePending, ApprovalStateApproved, ApprovalStateDenied, ApprovalStateApplied,
		ApprovalStateConsumed, ApprovalStateExpired, ApprovalStateRejected}
	allowed := map[[3]string]bool{
		{"pending", "approved", "person"}: true, {"pending", "denied", "person"}: true,
		{"pending", "denied", "machine"}: true, {"pending", "expired", "time"}: true, {"pending", "expired", "machine"}: true,
		{"approved", "applied", "machine"}: true, {"approved", "rejected", "machine"}: true,
		{"applied", "consumed", "machine"}: true, {"applied", "expired", "machine"}: true,
	}
	n := 0
	for _, from := range states {
		for _, to := range states {
			for _, by := range []string{ApprovalByPerson, ApprovalByMachine, ApprovalByTime, ""} {
				want := allowed[[3]string{from, to, by}]
				if got := ApprovalMoveAllowed(from, to, by); got != want {
					t.Errorf("ApprovalMoveAllowed(%s, %s, %s) = %v, want %v", from, to, by, got, want)
				}
				if want {
					n++
				}
				if to == ApprovalStatePending && ApprovalMoveAllowed(from, to, by) {
					t.Errorf("a request returns to pending from %s", from)
				}
			}
		}
	}
	if n != 9 {
		t.Errorf("%d moves, want 9", n)
	}
	for _, final := range []string{ApprovalStateDenied, ApprovalStateConsumed, ApprovalStateExpired, ApprovalStateRejected} {
		for _, to := range states {
			for _, by := range []string{ApprovalByPerson, ApprovalByMachine, ApprovalByTime} {
				if ApprovalMoveAllowed(final, to, by) {
					t.Errorf("%s is final, but moves to %s by %s", final, to, by)
				}
			}
		}
	}
}

func TestApprovalCommandTextOK(t *testing.T) {
	for _, ok := range []string{"x", " ", "git push --force origin main", "~!@#$%^&*()_+{}|:\"<>?`-=[]\\;',./", strings.Repeat("a", ApprovalMaxCommandBytes)} {
		if !ApprovalCommandTextOK(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", ApprovalMaxCommandBytes+1), "a\tb", "a\nb", "a\rb", "\x00", "\x1f", "\x7f", "caf\u00e9", "a\u202eb", "\u0440ush", "a\u200bb"} {
		if ApprovalCommandTextOK(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestApprovalBodiesValidate pins the shape rules: the golden values pass, and
// each named change makes Validate fail on the named field.
func TestApprovalBodiesValidate(t *testing.T) {
	upload, assertion, status, intent, completion := goldenApprovalValues()
	for name, v := range map[string]interface{ Validate() error }{
		"upload": upload, "assertion": assertion, "status": status, "intent": intent, "completion": completion,
		"deny": ApprovalDenyRequest{}, "deny-reason": ApprovalDenyRequest{Reason: "nicht jetzt, \u00e9t\u00e9"},
		"rejected":       ApprovalStatus{At: "2026-01-02T03:05:01Z", Check: "V10", State: ApprovalStateRejected},
		"root folder":    func() ApprovalUpload { u := upload; u.Folder = ""; return u }(),
		"max ttl":        func() ApprovalUpload { u := upload; u.ExpiresAt = "2026-01-02T03:19:05Z"; return u }(),
		"no user handle": func() ApprovalAssertion { a := assertion; a.UserHandle = ""; return a }(),
		"most credential ids": func() ApprovalUpload {
			u := upload
			u.CredentialIDs = nil
			for i := range ApprovalMaxCredentialIDs {
				u.CredentialIDs = append(u.CredentialIDs, b64(byte(i), 16))
			}
			return u
		}(),
		"longest credential id": func() ApprovalUpload {
			u := upload
			u.CredentialIDs = []string{b64(0, ApprovalMaxCredentialIDBytes), b64(0, 1)}
			return u
		}(),
		"longest rp id": func() ApprovalUpload { u := upload; u.RPID = strings.Repeat("a", ApprovalMaxRPIDBytes); return u }(),
		"no transports": func() EnrolmentCompletion { c := completion; c.Transports = nil; return c }(),
	} {
		if err := v.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	type bad struct {
		field string
		v     interface{ Validate() error }
	}
	up := func(f func(*ApprovalUpload)) ApprovalUpload {
		u := upload
		u.Rules = append([]ApprovalRule(nil), upload.Rules...)
		u.CredentialIDs = append([]string(nil), upload.CredentialIDs...)
		f(&u)
		return u
	}
	as := func(f func(*ApprovalAssertion)) ApprovalAssertion { a := assertion; f(&a); return a }
	in := func(f func(*EnrolmentIntent)) EnrolmentIntent { e := intent; f(&e); return e }
	co := func(f func(*EnrolmentCompletion)) EnrolmentCompletion { c := completion; f(&c); return c }
	for _, b := range []bad{
		{"request_id", up(func(u *ApprovalUpload) { u.RequestID = strings.Repeat("0F", 16) })},
		{"request_id", up(func(u *ApprovalUpload) { u.RequestID = strings.Repeat("0", 31) })},
		{"machine_id", up(func(u *ApprovalUpload) { u.MachineID = "" })},
		{"rules", up(func(u *ApprovalUpload) { u.Rules = nil })},
		{"rules", up(func(u *ApprovalUpload) { u.Rules = make([]ApprovalRule, ApprovalMaxRules+1) })},
		{"rules.words", up(func(u *ApprovalUpload) { u.Rules[0].Words = "force\npush" })},
		{"command_text", up(func(u *ApprovalUpload) { u.CommandText = "git push\u00a0--force" })},
		{"command_text", up(func(u *ApprovalUpload) { u.CommandText = strings.Repeat("a", ApprovalMaxCommandBytes+1) })},
		{"command_digest", up(func(u *ApprovalUpload) { u.CommandDigest = strings.Repeat("ab", 31) })},
		{"command_digest", up(func(u *ApprovalUpload) { u.CommandDigest = strings.Repeat("ab", 33) })},
		{"repo_name", up(func(u *ApprovalUpload) { u.RepoName = "srv/repo" })},
		{"repo_name", up(func(u *ApprovalUpload) { u.RepoName = ".." })},
		{"folder", up(func(u *ApprovalUpload) { u.Folder = "/abs" })},
		{"folder", up(func(u *ApprovalUpload) { u.Folder = "a/../b" })},
		{"folder", up(func(u *ApprovalUpload) { u.Folder = `C:\x` })},
		{"folder", up(func(u *ApprovalUpload) { u.Folder = "a/" })},
		{"harness", up(func(u *ApprovalUpload) { u.Harness = "" })},
		{"session_hint", up(func(u *ApprovalUpload) { u.SessionHint = "1a2b3c4" })},
		{"approval_code", up(func(u *ApprovalUpload) { u.ApprovalCode = "0a1b2c3" })},
		{"challenge", up(func(u *ApprovalUpload) { u.Challenge = b64(0, ApprovalChallengeBytes-1) })},
		{"challenge", up(func(u *ApprovalUpload) { u.Challenge = b64(0, ApprovalChallengeBytes+1) })},
		{"challenge", up(func(u *ApprovalUpload) {
			u.Challenge = base64.URLEncoding.EncodeToString(make([]byte, ApprovalChallengeBytes))
		})},
		{"rp_id", up(func(u *ApprovalUpload) { u.RPID = "" })},
		{"rp_id", up(func(u *ApprovalUpload) { u.RPID = "Cockpit.example.test" })},
		{"rp_id", up(func(u *ApprovalUpload) { u.RPID = strings.Repeat("a", ApprovalMaxRPIDBytes+1) })},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs = nil })},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs = []string{} })},
		{"credential_ids", up(func(u *ApprovalUpload) {
			u.CredentialIDs = nil
			for i := range ApprovalMaxCredentialIDs + 1 {
				u.CredentialIDs = append(u.CredentialIDs, b64(byte(i), 16))
			}
		})},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs[0] = base64.URLEncoding.EncodeToString(make([]byte, 16)) })},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs[0] = "not base64!" })},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs[0] = "" })},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs[0] = b64(0, ApprovalMaxCredentialIDBytes+1) })},
		{"credential_ids", up(func(u *ApprovalUpload) { u.CredentialIDs[1] = u.CredentialIDs[0] })},
		{"created_at", up(func(u *ApprovalUpload) { u.CreatedAt = "2026-01-02T03:04:05+01:00" })},
		{"expires_at", up(func(u *ApprovalUpload) { u.ExpiresAt = "2026-01-02T03:19:06Z" })},
		{"expires_at", up(func(u *ApprovalUpload) { u.ExpiresAt = u.CreatedAt })},
		{"credential_id", as(func(a *ApprovalAssertion) { a.CredentialID = "" })},
		{"credential_id", as(func(a *ApprovalAssertion) { a.CredentialID = b64(0, ApprovalMaxCredentialIDBytes+1) })},
		{"authenticator_data", as(func(a *ApprovalAssertion) { a.AuthenticatorData = "not base64!" })},
		{"client_data_json", as(func(a *ApprovalAssertion) { a.ClientDataJSON = b64(0, ApprovalMaxClientDataBytes+1) })},
		{"signature", as(func(a *ApprovalAssertion) { a.Signature = b64(0, ApprovalMaxSignatureBytes+1) })},
		{"user_handle", as(func(a *ApprovalAssertion) { a.UserHandle = b64(0, ApprovalMaxUserHandleBytes+1) })},
		{"reason", ApprovalDenyRequest{Reason: strings.Repeat("a", ApprovalMaxReasonBytes+1)}},
		{"reason", ApprovalDenyRequest{Reason: "\xff"}},
		{"state", ApprovalStatus{At: "2026-01-02T03:05:01Z", State: ApprovalStateApproved}},
		{"state", ApprovalStatus{At: "2026-01-02T03:05:01Z", State: ApprovalStatePending}},
		{"check", ApprovalStatus{At: "2026-01-02T03:05:01Z", State: ApprovalStateRejected}},
		{"check", ApprovalStatus{At: "2026-01-02T03:05:01Z", Check: "V11", State: ApprovalStateRejected}},
		{"check", ApprovalStatus{At: "2026-01-02T03:05:01Z", Check: "V1", State: ApprovalStateApplied}},
		{"at", ApprovalStatus{At: "yesterday", State: ApprovalStateApplied}},
		{"enrolment_id", in(func(e *EnrolmentIntent) { e.EnrolmentID = "x" })},
		{"label", in(func(e *EnrolmentIntent) { e.Label = strings.Repeat("a", ApprovalMaxLabelBytes+1) })},
		{"rp_id", in(func(e *EnrolmentIntent) { e.RPID = "Cockpit.example.test" })},
		{"rp_id", in(func(e *EnrolmentIntent) { e.RPID = "https://cockpit.example.test" })},
		{"reg_challenge", in(func(e *EnrolmentIntent) { e.RegChallenge = b64(0, 16) })},
		{"pop_challenge", in(func(e *EnrolmentIntent) { e.PopChallenge = "" })},
		{"expires_at", in(func(e *EnrolmentIntent) { e.ExpiresAt = "2026-01-02T03:14:06Z" })},
		{"public_key_alg", co(func(c *EnrolmentCompletion) { c.PublicKeyAlg = -35 })},
		{"public_key_spki", co(func(c *EnrolmentCompletion) { c.PublicKeySPKI = b64(0, ApprovalMaxPublicKeyBytes+1) })},
		{"transports", co(func(c *EnrolmentCompletion) { c.Transports = make([]string, ApprovalMaxTransports+1) })},
		{"transports", co(func(c *EnrolmentCompletion) { c.Transports = []string{""} })},
		{"proof.signature", co(func(c *EnrolmentCompletion) { c.Proof.Signature = "" })},
	} {
		err := b.v.Validate()
		if err == nil || !strings.HasPrefix(err.Error(), b.field+":") {
			t.Errorf("%T with a bad %s: Validate() = %v, want an error naming %s", b.v, b.field, err, b.field)
		}
	}
}

// TestApprovalRequestKeysAreSorted holds the request bodies of 1.9 to the rule of
// the package comment: fields in sorted JSON-key order.
func TestApprovalRequestKeysAreSorted(t *testing.T) {
	for _, v := range []any{ApprovalUpload{}, ApprovalRule{}, ApprovalAssertion{}, ApprovalDenyRequest{}, ApprovalStatus{}, EnrolmentIntent{}, EnrolmentCompletion{}} {
		keys := jsonKeys(t, v)
		for i := 1; i < len(keys); i++ {
			if keys[i-1] >= keys[i] {
				t.Errorf("%T: key %q is declared before %q", v, keys[i-1], keys[i])
			}
		}
	}
}

// TestApprovalUploadCarriesNoPath pins the privacy rule of the upload: the
// repository by its folder name and the working folder relative to it, no key
// that names an absolute path.
func TestApprovalUploadCarriesNoPath(t *testing.T) {
	for _, k := range jsonKeys(t, ApprovalUpload{}) {
		switch k {
		case "path", "root", "dir", "cwd", "repo_root":
			t.Errorf("ApprovalUpload has JSON key %q, which can carry an absolute path", k)
		}
	}
}
