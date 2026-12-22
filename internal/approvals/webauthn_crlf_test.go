package approvals

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
)

// withBreak puts sep into the middle of a base64url text. The standard library's decoder skips CR and LF, so
// without this machine's own rule the text would decode to the same bytes.
func withBreak(s, sep string) string { return s[:len(s)/2] + sep + s[len(s)/2:] }

// CR or LF inside any base64url field of an answer is refused, with the same check and reason as any other value
// that is not base64url: the challenge (V5), the authenticator data (V7), the client data (V4), the signature (V10)
// and the credential id (V3). No browser writes one; refusing it gives each value one spelling.
func TestCRAndLFRefusedInAnAnswer(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	r := testRequest(t)
	ch := challengeOf(t, r)
	base := part{typ: ClientDataGet, challenge: ch, origin: testOrigin, rpID: testRPID, flags: uvFlags, signer: k, credID: k.ID}
	run := func(a cockpitapi.ApprovalAssertion) []*CheckError {
		_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: vNow})
		return fails
	}
	if fails := run(base.assertion()); len(fails) != 0 {
		t.Fatalf("the base answer fails: %v", fails)
	}
	enc := base64.RawURLEncoding.EncodeToString(ch)
	for _, sep := range []string{"\n", "\r", "\r\n"} {
		// The challenge, written with a JSON escape inside the client data, signed as sent.
		p := base
		esc := strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(sep)
		p.client = []byte(`{"type":"webauthn.get","challenge":"` + withBreak(enc, esc) + `","origin":"` + testOrigin + `"}`)
		if fails := run(p.assertion()); len(fails) != 1 || fails[0].Error() != "V5: the signed challenge is not this request's own" {
			t.Errorf("challenge with %q: %v", sep, fails)
		}
		for _, c := range []struct {
			field string
			want  string
			edit  func(a *cockpitapi.ApprovalAssertion)
		}{
			{"authenticator data", "V7: the authenticator data is not base64url", func(a *cockpitapi.ApprovalAssertion) { a.AuthenticatorData = withBreak(a.AuthenticatorData, sep) }},
			{"client data", "V4: the client data is not base64url", func(a *cockpitapi.ApprovalAssertion) { a.ClientDataJSON = withBreak(a.ClientDataJSON, sep) }},
			{"signature", "V10: the signature is not base64url of 1 to 1024 bytes", func(a *cockpitapi.ApprovalAssertion) { a.Signature = withBreak(a.Signature, sep) }},
			{"credential id", "V3: the credential id is not base64url of 1 to 1023 bytes", func(a *cockpitapi.ApprovalAssertion) { a.CredentialID = withBreak(a.CredentialID, sep) }},
		} {
			a := base.assertion()
			c.edit(&a)
			if fails := run(a); len(fails) != 1 || fails[0].Error() != c.want {
				t.Errorf("%s with %q: %v, want [%s]", c.field, sep, fails, c.want)
			}
		}
	}
}

// The same at enrolment: a completion whose fields hold CR or LF passes the contract's shape check (cockpitapi
// decodes as the standard library does) and is refused by this machine, so no key is pinned from it.
func TestCRAndLFRefusedInAnEnrolment(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	s, err := NewEnrolment(testMachineID, "build box", testOrigin, testRPID, vNow)
	if err != nil {
		t.Fatal(err)
	}
	state, c := completedBy(k, uvFlags)(s.Intent)
	enrolment := func(c cockpitapi.EnrolmentCompletion) cockpitapi.Enrolment {
		return cockpitapi.Enrolment{EnrolmentIntent: s.Intent, State: state, ReceivedAt: vNow.Format(time.RFC3339), Completion: &c}
	}
	if _, err := CheckEnrolment(s, enrolment(*c), Trust{}, "phone", vNow.Add(time.Minute)); err != nil {
		t.Fatalf("the base completion: %v", err)
	}
	for _, f := range []struct {
		name string
		edit func(c *cockpitapi.EnrolmentCompletion)
	}{
		{"registration client data", func(c *cockpitapi.EnrolmentCompletion) { c.ClientDataJSON = withBreak(c.ClientDataJSON, "\n") }},
		{"credential id", func(c *cockpitapi.EnrolmentCompletion) { c.CredentialID = withBreak(c.CredentialID, "\n") }},
		{"public key", func(c *cockpitapi.EnrolmentCompletion) { c.PublicKeySPKI = withBreak(c.PublicKeySPKI, "\r\n") }},
		{"proof's credential id", func(c *cockpitapi.EnrolmentCompletion) { c.Proof.CredentialID = withBreak(c.Proof.CredentialID, "\n") }},
		{"proof's authenticator data", func(c *cockpitapi.EnrolmentCompletion) {
			c.Proof.AuthenticatorData = withBreak(c.Proof.AuthenticatorData, "\r")
		}},
		{"proof's signature", func(c *cockpitapi.EnrolmentCompletion) { c.Proof.Signature = withBreak(c.Proof.Signature, "\n") }},
	} {
		bad := *c
		f.edit(&bad)
		if err := bad.Validate(); err != nil {
			t.Fatalf("%s: the contract's shape check refuses it already (%v); this test no longer shows the machine's rule", f.name, err)
		}
		if _, err := CheckEnrolment(s, enrolment(bad), Trust{}, "phone", vNow.Add(time.Minute)); err == nil {
			t.Errorf("%s with a line break: pinned", f.name)
		}
	}
}
