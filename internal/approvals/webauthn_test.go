package approvals

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/policy"
)

const (
	testOrigin    = "https://cockpit.example.test"
	testRPID      = "cockpit.example.test"
	testMachineID = "machine-1"
	uvFlags       = pk.FlagUP | pk.FlagUV
)

var vNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// testRequest is a request as the hook makes it (newRequest), so the checker is tested against the hook's own
// challenge.
func testRequest(t *testing.T) Request {
	t.Helper()
	in := Input{
		Tool: "Bash", Command: "git push --force origin feature", Cwd: "C:/work/repo", RepoRoot: "C:/work/repo",
		Harness: "claude", SessionID: "session-1", MachineID: testMachineID, Dialect: policy.DialectBash, Now: vNow,
	}
	r, err := newRequest(in, []Covered{{RuleID: "git-force-push", ActionKey: "git:push:force", ActionDigest: policy.ActionDigest("git-force-push", "git:push:force", "/work/repo")}}, DefaultRequestTTL)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func challengeOf(t *testing.T, r Request) []byte {
	t.Helper()
	ch, err := RequestChallenge(r, testMachineID)
	if err != nil {
		t.Fatal(err)
	}
	return ch[:]
}

func credentialFor(k pk.Key, label string) Credential {
	return Credential{
		ID: pk.B64(k.ID), Label: label, Alg: k.Alg, PublicKeySPKI: pk.B64(k.SPKI), RPID: testRPID, Origin: testOrigin,
		EnrolledAt: vNow.Format(time.RFC3339), EnrolmentID: strings.Repeat("e", 32), Transports: []string{},
		Flags: AuthFlags{UserPresent: true, UserVerified: true},
	}
}

// pinned writes a trust file holding creds through PinCredential and returns it as LoadTrust reads it.
func pinned(t *testing.T, dataDir string, creds ...Credential) Trust {
	t.Helper()
	for _, c := range creds {
		cur, err := LoadTrust(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := PinCredential(dataDir, c, cur.SHA256, vNow); err != nil {
			t.Fatal(err)
		}
	}
	tr, err := LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func checks(fails []*CheckError) []string {
	out := []string{}
	for _, f := range fails {
		out = append(out, f.Check)
	}
	return out
}

var allAlgs = []int{cockpitapi.ApprovalAlgES256, cockpitapi.ApprovalAlgEdDSA, cockpitapi.ApprovalAlgRS256}

// One valid assertion per algorithm passes every check, and what it saw is reported.
func TestCheckApprovalValidForEveryAlgorithm(t *testing.T) {
	for _, alg := range allAlgs {
		t.Run(AlgName(alg), func(t *testing.T) {
			k := pk.New(alg)
			tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
			r := testRequest(t)
			v, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0), Now: vNow})
			if err != nil {
				t.Fatalf("a valid %s assertion: %v", AlgName(alg), err)
			}
			if !v.Flags.UserPresent || !v.Flags.UserVerified || v.Flags.BackupEligible || v.Credential.Label != "phone" {
				t.Fatalf("verified: %+v", v)
			}
		})
	}
}

// The challenge the checker recomputes is the one the hook wrote into its request: there is one implementation.
func TestCheckerUsesTheHooksChallenge(t *testing.T) {
	r := testRequest(t)
	ch, err := RequestChallenge(r, testMachineID)
	if err != nil {
		t.Fatal(err)
	}
	if ChallengeText(ch) != r.Challenge || ApprovalCode(ch) != r.ApprovalCode {
		t.Fatalf("the checker's challenge %s differs from the hook's %s", ChallengeText(ch), r.Challenge)
	}
	// The stored digest and challenge are not read: a record that carries other ones still gets its own.
	r2 := r
	r2.CommandDigest, r2.Challenge = strings.Repeat("0", 64), "AAAA"
	if ch2, _ := RequestChallenge(r2, testMachineID); ch2 != ch {
		t.Fatal("RequestChallenge read the stored digest or challenge")
	}
	// Another machine id gives another challenge (the record is bound to this machine).
	if ch3, _ := RequestChallenge(r, "machine-2"); ch3 == ch {
		t.Fatal("the machine id is not bound")
	}
}

// part is one assertion under construction: each field the checks read, signed at the end with signer.
type part struct {
	typ       string
	challenge []byte
	origin    string
	client    []byte // when set, the client data bytes as is
	rpID      string
	flags     byte
	count     uint32
	auth      []byte // when set, the authenticator data bytes as is
	signer    pk.Key
	sigOver   func(auth, client []byte) []byte
	sig       []byte // when set, the signature as is
	credID    []byte
}

func (p part) assertion() cockpitapi.ApprovalAssertion {
	client := p.client
	if client == nil {
		client = pk.ClientData(p.typ, p.challenge, p.origin)
	}
	auth := p.auth
	if auth == nil {
		auth = pk.AuthData(p.rpID, p.flags, p.count)
	}
	sig := p.sig
	if sig == nil {
		over := pk.Signed(auth, client)
		if p.sigOver != nil {
			over = p.sigOver(auth, client)
		}
		sig = p.signer.Sign(over)
	}
	return cockpitapi.ApprovalAssertion{AuthenticatorData: pk.B64(auth), ClientDataJSON: pk.B64(client), CredentialID: pk.B64(p.credID), Signature: pk.B64(sig)}
}

func jsonClient(challenge []byte, tail string) []byte {
	return []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + testOrigin + `"` + tail + `}`)
}

// N9: each of V4 to V10 (and V1's time, V3's pinned set) broken one at a time, everything else valid and signed
// again, fails its own check and nothing else. Run for each algorithm.
func TestEachCheckFailsAloneWhenBroken(t *testing.T) {
	for _, alg := range allAlgs {
		t.Run(AlgName(alg), func(t *testing.T) {
			k := pk.New(alg)
			other := pk.New(alg)
			stranger := pk.New(alg)
			revokedKey := pk.New(alg)
			dataDir := t.TempDir()
			pinned(t, dataDir, credentialFor(k, "phone"), credentialFor(revokedKey, "old phone"))
			if _, err := Revoke(dataDir, credentialFor(revokedKey, "").ShortID(), false, vNow); err != nil {
				t.Fatal(err)
			}
			tr, err := LoadTrust(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			r := testRequest(t)
			ch := challengeOf(t, r)
			otherReq := testRequest(t)
			base := part{typ: ClientDataGet, challenge: ch, origin: testOrigin, rpID: testRPID, flags: uvFlags, signer: k, credID: k.ID}

			cases := []struct {
				name string
				want string
				edit func(p *part)
				now  time.Time
			}{
				{"wrong key", CheckV10, func(p *part) { p.signer = other }, vNow},
				{"signature over other bytes", CheckV10, func(p *part) {
					p.sigOver = func(a, c []byte) []byte { return append(append([]byte{}, a...), c...) }
				}, vNow},
				{"signature over another client data", CheckV10, func(p *part) {
					p.sigOver = func(a, _ []byte) []byte { return pk.Signed(a, jsonClient(ch, `,"x":1`)) }
				}, vNow},
				{"signature not base64url", CheckV10, func(p *part) { p.sig = []byte{} }, vNow},
				{"oversized signature", CheckV10, func(p *part) { p.sig = bytes.Repeat([]byte{1}, cockpitapi.ApprovalMaxSignatureBytes+1) }, vNow},
				{"another request's challenge", CheckV5, func(p *part) { p.challenge = challengeOf(t, otherReq) }, vNow},
				{"challenge not base64url", CheckV5, func(p *part) {
					p.client = []byte(`{"type":"webauthn.get","challenge":"+/=","origin":"` + testOrigin + `"}`)
				}, vNow},
				{"type webauthn.create on an approval", CheckV4, func(p *part) { p.typ = ClientDataCreate }, vNow},
				{"origin: http scheme", CheckV6, func(p *part) { p.origin = "http://cockpit.example.test" }, vNow},
				{"origin: another host", CheckV6, func(p *part) { p.origin = "https://cockpit.example.org" }, vNow},
				{"origin: a port", CheckV6, func(p *part) { p.origin = testOrigin + ":8443" }, vNow},
				{"origin: trailing slash", CheckV6, func(p *part) { p.origin = testOrigin + "/" }, vNow},
				{"origin: upper case", CheckV6, func(p *part) { p.origin = "https://Cockpit.example.test" }, vNow},
				{"origin: a subdomain", CheckV6, func(p *part) { p.origin = "https://evil.cockpit.example.test" }, vNow},
				{"cross-origin frame", CheckV6, func(p *part) { p.client = jsonClient(ch, `,"crossOrigin":true`) }, vNow},
				{"top origin present", CheckV6, func(p *part) { p.client = jsonClient(ch, `,"topOrigin":"https://other.example"`) }, vNow},
				{"wrong RP ID hash", CheckV7, func(p *part) { p.rpID = "example.test" }, vNow},
				{"authenticator data trailing bytes", CheckV7, func(p *part) { p.auth = append(pk.AuthData(testRPID, uvFlags, 0), 0) }, vNow},
				{"authenticator data short", CheckV7, func(p *part) { p.auth = pk.AuthData(testRPID, uvFlags, 0)[:36] }, vNow},
				{"attested data flag on an assertion", CheckV7, func(p *part) { p.flags |= pk.FlagAT }, vNow},
				{"extension flag with no extensions", CheckV7, func(p *part) { p.flags |= pk.FlagED }, vNow},
				{"oversized authenticator data", CheckV7, func(p *part) {
					p.auth = pk.AuthData(testRPID, uvFlags|pk.FlagED, 0, bytes.Repeat([]byte{0xa0}, cockpitapi.ApprovalMaxAuthenticatorDataBytes)...)
				}, vNow},
				{"user verified off", CheckV8, func(p *part) { p.flags = pk.FlagUP }, vNow},
				{"user present off", CheckV8, func(p *part) { p.flags = pk.FlagUV }, vNow},
				{"backup state without backup eligible", CheckV8, func(p *part) { p.flags |= pk.FlagBS }, vNow},
				{"backup eligible differs from the pinned flag", CheckV8, func(p *part) { p.flags |= pk.FlagBE }, vNow},
				{"revoked credential", CheckV3, func(p *part) { p.signer, p.credID = revokedKey, revokedKey.ID }, vNow},
				{"unknown credential", CheckV3, func(p *part) { p.signer, p.credID = stranger, stranger.ID }, vNow},
				{"credential id not base64url", CheckV3, func(p *part) { p.credID = nil }, vNow},
				{"expired", CheckV1, func(p *part) {}, vNow.Add(DefaultRequestTTL)},
				{"client data trailing bytes", CheckV4, func(p *part) { p.client = append(jsonClient(ch, ""), []byte(` {}`)...) }, vNow},
				{"client data trailing garbage", CheckV4, func(p *part) { p.client = append(jsonClient(ch, ""), 'x') }, vNow},
				{"oversized client data", CheckV4, func(p *part) {
					p.client = jsonClient(ch, `,"pad":"`+strings.Repeat("a", cockpitapi.ApprovalMaxClientDataBytes)+`"`)
				}, vNow},
				{"duplicate key, the valid challenge last", CheckV4, func(p *part) {
					p.client = jsonClient(ch, `,"challenge":"`+base64.RawURLEncoding.EncodeToString(ch)+`"`)
				}, vNow},
				{"duplicate key in a nested object", CheckV4, func(p *part) { p.client = jsonClient(ch, `,"tokenBinding":{"status":"a","status":"b"}`) }, vNow},
				{"not UTF-8", CheckV4, func(p *part) { p.client = jsonClient(ch, `,"x":"`+string([]byte{0xff})+`"`) }, vNow},
				{"type not a string", CheckV4, func(p *part) {
					p.client = []byte(`{"type":1,"challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"` + testOrigin + `"}`)
				}, vNow},
				{"crossOrigin not a boolean", CheckV4, func(p *part) { p.client = jsonClient(ch, `,"crossOrigin":"false"`) }, vNow},
				{"crossOrigin null", CheckV4, func(p *part) { p.client = jsonClient(ch, `,"crossOrigin":null`) }, vNow},
				{"not an object", CheckV4, func(p *part) { p.client = []byte(`["webauthn.get"]`) }, vNow},
			}
			for _, c := range cases {
				p := base
				c.edit(&p)
				_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: p.assertion(), Now: c.now})
				if got := checks(fails); !slices.Equal(got, []string{c.want}) {
					t.Errorf("%s: failed %v, want only %s (%v)", c.name, got, c.want, fails)
				}
			}
			// The base itself passes: every case above broke only its own part.
			if _, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: base.assertion(), Now: vNow}); len(fails) != 0 {
				t.Fatalf("the base assertion fails: %v", fails)
			}
			// Extensions after the 37 bytes, with their flag, are tolerated and not read (ADR-0008 V8).
			p := base
			p.flags |= pk.FlagED
			p.auth = pk.AuthData(testRPID, p.flags, 0, 0xa0)
			if _, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: p.assertion(), Now: vNow}); len(fails) != 0 {
				t.Errorf("extension data: %v", fails)
			}
			// Unknown keys in the client data are allowed (browsers add some on purpose).
			p = base
			p.client = jsonClient(ch, `,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"`)
			if _, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: p.assertion(), Now: vNow}); len(fails) != 0 {
				t.Errorf("an extra key: %v", fails)
			}
		})
	}
}

// The algorithm is the pinned one, never one the assertion could name: a credential pinned as ES256 whose key is
// an Ed25519 key fails V10 even with a valid Ed25519 signature, and so does each other pairing.
func TestWrongAlgorithmForTheKey(t *testing.T) {
	for _, pair := range [][2]int{
		{cockpitapi.ApprovalAlgES256, cockpitapi.ApprovalAlgEdDSA},
		{cockpitapi.ApprovalAlgEdDSA, cockpitapi.ApprovalAlgES256},
		{cockpitapi.ApprovalAlgRS256, cockpitapi.ApprovalAlgES256},
		{cockpitapi.ApprovalAlgES256, cockpitapi.ApprovalAlgRS256},
		{-35, cockpitapi.ApprovalAlgES256}, // ES384 is not accepted
	} {
		k := pk.New(pair[1])
		c := credentialFor(k, "phone")
		c.Alg = pair[0]
		tr := pinned(t, t.TempDir(), c)
		r := testRequest(t)
		_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0), Now: vNow})
		if got := checks(fails); !slices.Equal(got, []string{CheckV10}) {
			t.Errorf("pinned %s, key %s: failed %v, want only V10", AlgName(pair[0]), AlgName(pair[1]), got)
		}
	}
}

// A pin with an empty origin (a hand-written trust file) approves nothing, even when the client data's origin is
// empty too, as a pin with an empty RP ID approves nothing.
func TestEmptyPinnedOriginRefused(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	c := credentialFor(k, "phone")
	c.Origin = ""
	tr := pinned(t, t.TempDir(), c)
	r := testRequest(t)
	_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(challengeOf(t, r), "", testRPID, uvFlags, 0), Now: vNow})
	if got := checks(fails); !slices.Equal(got, []string{CheckV6}) {
		t.Fatalf("failed %v, want only V6", got)
	}
}

// V1: a check without this machine's own id refuses, even when the record carries no machine id either.
func TestEmptyLocalMachineIDRefused(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	r := testRequest(t)
	a := k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0)
	r.MachineID = ""
	_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: "", Trust: tr, Assertion: a, Now: vNow})
	if !slices.Contains(checks(fails), CheckV1) {
		t.Fatalf("failed %v, want V1", checks(fails))
	}
}

// V10: an ES256 pin holds a P-256 key only; a P-384 key is not one.
func TestES256PinRefusesAP384Key(t *testing.T) {
	k384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(k384.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicKey(spki, cockpitapi.ApprovalAlgES256); err == nil {
		t.Fatal("a P-384 key was accepted for ES256")
	}
}

// V9: with a stored counter, the new one must be larger; with both zero, the counter is not used.
func TestSignCounter(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	c := credentialFor(k, "phone")
	c.SignCount = 5
	tr := pinned(t, t.TempDir(), c)
	r := testRequest(t)
	ch := challengeOf(t, r)
	for count, want := range map[uint32][]string{4: {CheckV9}, 5: {CheckV9}, 6: {}, 0: {CheckV9}} {
		_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(ch, testOrigin, testRPID, uvFlags, count), Now: vNow})
		if got := checks(fails); !slices.Equal(got, want) {
			t.Errorf("stored 5, new %d: failed %v, want %v", count, got, want)
		}
	}
	tr0 := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	for _, count := range []uint32{0, 1} {
		if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr0, Assertion: k.Get(ch, testOrigin, testRPID, uvFlags, count), Now: vNow}); err != nil {
			t.Errorf("stored 0, new %d: %v", count, err)
		}
	}
}

// V1's part here: a record of another machine, and a record past its expiry, by this machine's clock.
func TestRequestBoundToThisMachineAndItsExpiry(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	r := testRequest(t)
	a := k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0)
	if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: "machine-2", Trust: tr, Assertion: a, Now: vNow}); err == nil || err.(*CheckError).Check != CheckV1 {
		t.Errorf("another machine's record: %v", err)
	}
	for _, now := range []time.Time{vNow.Add(DefaultRequestTTL), vNow.Add(time.Hour)} {
		if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: now}); err == nil || err.(*CheckError).Check != CheckV1 {
			t.Errorf("at %s: %v", now, err)
		}
	}
	if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: vNow.Add(DefaultRequestTTL - time.Second)}); err != nil {
		t.Errorf("one second before expiry: %v", err)
	}
	if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: Trust{}, Assertion: a, Now: vNow}); err == nil || err.(*CheckError).Check != CheckV3 {
		t.Errorf("no trust file: %v", err)
	}
}

// What the standard library does with ECDSA signature forms (the brief asks to say it): crypto/ecdsa.VerifyASN1
// accepts the high-S twin (n - s) of a valid signature, so a signature can be changed by a third party and still
// verify; it does not matter here, because the challenge is single use and no signature is used as an identifier.
// It refuses the raw 64-byte r‖s form, a BER long-form length, trailing bytes after the DER and a negative or
// zero-padded integer.
func TestECDSASignatureForms(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	r := testRequest(t)
	ch := challengeOf(t, r)
	auth := pk.AuthData(testRPID, uvFlags, 0)
	client := pk.ClientData(ClientDataGet, ch, testOrigin)
	der := k.Sign(pk.Signed(auth, client))
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	high, _ := asn1.Marshal(struct{ R, S *big.Int }{sig.R, new(big.Int).Sub(n, sig.S)})
	raw := append(sig.R.FillBytes(make([]byte, 32)), sig.S.FillBytes(make([]byte, 32))...)
	longForm := append([]byte{0x30, 0x81, der[1]}, der[2:]...)
	trailing := append(append([]byte{}, der...), 0)
	padded, _ := asn1.Marshal(struct{ R, S asn1.RawValue }{
		asn1.RawValue{Tag: asn1.TagInteger, Bytes: append([]byte{0, 0}, sig.R.Bytes()...)},
		asn1.RawValue{Tag: asn1.TagInteger, Bytes: sig.S.Bytes()},
	})
	try := func(s []byte) []string {
		a := cockpitapi.ApprovalAssertion{AuthenticatorData: pk.B64(auth), ClientDataJSON: pk.B64(client), CredentialID: pk.B64(k.ID), Signature: pk.B64(s)}
		_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: vNow})
		return checks(fails)
	}
	if got := try(der); len(got) != 0 {
		t.Fatalf("the DER signature: %v", got)
	}
	if got := try(high); len(got) != 0 {
		t.Errorf("the high-S twin: %v (the standard library accepted it when this test was written)", got)
	}
	for name, s := range map[string][]byte{"raw r||s": raw, "BER long-form length": longForm, "trailing byte": trailing, "zero-padded integer": padded} {
		if got := try(s); !slices.Equal(got, []string{CheckV10}) {
			t.Errorf("%s: %v, want only V10", name, got)
		}
	}
}

// N16: a credential that verifies is revoked; the very next check fails V3, and the entry stays in the file.
func TestRevokedCredentialFailsAtOnce(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	dataDir := t.TempDir()
	tr := pinned(t, dataDir, credentialFor(k, "phone"))
	r := testRequest(t)
	a := k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0)
	if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: vNow}); err != nil {
		t.Fatal(err)
	}
	revoked, err := Revoke(dataDir, credentialFor(k, "").ShortID(), false, vNow.Add(time.Minute))
	if err != nil || len(revoked) != 1 {
		t.Fatalf("revoke: %v %v", revoked, err)
	}
	tr, err = LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: vNow}); err == nil || err.(*CheckError).Check != CheckV3 {
		t.Fatalf("after revoke: %v", err)
	}
	if len(tr.Credentials) != 1 || tr.ActiveCredentials() != 0 {
		t.Fatalf("the revoked entry must stay listed and count as inactive: %d entries, %d active", len(tr.Credentials), tr.ActiveCredentials())
	}
	if e := tr.CredentialEntries()[0]; e.Credential.RevokedAt != vNow.Add(time.Minute).Format(time.RFC3339) {
		t.Fatalf("revoked_at: %+v", e)
	}
	// Revoking again changes nothing and keeps the first time.
	before, _ := os.ReadFile(TrustPath(dataDir))
	if again, err := Revoke(dataDir, credentialFor(k, "").ShortID(), false, vNow.Add(time.Hour)); err != nil || len(again) != 0 {
		t.Fatalf("revoke again: %v %v", again, err)
	}
	after, _ := os.ReadFile(TrustPath(dataDir))
	if !bytes.Equal(before, after) {
		t.Fatal("a second revoke rewrote the trust file")
	}
	events, _ := readAuditTail(dataDir)
	if len(events) != 1 || events[0].Event != "revoked" || events[0].Credential != credentialFor(k, "").ShortID() {
		t.Fatalf("audit: %+v", events)
	}
}

// A synced passkey (backup eligible) is accepted, as owner decision O2 (a) says, and its flag must then stay.
func TestSyncedPasskeyAllowed(t *testing.T) {
	if !AllowSyncedPasskeys {
		t.Skip("O2 is (b) in this build")
	}
	k := pk.New(cockpitapi.ApprovalAlgES256)
	c := credentialFor(k, "phone")
	c.Flags.BackupEligible = true
	tr := pinned(t, t.TempDir(), c)
	r := testRequest(t)
	ch := challengeOf(t, r)
	for _, f := range []byte{uvFlags | pk.FlagBE, uvFlags | pk.FlagBE | pk.FlagBS} {
		if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(ch, testOrigin, testRPID, f, 0), Now: vNow}); err != nil {
			t.Errorf("flags %#x: %v", f, err)
		}
	}
	if _, err := CheckApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(ch, testOrigin, testRPID, uvFlags, 0), Now: vNow}); err == nil || err.(*CheckError).Check != CheckV8 {
		t.Errorf("backup eligible dropped: %v", err)
	}
}

// The key's fingerprint is the SHA-256 of the SPKI DER in groups of four hex characters.
func TestKeyFingerprint(t *testing.T) {
	spki := []byte("fixed bytes")
	sum := sha256.Sum256(spki)
	want := ""
	for i, c := range []byte(strings.ToLower(strings.TrimSpace(hexString(sum[:])))) {
		if i > 0 && i%4 == 0 {
			want += " "
		}
		want += string(c)
	}
	if got := KeyFingerprint(spki); got != want || len(got) != 64+15 {
		t.Fatalf("fingerprint %q, want %q", got, want)
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, digits[x>>4], digits[x&15])
	}
	return string(out)
}

// V10: an RSA key shorter than 2048 bits is not a key this opskit accepts, at enrolment or at an approval.
func TestShortRSAKeyRefused(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(rk.Public())
	if err != nil {
		t.Fatal(err)
	}
	k := pk.Key{Alg: cockpitapi.ApprovalAlgRS256, Signer: rk, SPKI: spki, ID: []byte("short-rsa-key-id")}
	if _, err := parsePublicKey(spki, k.Alg); err == nil || !strings.Contains(err.Error(), "shorter than 2048 bits") {
		t.Fatalf("parse: %v", err)
	}
	tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	r := testRequest(t)
	_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0), Now: vNow})
	if got := checks(fails); !slices.Equal(got, []string{CheckV10}) {
		t.Fatalf("failed %v, want only V10", got)
	}
}

// V10: a pinned key must be exactly one SubjectPublicKeyInfo in DER. The standard library already refuses a
// trailing byte and a long-form length (measured); the checker's re-encoding comparison is a second layer.
func TestPinnedKeyMustBeExactDER(t *testing.T) {
	for _, alg := range allAlgs {
		k := pk.New(alg)
		s := k.SPKI
		for name, bad := range map[string][]byte{
			"trailing byte":    append(append([]byte{}, s...), 0),
			"long-form length": append([]byte{0x30, 0x83, 0, s[2], s[3]}, s[4:]...), // RSA: a 2-byte length written in 3
		} {
			if alg != cockpitapi.ApprovalAlgRS256 && name == "long-form length" {
				// ES256 and EdDSA keys are short: their outer length is one byte, so make it two.
				bad = append([]byte{0x30, 0x81, s[1]}, s[2:]...)
			}
			if _, err := parsePublicKey(bad, alg); err == nil {
				t.Errorf("%s %s: parsed", AlgName(alg), name)
			}
		}
	}
}
