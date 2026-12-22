package approvals

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/webauthn"
)

// V5 holds the approval challenge to exactly 32 bytes after the parsing moved to the webauthn package, which
// returns a challenge of any length: a signed challenge that is a prefix of this request's own, this request's own
// with bytes added, or of the 41 bytes a sign-in challenge has, fails V5 and nothing else.
func TestV5RefusesEveryOtherChallengeLength(t *testing.T) {
	for _, alg := range allAlgs {
		t.Run(AlgName(alg), func(t *testing.T) {
			k := pk.New(alg)
			tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
			r := testRequest(t)
			ch := challengeOf(t, r)
			if len(ch) != cockpitapi.ApprovalChallengeBytes {
				t.Fatalf("the request's challenge is %d bytes", len(ch))
			}
			for _, n := range []int{0, 1, 31, 33, 41, 64} {
				signed := append([]byte{}, ch...)
				if n < len(ch) {
					signed = signed[:n]
				} else {
					signed = append(signed, bytes.Repeat([]byte{0x53}, n-len(ch))...)
				}
				_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(signed, testOrigin, testRPID, uvFlags, 0), Now: vNow})
				if got := checks(fails); !slices.Equal(got, []string{CheckV5}) {
					t.Errorf("a %d-byte challenge: failed %v, want only V5", n, got)
				}
			}
			if _, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(ch, testOrigin, testRPID, uvFlags, 0), Now: vNow}); len(fails) != 0 {
				t.Fatalf("the 32-byte challenge: %v", fails)
			}
		})
	}
}

// The reason each moved parse rule gives, word for word, as the verifier gave it before the parsing moved to the
// webauthn package: a change of wording there is a change here, and must be made on purpose.
func TestMovedRulesKeepTheirReasons(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	tr := pinned(t, t.TempDir(), credentialFor(k, "phone"))
	r := testRequest(t)
	ch := challengeOf(t, r)
	base := part{typ: ClientDataGet, challenge: ch, origin: testOrigin, rpID: testRPID, flags: uvFlags, signer: k, credID: k.ID}
	notObject := "the client data is not one JSON object: "
	for _, c := range []struct {
		name string
		want string // Check: Reason
		edit func(p *part)
	}{
		{"not UTF-8", "V4: the client data is not valid UTF-8", func(p *part) { p.client = jsonClient(ch, `,"x":"`+string([]byte{0xff})+`"`) }},
		{"does not parse", "V4: " + notObject + "it does not parse", func(p *part) { p.client = []byte(`{"type"`) }},
		{"not an object", "V4: " + notObject + "it is not an object", func(p *part) { p.client = []byte(`["webauthn.get"]`) }},
		{"something follows", "V4: " + notObject + "something follows the object", func(p *part) { p.client = append(jsonClient(ch, ""), 'x') }},
		{"nested too deeply", "V4: " + notObject + "it is nested too deeply", func(p *part) {
			p.client = jsonClient(ch, `,"x":`+strings.Repeat("[", 16)+strings.Repeat("]", 16))
		}},
		{"a key twice", "V4: " + notObject + "a key appears twice", func(p *part) { p.client = jsonClient(ch, `,"origin":"`+testOrigin+`"`) }},
		{"no type", "V4: the client data has no type string", func(p *part) {
			p.client = []byte(`{"challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"` + testOrigin + `"}`)
		}},
		{"type a number", "V4: the client data has no type string", func(p *part) {
			p.client = []byte(`{"type":1,"challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"` + testOrigin + `"}`)
		}},
		{"no challenge", "V4: the client data has no challenge string", func(p *part) { p.client = []byte(`{"type":"webauthn.get","origin":"` + testOrigin + `"}`) }},
		{"no origin", "V4: the client data has no origin string", func(p *part) {
			p.client = []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `"}`)
		}},
		{"crossOrigin not a boolean", "V4: the client data's crossOrigin is not true or false", func(p *part) { p.client = jsonClient(ch, `,"crossOrigin":1`) }},
		{"oversized client data", "V4: the client data is larger than 2048 bytes", func(p *part) {
			p.client = jsonClient(ch, `,"pad":"`+strings.Repeat("a", cockpitapi.ApprovalMaxClientDataBytes)+`"`)
		}},
		{"type", "V4: the client data is not of type webauthn.get", func(p *part) { p.typ = ClientDataCreate }},
		{"empty challenge", "V5: the signed challenge is not this request's own", func(p *part) {
			p.client = []byte(`{"type":"webauthn.get","challenge":"","origin":"` + testOrigin + `"}`)
		}},
		{"challenge not base64url", "V5: the signed challenge is not this request's own", func(p *part) {
			p.client = []byte(`{"type":"webauthn.get","challenge":"AA==","origin":"` + testOrigin + `"}`)
		}},
		{"challenge with non-zero padding bits", "V5: the signed challenge is not this request's own", func(p *part) {
			// This request's own 32 bytes in 43 characters, with a padding bit of the last one set: a lax decoder
			// reads the same bytes.
			enc := []byte(base64.RawURLEncoding.EncodeToString(ch))
			const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			enc[len(enc)-1] = alphabet[strings.IndexByte(alphabet, enc[len(enc)-1])|1]
			if lax, err := base64.RawURLEncoding.DecodeString(string(enc)); err != nil || !bytes.Equal(lax, ch) {
				t.Fatalf("the padding-bit challenge does not decode laxly to the request's own: %v", err)
			}
			p.client = []byte(`{"type":"webauthn.get","challenge":"` + string(enc) + `","origin":"` + testOrigin + `"}`)
		}},
		{"cross-origin", "V6: the passkey was used from a cross-origin frame", func(p *part) { p.client = jsonClient(ch, `,"crossOrigin":true`) }},
		{"top origin", "V6: the passkey was used inside another site's page", func(p *part) { p.client = jsonClient(ch, `,"topOrigin":null`) }},
		{"short authenticator data", "V7: the authenticator data is shorter than 37 bytes", func(p *part) { p.auth = pk.AuthData(testRPID, uvFlags, 0)[:36] }},
		{"attested data", "V7: the authenticator data of an assertion carries attested credential data", func(p *part) { p.flags |= pk.FlagAT }},
		{"trailing bytes", "V7: the authenticator data has bytes after its signature counter", func(p *part) { p.auth = append(pk.AuthData(testRPID, uvFlags, 0), 0) }},
		{"no extensions", "V7: the authenticator data says extensions follow, and none do", func(p *part) { p.flags |= pk.FlagED }},
		{"oversized authenticator data", "V7: the authenticator data is larger than 1024 bytes", func(p *part) {
			p.auth = pk.AuthData(testRPID, uvFlags|pk.FlagED, 0, bytes.Repeat([]byte{0xa0}, cockpitapi.ApprovalMaxAuthenticatorDataBytes)...)
		}},
		{"relying party", "V7: the assertion is for another relying party", func(p *part) { p.rpID = "example.test" }},
		{"backup state alone", "V8: the passkey reports a backup without being able to back up", func(p *part) { p.flags |= pk.FlagBS }},
		{"signature", "V10: the signature does not verify with the pinned key", func(p *part) { p.signer = pk.New(cockpitapi.ApprovalAlgES256) }},
	} {
		p := base
		c.edit(&p)
		_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: p.assertion(), Now: vNow})
		if len(fails) != 1 || fails[0].Error() != c.want {
			t.Errorf("%s: %v, want [%s]", c.name, fails, c.want)
		}
	}
}

// unusedBitEd25519 is an Ed25519 key whose BIT STRING says one bit is unused and holds the key shifted left by
// that bit: the standard library reads it as the same key, so only the re-encoding comparison refuses it.
func unusedBitEd25519(t *testing.T) []byte {
	t.Helper()
	for i := byte(0); i < 64; i++ {
		pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{i}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		if pub[0]&0x80 != 0 {
			continue
		}
		usual, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		odd := append([]byte{}, usual[:len(usual)-ed25519.PublicKeySize]...)
		odd[len(odd)-1] = 1
		for j := range pub {
			b := pub[j] << 1
			if j+1 < len(pub) {
				b |= pub[j+1] >> 7
			}
			odd = append(odd, b)
		}
		if got, err := x509.ParsePKIXPublicKey(odd); err != nil || !bytes.Equal(got.(ed25519.PublicKey), pub) {
			t.Fatalf("the standard library no longer reads the unused-bit encoding as the same key: %v", err)
		}
		return odd
	}
	t.Fatal("no seed gave a key with its top bit clear")
	return nil
}

// A pinned key in a second encoding of the same key approves nothing (V10): one key has one encoding, so one
// fingerprint.
func TestPinnedKeyInASecondEncodingRefused(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	c := credentialFor(k, "phone")
	c.PublicKeySPKI = pk.B64(unusedBitEd25519(t))
	tr := pinned(t, t.TempDir(), c)
	r := testRequest(t)
	_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0), Now: vNow})
	if len(fails) != 1 || fails[0].Error() != "V10: the pinned key cannot be used: the public key is not in its canonical DER encoding" {
		t.Fatalf("failed %v", fails)
	}
	if KeyReadable(c) {
		t.Fatal("KeyReadable accepts the second encoding")
	}
}

// The reasons of the key parse, word for word, as V10 and enrolment show them.
func TestPinnedKeyReasons(t *testing.T) {
	for _, c := range []struct {
		name string
		spki []byte
		alg  int
		want string
	}{
		{"empty", nil, cockpitapi.ApprovalAlgES256, "the public key is not 1 to 1024 bytes"},
		{"oversized", bytes.Repeat([]byte{0x30}, cockpitapi.ApprovalMaxPublicKeyBytes+1), cockpitapi.ApprovalAlgES256, "the public key is not 1 to 1024 bytes"},
		{"not DER", []byte("not a key"), cockpitapi.ApprovalAlgES256, "the public key is not a SubjectPublicKeyInfo this package reads"},
		{"not canonical", unusedBitEd25519(t), cockpitapi.ApprovalAlgEdDSA, "the public key is not in its canonical DER encoding"},
		{"another algorithm's key", pk.New(cockpitapi.ApprovalAlgEdDSA).SPKI, cockpitapi.ApprovalAlgES256, "the public key is not a key for ES256"},
		{"an algorithm not accepted", pk.New(cockpitapi.ApprovalAlgES256).SPKI, -35, "algorithm -35 is not an algorithm this package accepts (ES256, EdDSA, RS256)"},
	} {
		if _, err := parsePublicKey(c.spki, c.alg); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// The algorithm numbers of the wire contract are the ones the package reads.
	for alg, name := range map[int]string{cockpitapi.ApprovalAlgES256: "ES256", cockpitapi.ApprovalAlgEdDSA: "EdDSA", cockpitapi.ApprovalAlgRS256: "RS256"} {
		if AlgName(alg) != name {
			t.Errorf("AlgName(%d) = %q, want %s", alg, AlgName(alg), name)
		}
		if _, err := parsePublicKey(pk.New(alg).SPKI, alg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The package's algorithm identifiers are the wire contract's, one for one. The package imports nothing outside
// the standard library, so the pin is here.
func TestPackageAlgorithmsAreTheContracts(t *testing.T) {
	for _, c := range []struct {
		name          string
		pkg, contract int
	}{
		{"ES256", webauthn.AlgES256, cockpitapi.ApprovalAlgES256},
		{"EdDSA", webauthn.AlgEdDSA, cockpitapi.ApprovalAlgEdDSA},
		{"RS256", webauthn.AlgRS256, cockpitapi.ApprovalAlgRS256},
	} {
		if c.pkg != c.contract || webauthn.AlgName(c.pkg) != c.name {
			t.Errorf("%s: webauthn %d (%s), cockpitapi %d", c.name, c.pkg, webauthn.AlgName(c.pkg), c.contract)
		}
	}
}
