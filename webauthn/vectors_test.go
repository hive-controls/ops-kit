package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// vector is one fixed assertion in testdata/vectors.json. Each was made once by a software key of its algorithm,
// whose private key was not kept: user present, user verified, backup eligible and backed up, counter 0x01020304,
// and a challenge of 32 (ES256), 41 (EdDSA) and 16 (RS256) bytes, so no length is assumed.
type vector struct {
	Name              string `json:"name"`
	Alg               int    `json:"alg"`
	RPID              string `json:"rp_id"`
	Origin            string `json:"origin"`
	Challenge         string `json:"challenge"`
	Flags             byte   `json:"flags"`
	SignCount         uint32 `json:"sign_count"`
	PublicKeySPKI     string `json:"public_key_spki"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

type decoded struct {
	vector
	challenge, spki, auth, client, sig []byte
}

func loadVectors(t *testing.T) []decoded {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) != 3 {
		t.Fatalf("%d vectors, want one per algorithm", len(vs))
	}
	out := make([]decoded, 0, len(vs))
	for _, v := range vs {
		d := decoded{vector: v}
		for _, f := range []struct {
			in  string
			out *[]byte
		}{{v.Challenge, &d.challenge}, {v.PublicKeySPKI, &d.spki}, {v.AuthenticatorData, &d.auth}, {v.ClientDataJSON, &d.client}, {v.Signature, &d.sig}} {
			b, err := base64.RawURLEncoding.DecodeString(f.in)
			if err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
			*f.out = b
		}
		out = append(out, d)
	}
	return out
}

// Each fixed vector parses to the values it was made with and its signature verifies; one changed bit anywhere in
// what is signed, or in the signature, fails.
func TestFixedVectors(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			if AlgName(v.Alg) != v.Name {
				t.Fatalf("AlgName(%d) = %q", v.Alg, AlgName(v.Alg))
			}
			cd, err := ParseClientData(v.client)
			if err != nil {
				t.Fatal(err)
			}
			ch, err := cd.Challenge()
			if err != nil || !bytes.Equal(ch, v.challenge) {
				t.Fatalf("challenge %x, %v; want %x", ch, err, v.challenge)
			}
			if cd.Type != TypeGet || cd.Origin != v.Origin || cd.CrossOrigin || cd.HasTopOrigin {
				t.Fatalf("client data %+v", cd)
			}
			ad, err := ParseAuthenticatorData(v.auth)
			if err != nil {
				t.Fatal(err)
			}
			if ad.RPIDHash != sha256.Sum256([]byte(v.RPID)) || ad.Flags != v.Flags || ad.SignCount != v.SignCount {
				t.Fatalf("authenticator data %+v", ad)
			}
			if ad.Flags&FlagUP == 0 || ad.Flags&FlagUV == 0 || ad.Flags&FlagBE == 0 || ad.Flags&FlagBS == 0 {
				t.Fatalf("flags %#x", ad.Flags)
			}
			key, err := ParsePublicKey(v.spki, v.Alg)
			if err != nil {
				t.Fatal(err)
			}
			if !key.Verify(v.auth, v.client, v.sig) {
				t.Fatal("the vector's signature does not verify")
			}
			for name, b := range map[string][]byte{"authenticator data": v.auth, "client data": v.client, "signature": v.sig} {
				for _, i := range []int{0, len(b) / 2, len(b) - 1} {
					auth, client, sig := v.auth, v.client, v.sig
					flipped := append([]byte{}, b...)
					flipped[i] ^= 0x01
					switch name {
					case "authenticator data":
						auth = flipped
					case "client data":
						client = flipped
					default:
						sig = flipped
					}
					if key.Verify(auth, client, sig) {
						t.Errorf("a bit flipped at %d of the %s still verifies", i, name)
					}
				}
			}
			// The signature is over authenticator data ‖ SHA-256(client data): not over the client data itself,
			// and not with the two swapped.
			if key.Verify(v.client, v.auth, v.sig) || key.Verify(append(append([]byte{}, v.auth...), v.client...), nil, v.sig) {
				t.Error("the signature verified over other bytes")
			}
			if key.Verify(v.auth, v.client, nil) || key.Verify(v.auth, v.client, []byte{}) {
				t.Error("an empty signature verified")
			}
		})
	}
}

// The algorithm is the one the caller fixed: each vector's key read for either other algorithm is refused, and an
// algorithm outside the three is refused for every key.
func TestVectorKeysOnlyForTheirAlgorithm(t *testing.T) {
	vs := loadVectors(t)
	for _, v := range vs {
		for _, other := range vs {
			if other.Alg == v.Alg {
				continue
			}
			if _, err := ParsePublicKey(v.spki, other.Alg); err == nil || err.Error() != "the public key is not a key for "+other.Name {
				t.Errorf("%s key read as %s: %v", v.Name, other.Name, err)
			}
		}
		for _, alg := range []int{0, 1, -35, -36, -37, -258, -259} { // ES384, ES512, PS256, RS384, RS512 included
			if _, err := ParsePublicKey(v.spki, alg); err == nil || err.Error() != AlgName(alg)+" is not an algorithm this opskit accepts (ES256, EdDSA, RS256)" {
				t.Errorf("%s key read as %d: %v", v.Name, alg, err)
			}
		}
	}
}

// The zero PublicKey verifies nothing, so a caller that forgets to check ParsePublicKey's error approves nothing.
func TestZeroPublicKeyVerifiesNothing(t *testing.T) {
	for _, v := range loadVectors(t) {
		if (PublicKey{}).Verify(v.auth, v.client, v.sig) {
			t.Fatalf("%s: the zero key verified", v.Name)
		}
	}
}
