// Package passkeytest is a software passkey for tests: it makes keys of the three algorithms phone approval
// accepts and builds WebAuthn authenticator data, client data and signatures byte by byte, as a phone's passkey
// and browser would. Only tests import it.
package passkeytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"strconv"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// The flags of authenticator data.
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
	FlagED = 0x80
)

// Key is one passkey: its algorithm, private key, SubjectPublicKeyInfo DER and credential id.
type Key struct {
	Alg    int
	Signer crypto.Signer
	SPKI   []byte
	ID     []byte
}

// New makes a key of alg (cockpitapi.ApprovalAlgES256, ApprovalAlgEdDSA or ApprovalAlgRS256) with a random
// 16-byte credential id.
func New(alg int) Key {
	var s crypto.Signer
	switch alg {
	case cockpitapi.ApprovalAlgES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		s = k
	case cockpitapi.ApprovalAlgEdDSA:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		s = k
	case cockpitapi.ApprovalAlgRS256:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		s = k
	default:
		panic("passkeytest: algorithm " + strconv.Itoa(alg))
	}
	spki, err := x509.MarshalPKIXPublicKey(s.Public())
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		panic(err)
	}
	return Key{Alg: alg, Signer: s, SPKI: spki, ID: id}
}

// Sign signs msg as the key's algorithm does in WebAuthn: ES256 an ASN.1 DER signature over SHA-256(msg), EdDSA
// over msg itself, RS256 PKCS #1 v1.5 over SHA-256(msg).
func (k Key) Sign(msg []byte) []byte {
	var sig []byte
	var err error
	switch k.Alg {
	case cockpitapi.ApprovalAlgES256:
		h := sha256.Sum256(msg)
		sig, err = ecdsa.SignASN1(rand.Reader, k.Signer.(*ecdsa.PrivateKey), h[:])
	case cockpitapi.ApprovalAlgEdDSA:
		sig = ed25519.Sign(k.Signer.(ed25519.PrivateKey), msg)
	case cockpitapi.ApprovalAlgRS256:
		h := sha256.Sum256(msg)
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.Signer.(*rsa.PrivateKey), crypto.SHA256, h[:])
	}
	if err != nil {
		panic(err)
	}
	return sig
}

// AuthData is authenticator data byte by byte: SHA-256(rpID) (32 bytes), the flags (1), the counter (4, big
// endian), then extra (nothing, unless a test adds bytes).
func AuthData(rpID string, flags byte, count uint32, extra ...byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte{}, h[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, count)
	return append(b, extra...)
}

// ClientData is clientDataJSON byte by byte, in the key order browsers write:
// {"type":<typ>,"challenge":<base64url(challenge)>,"origin":<origin>,"crossOrigin":false}. Values are written as
// given, inside quotes, with no escaping (tests pass plain text).
func ClientData(typ string, challenge []byte, origin string) []byte {
	b := []byte(`{"type":"`)
	b = append(b, typ...)
	b = append(b, `","challenge":"`...)
	b = append(b, base64.RawURLEncoding.EncodeToString(challenge)...)
	b = append(b, `","origin":"`...)
	b = append(b, origin...)
	b = append(b, `","crossOrigin":false}`...)
	return b
}

// Signed is what an assertion signs: authData ‖ SHA-256(clientData).
func Signed(authData, clientData []byte) []byte {
	h := sha256.Sum256(clientData)
	return append(append([]byte{}, authData...), h[:]...)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Assertion is the assertion the key makes for authData and clientData, encoded as the server carries it.
func (k Key) Assertion(authData, clientData []byte) cockpitapi.ApprovalAssertion {
	return cockpitapi.ApprovalAssertion{
		AuthenticatorData: b64(authData), ClientDataJSON: b64(clientData), CredentialID: b64(k.ID),
		Signature: b64(k.Sign(Signed(authData, clientData))), UserHandle: b64([]byte("user-1")),
	}
}

// Get is a valid assertion for challenge at origin and rpID: user present and verified, counter count.
func (k Key) Get(challenge []byte, origin, rpID string, flags byte, count uint32) cockpitapi.ApprovalAssertion {
	return k.Assertion(AuthData(rpID, flags, count), ClientData("webauthn.get", challenge, origin))
}

// Complete is what an enrolment page sends once the person registered the key: the registration's client data
// for regChallenge and a proof of possession for popChallenge, both at origin and rpID.
func (k Key) Complete(regChallenge, popChallenge []byte, origin, rpID string, flags byte) cockpitapi.EnrolmentCompletion {
	return cockpitapi.EnrolmentCompletion{
		ClientDataJSON: b64(ClientData("webauthn.create", regChallenge, origin)),
		CredentialID:   b64(k.ID),
		Proof:          k.Get(popChallenge, origin, rpID, flags, 0),
		PublicKeyAlg:   k.Alg,
		PublicKeySPKI:  b64(k.SPKI),
		Transports:     []string{"internal", "hybrid"},
	}
}

// B64 is base64url without padding.
func B64(b []byte) string { return b64(b) }
