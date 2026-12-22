package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
)

// The COSE algorithm identifiers this package accepts, the values a browser reports for a new credential and the
// alg ParsePublicKey takes. They are untyped integers, as on the wire.
const (
	AlgES256 = -7   // ECDSA with P-256 and SHA-256
	AlgEdDSA = -8   // Ed25519
	AlgRS256 = -257 // RSASSA-PKCS1-v1_5 with SHA-256
)

var algNames = map[int]string{AlgES256: "ES256", AlgEdDSA: "EdDSA", AlgRS256: "RS256"}

// AlgName is a COSE algorithm identifier's name (ES256, EdDSA or RS256), or "algorithm <n>" for one this package
// does not accept.
func AlgName(alg int) string {
	if n, ok := algNames[alg]; ok {
		return n
	}
	return fmt.Sprintf("algorithm %d", alg)
}

// minRSABits is the smallest RSA key ParsePublicKey accepts.
const minRSABits = 2048

// PublicKey is a public key read by ParsePublicKey, bound to the algorithm it was read for. The zero PublicKey
// verifies nothing.
type PublicKey struct {
	alg int
	key crypto.PublicKey
}

// ParsePublicKey reads a SubjectPublicKeyInfo and checks that it is a key of alg, a COSE algorithm identifier: a
// P-256 key for ES256 (-7), an Ed25519 key for EdDSA (-8), an RSA key of at least 2048 bits for RS256 (-257). The
// DER must be the one canonical encoding of the key (it re-encodes to the same bytes). alg must be the algorithm
// fixed when the key was registered, never one an assertion names. It sets no size limit: the caller bounds spki
// first. The error texts are for people and logs: do not compare them.
func ParsePublicKey(spki []byte, alg int) (PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return PublicKey{}, errors.New("the public key is not a SubjectPublicKeyInfo this package reads")
	}
	if again, err := x509.MarshalPKIXPublicKey(pub); err != nil || !bytes.Equal(again, spki) {
		return PublicKey{}, errors.New("the public key is not in its canonical DER encoding")
	}
	switch alg {
	case AlgES256:
		if k, ok := pub.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			return PublicKey{alg: alg, key: k}, nil
		}
	case AlgEdDSA:
		if k, ok := pub.(ed25519.PublicKey); ok {
			return PublicKey{alg: alg, key: k}, nil
		}
	case AlgRS256:
		if k, ok := pub.(*rsa.PublicKey); ok {
			if k.N.BitLen() < minRSABits {
				return PublicKey{}, fmt.Errorf("the RSA key is shorter than %d bits", minRSABits)
			}
			return PublicKey{alg: alg, key: k}, nil
		}
	default:
		return PublicKey{}, fmt.Errorf("%s is not an algorithm this package accepts (ES256, EdDSA, RS256)", AlgName(alg))
	}
	return PublicKey{}, fmt.Errorf("the public key is not a key for %s", AlgName(alg))
}

// Verify reports whether signature is k's signature over authenticatorData ‖ SHA-256(clientDataJSON), the bytes
// an assertion signs, by k's algorithm: ES256 an ASN.1 DER signature (crypto/ecdsa.VerifyASN1), EdDSA the 64-byte
// signature over the message itself, RS256 PKCS #1 v1.5 over SHA-256. It checks the signature only: the caller
// checks the parsed client data and authenticator data. Pass the exact raw bytes that were parsed, as received,
// never a re-encoding of them. An ES256 signature has a second valid encoding (crypto/ecdsa accepts the high-S
// twin), so never use signature bytes as an identifier or a replay key.
func (k PublicKey) Verify(authenticatorData, clientDataJSON, signature []byte) bool {
	h := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authenticatorData...), h[:]...)
	switch k.alg {
	case AlgES256:
		pub, ok := k.key.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		d := sha256.Sum256(signed)
		return ecdsa.VerifyASN1(pub, d[:], signature)
	case AlgEdDSA:
		pub, ok := k.key.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(pub, signed, signature)
	case AlgRS256:
		pub, ok := k.key.(*rsa.PublicKey)
		if !ok {
			return false
		}
		d := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], signature) == nil
	}
	return false
}
