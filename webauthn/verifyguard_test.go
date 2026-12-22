package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
)

// Verify's type guards: a PublicKey whose key is not of its algorithm's type, or an Ed25519 key of the wrong
// length, verifies nothing and does not panic, even with a signature that is valid for the key it holds.
// ParsePublicKey never makes such a key; the guards keep a later constructor inside this package from turning a
// mismatch into a panic or a pass.
func TestVerifyRefusesAKeyNotOfItsAlgorithm(t *testing.T) {
	auth, client := authData("x", FlagUP|FlagUV, 0), []byte(goodClient)
	h := sha256.Sum256(client)
	msg := append(append([]byte{}, auth...), h[:]...)
	digest := sha256.Sum256(msg)

	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSig, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edSig := ed25519.Sign(edPriv, msg)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, rsaPriv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	// Each key, with its algorithm, verifies its own signature: the cases below fail only for the mismatch.
	for name, c := range map[string]struct {
		k   PublicKey
		sig []byte
	}{
		"ES256": {PublicKey{alg: AlgES256, key: &ecPriv.PublicKey}, ecSig},
		"EdDSA": {PublicKey{alg: AlgEdDSA, key: edPub}, edSig},
		"RS256": {PublicKey{alg: AlgRS256, key: &rsaPriv.PublicKey}, rsaSig},
	} {
		if !c.k.Verify(auth, client, c.sig) {
			t.Fatalf("%s: the matching key does not verify", name)
		}
	}
	for name, c := range map[string]struct {
		k   PublicKey
		sig []byte
	}{
		"ES256 holding an Ed25519 key":     {PublicKey{alg: AlgES256, key: edPub}, ecSig},
		"ES256 holding an RSA key":         {PublicKey{alg: AlgES256, key: &rsaPriv.PublicKey}, ecSig},
		"ES256 holding a nil key":          {PublicKey{alg: AlgES256}, ecSig},
		"EdDSA holding an ECDSA key":       {PublicKey{alg: AlgEdDSA, key: &ecPriv.PublicKey}, edSig},
		"EdDSA holding a 31-byte key":      {PublicKey{alg: AlgEdDSA, key: edPub[:31]}, edSig},
		"EdDSA holding an empty key":       {PublicKey{alg: AlgEdDSA, key: ed25519.PublicKey{}}, edSig},
		"RS256 holding an Ed25519 key":     {PublicKey{alg: AlgRS256, key: edPub}, rsaSig},
		"RS256 holding an ECDSA key":       {PublicKey{alg: AlgRS256, key: &ecPriv.PublicKey}, rsaSig},
		"an algorithm not accepted, ES256": {PublicKey{alg: -35, key: &ecPriv.PublicKey}, ecSig},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panicked: %v", name, r)
				}
			}()
			if c.k.Verify(auth, client, c.sig) {
				t.Errorf("%s: verified", name)
			}
		}()
	}
}
