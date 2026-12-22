package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
)

func spkiOf(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// unusedBitSPKI is an Ed25519 key whose BIT STRING says one bit is unused and holds the key shifted left by that
// bit. The standard library reads it as the same key, and writes it back as the usual encoding, so only the
// re-encoding comparison refuses it. It also returns that usual encoding.
func unusedBitSPKI(t *testing.T) (odd, usual []byte) {
	t.Helper()
	for i := byte(0); i < 64; i++ {
		pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{i}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		if pub[0]&0x80 != 0 {
			continue // the shift would lose the top bit
		}
		usual = spkiOf(t, pub)
		odd = append([]byte{}, usual[:len(usual)-ed25519.PublicKeySize]...)
		odd[len(odd)-1] = 1 // the BIT STRING's unused-bits byte
		for j := range pub {
			b := pub[j] << 1
			if j+1 < len(pub) {
				b |= pub[j+1] >> 7
			}
			odd = append(odd, b)
		}
		got, err := x509.ParsePKIXPublicKey(odd)
		if err != nil || !bytes.Equal(got.(ed25519.PublicKey), pub) {
			t.Fatalf("the standard library no longer reads the unused-bit encoding as the same key: %v", err)
		}
		return odd, usual
	}
	t.Fatal("no seed gave a key with its top bit clear")
	return nil, nil
}

// Each rule of ParsePublicKey, negated alone, is refused with its own reason.
func TestParsePublicKeyRefusesEachRule(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa2047, err := rsa.GenerateKey(rand.Reader, 2047)
	if err != nil {
		t.Fatal(err)
	}
	es := spkiOf(t, p256.Public())
	odd, usual := unusedBitSPKI(t)
	if _, err := ParsePublicKey(usual, AlgEdDSA); err != nil {
		t.Fatalf("the usual encoding of the same key: %v", err)
	}
	notSPKI := "the public key is not a SubjectPublicKeyInfo this package reads"
	for _, c := range []struct {
		name string
		spki []byte
		alg  int
		want string
	}{
		{"empty", nil, AlgES256, notSPKI},
		{"garbage", []byte("not a key"), AlgES256, notSPKI},
		{"truncated", es[:len(es)-1], AlgES256, notSPKI},
		{"one trailing byte", append(append([]byte{}, es...), 0), AlgES256, notSPKI},
		{"a long-form outer length", append([]byte{0x30, 0x81, es[1]}, es[2:]...), AlgES256, notSPKI}, // the standard library refuses it
		{"a BIT STRING with an unused bit", odd, AlgEdDSA, "the public key is not in its canonical DER encoding"},
		{"a P-384 key for ES256", spkiOf(t, p384.Public()), AlgES256, "the public key is not a key for ES256"},
		{"an Ed25519 key for ES256", spkiOf(t, edPub), AlgES256, "the public key is not a key for ES256"},
		{"a P-256 key for EdDSA", es, AlgEdDSA, "the public key is not a key for EdDSA"},
		{"a P-256 key for RS256", es, AlgRS256, "the public key is not a key for RS256"},
		{"an RSA key for ES256", spkiOf(t, rsa1024.Public()), AlgES256, "the public key is not a key for ES256"},
		{"a 1024-bit RSA key", spkiOf(t, rsa1024.Public()), AlgRS256, "the RSA key is shorter than 2048 bits"},
		{"a 2047-bit RSA key", spkiOf(t, rsa2047.Public()), AlgRS256, "the RSA key is shorter than 2048 bits"},
		{"ES384", spkiOf(t, p384.Public()), -35, "algorithm -35 is not an algorithm this package accepts (ES256, EdDSA, RS256)"},
	} {
		if _, err := ParsePublicKey(c.spki, c.alg); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for alg, spki := range map[int][]byte{AlgES256: es, AlgEdDSA: spkiOf(t, edPub)} {
		if _, err := ParsePublicKey(spki, alg); err != nil {
			t.Errorf("%s: %v", AlgName(alg), err)
		}
	}
}

// What the standard library does with ECDSA signature forms: crypto/ecdsa.VerifyASN1 accepts the high-S twin
// (n - s) of a valid signature, so a caller must not use a signature as an identifier. It refuses the raw 64-byte
// r‖s form, a BER long-form length, a trailing byte and a zero-padded integer.
func TestES256SignatureForms(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, err := ParsePublicKey(spkiOf(t, priv.Public()), AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	auth, client := authData("x", FlagUP|FlagUV, 0), []byte(goodClient)
	h := sha256.Sum256(client)
	d := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
	der, err := ecdsa.SignASN1(rand.Reader, priv, d[:])
	if err != nil {
		t.Fatal(err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	high, _ := asn1.Marshal(struct{ R, S *big.Int }{sig.R, new(big.Int).Sub(n, sig.S)})
	padded, _ := asn1.Marshal(struct{ R, S asn1.RawValue }{
		asn1.RawValue{Tag: asn1.TagInteger, Bytes: append([]byte{0, 0}, sig.R.Bytes()...)},
		asn1.RawValue{Tag: asn1.TagInteger, Bytes: sig.S.Bytes()},
	})
	if !key.Verify(auth, client, der) {
		t.Fatal("the DER signature does not verify")
	}
	if !key.Verify(auth, client, high) {
		t.Error("the high-S twin did not verify (the standard library accepted it when this test was written)")
	}
	for name, s := range map[string][]byte{
		"raw r||s":             append(sig.R.FillBytes(make([]byte, 32)), sig.S.FillBytes(make([]byte, 32))...),
		"BER long-form length": append([]byte{0x30, 0x81, der[1]}, der[2:]...),
		"trailing byte":        append(append([]byte{}, der...), 0),
		"zero-padded integer":  padded,
	} {
		if key.Verify(auth, client, s) {
			t.Errorf("%s verified", name)
		}
	}
}

// EdDSA signs the message itself, not a digest of it; RS256 signs SHA-256 with PKCS #1 v1.5, not PSS.
func TestSignatureSchemes(t *testing.T) {
	auth, client := authData("x", FlagUP|FlagUV, 0), []byte(goodClient)
	h := sha256.Sum256(client)
	msg := append(append([]byte{}, auth...), h[:]...)
	digest := sha256.Sum256(msg)

	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ed, err := ParsePublicKey(spkiOf(t, edPub), AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if !ed.Verify(auth, client, ed25519.Sign(edPriv, msg)) {
		t.Error("EdDSA over the message does not verify")
	}
	if ed.Verify(auth, client, ed25519.Sign(edPriv, digest[:])) {
		t.Error("EdDSA over the digest verified")
	}

	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := ParsePublicKey(spkiOf(t, rk.Public()), AlgRS256)
	if err != nil {
		t.Fatal(err)
	}
	pkcs, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest[:])
	pss, _ := rsa.SignPSS(rand.Reader, rk, crypto.SHA256, digest[:], nil)
	if !rs.Verify(auth, client, pkcs) {
		t.Error("RS256 PKCS #1 v1.5 does not verify")
	}
	if rs.Verify(auth, client, pss) {
		t.Error("an RSA-PSS signature verified as RS256")
	}
}
