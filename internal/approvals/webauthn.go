package approvals

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// This file checks a passkey's answer (a WebAuthn assertion) the way ADR-0008 Decision 5 lists the checks. It
// uses the standard library only, and reads no CBOR: the key arrives as SubjectPublicKeyInfo DER at enrolment
// (cockpitapi.EnrolmentCompletion), so no attestation object is ever decoded.
//
// Every check has a name, V1 to V10, which a failure carries (CheckError) so a later slice can report
// "rejected(Vn)". Which check lives where:
//   - V1: the request record is this machine's, and the local clock is before its expiry: CheckApproval (the
//     time and machine part). Finding the record by its id and its state pending is the daemon's (S6).
//   - V2: the rule is still listed and the state armed: the daemon's (S6); it needs the daemon's state.
//   - V3 to V10: CheckApproval, here.

// The names of the checks (cockpitapi.ApprovalStatus.Check).
const (
	CheckV1  = "V1"
	CheckV2  = "V2"
	CheckV3  = "V3"
	CheckV4  = "V4"
	CheckV5  = "V5"
	CheckV6  = "V6"
	CheckV7  = "V7"
	CheckV8  = "V8"
	CheckV9  = "V9"
	CheckV10 = "V10"
)

// CheckError is a failed check: its name (CheckV1 to CheckV10) and why, in words that never repeat a value the
// assertion carried.
type CheckError struct {
	Check  string
	Reason string
}

func (e *CheckError) Error() string { return e.Check + ": " + e.Reason }

func fail(check, reason string) *CheckError { return &CheckError{Check: check, Reason: reason} }

// AllowSyncedPasskeys is owner decision O2 as built: (a), a passkey that is backed up to a cloud account (the
// backup-eligible flag) may approve; its flags are recorded at enrolment. Setting it to false is choice (b),
// device-bound keys only: V8 then refuses a backup-eligible key, at enrolment and at every approval.
const AllowSyncedPasskeys = true

// The authenticator data flags (WebAuthn, "Authenticator Data").
const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified
	flagBE = 0x08 // backup eligible
	flagBS = 0x10 // backup state
	flagAT = 0x40 // attested credential data follows
	flagED = 0x80 // extension data follows
)

// authDataLen is the size of authenticator data with no attested credential data and no extensions: the RP ID
// hash (32), the flags (1) and the signature counter (4).
const authDataLen = 37

// The client data types.
const (
	ClientDataGet    = "webauthn.get"
	ClientDataCreate = "webauthn.create"
)

// AuthFlags are the flags an authenticator reported, as the trust file records them.
type AuthFlags struct {
	UserPresent    bool `json:"user_present"`
	UserVerified   bool `json:"user_verified"`
	BackupEligible bool `json:"backup_eligible"`
	BackupState    bool `json:"backup_state"`
}

type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
}

func (a authData) Flags() AuthFlags {
	return AuthFlags{UserPresent: a.flags&flagUP != 0, UserVerified: a.flags&flagUV != 0, BackupEligible: a.flags&flagBE != 0, BackupState: a.flags&flagBS != 0}
}

// parseAuthenticatorData reads an assertion's authenticator data. It is exactly 37 bytes, unless the extension
// flag (ED) is set: then the bytes after the 37 are the extensions, which are not read (ADR-0008 V8: tolerated, not
// interpreted). The attested-data flag (AT) belongs to a registration and is refused in an assertion. Every failure
// is V7, the check of the authenticator data's shape and relying party.
func parseAuthenticatorData(b []byte) (authData, *CheckError) {
	switch {
	case len(b) > cockpitapi.ApprovalMaxAuthenticatorDataBytes:
		return authData{}, fail(CheckV7, fmt.Sprintf("the authenticator data is larger than %d bytes", cockpitapi.ApprovalMaxAuthenticatorDataBytes))
	case len(b) < authDataLen:
		return authData{}, fail(CheckV7, fmt.Sprintf("the authenticator data is shorter than %d bytes", authDataLen))
	}
	a := authData{rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	switch {
	case a.flags&flagAT != 0:
		return authData{}, fail(CheckV7, "the authenticator data of an assertion carries attested credential data")
	case a.flags&flagED == 0 && len(b) != authDataLen:
		return authData{}, fail(CheckV7, "the authenticator data has bytes after its signature counter")
	case a.flags&flagED != 0 && len(b) == authDataLen:
		return authData{}, fail(CheckV7, "the authenticator data says extensions follow, and none do")
	}
	return a, nil
}

// clientData is the part of clientDataJSON the checks read.
type clientData struct {
	Type         string
	Challenge    string
	Origin       string
	CrossOrigin  bool
	HasTopOrigin bool
}

// maxJSONDepth bounds the nesting a client data object may have.
const maxJSONDepth = 16

// parseClientData reads clientDataJSON strictly: at most cockpitapi.ApprovalMaxClientDataBytes bytes of valid
// UTF-8 holding exactly one JSON object, with no key twice in any object and nothing after it. type, challenge and
// origin are strings, crossOrigin is a boolean when present. Other keys are allowed and not read (browsers add
// some on purpose). Every failure is V4.
func parseClientData(b []byte) (clientData, *CheckError) {
	if len(b) > cockpitapi.ApprovalMaxClientDataBytes {
		return clientData{}, fail(CheckV4, fmt.Sprintf("the client data is larger than %d bytes", cockpitapi.ApprovalMaxClientDataBytes))
	}
	if !utf8.Valid(b) {
		return clientData{}, fail(CheckV4, "the client data is not valid UTF-8")
	}
	if err := strictJSONObject(b); err != nil {
		return clientData{}, fail(CheckV4, "the client data is not one JSON object: "+err.Error())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return clientData{}, fail(CheckV4, "the client data is not one JSON object")
	}
	var cd clientData
	for _, f := range []struct {
		key string
		to  *string
	}{{"type", &cd.Type}, {"challenge", &cd.Challenge}, {"origin", &cd.Origin}} {
		v, ok := raw[f.key]
		if !ok || len(v) == 0 || v[0] != '"' {
			return clientData{}, fail(CheckV4, fmt.Sprintf("the client data has no %s string", f.key))
		}
		if err := json.Unmarshal(v, f.to); err != nil {
			return clientData{}, fail(CheckV4, fmt.Sprintf("the client data's %s is not a string", f.key))
		}
	}
	if v, ok := raw["crossOrigin"]; ok {
		if err := json.Unmarshal(v, &cd.CrossOrigin); err != nil || (string(v) != "true" && string(v) != "false") {
			return clientData{}, fail(CheckV4, "the client data's crossOrigin is not true or false")
		}
	}
	_, cd.HasTopOrigin = raw["topOrigin"]
	return cd, nil
}

// strictJSONObject says why b is not exactly one JSON object with no key twice in any object.
func strictJSONObject(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return errors.New("it does not parse")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("it is not an object")
	}
	if err := walkJSON(dec, '{', 1); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the object")
	}
	return nil
}

// walkJSON reads the rest of an object or array whose opening delimiter was read.
func walkJSON(dec *json.Decoder, open json.Delim, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("it is nested too deeply")
	}
	keys := map[string]bool{}
	for dec.More() {
		if open == '{' {
			kt, err := dec.Token()
			if err != nil {
				return errors.New("it does not parse")
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("it does not parse")
			}
			if keys[k] {
				return errors.New("a key appears twice")
			}
			keys[k] = true
		}
		tok, err := dec.Token()
		if err != nil {
			return errors.New("it does not parse")
		}
		if d, ok := tok.(json.Delim); ok {
			if err := walkJSON(dec, d, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New("it does not parse")
	}
	return nil
}

// decodeB64 decodes unpadded base64url with zero padding bits, the encoding of every assertion field.
func decodeB64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil
}

// The algorithm names, for the screen.
var algNames = map[int]string{
	cockpitapi.ApprovalAlgES256: "ES256",
	cockpitapi.ApprovalAlgEdDSA: "EdDSA",
	cockpitapi.ApprovalAlgRS256: "RS256",
}

// AlgName is an algorithm's name, or its number for one this opskit does not use.
func AlgName(alg int) string {
	if n, ok := algNames[alg]; ok {
		return n
	}
	return fmt.Sprintf("algorithm %d", alg)
}

// minRSABits is the smallest RSA key this opskit pins.
const minRSABits = 2048

// parsePublicKey reads a SubjectPublicKeyInfo and checks that it is a key of alg: a P-256 key for ES256, an
// Ed25519 key for EdDSA, an RSA key of at least minRSABits bits for RS256. The DER must be the one canonical
// encoding of the key (it re-encodes to the same bytes), so a key has one fingerprint.
func parsePublicKey(spki []byte, alg int) (crypto.PublicKey, error) {
	if len(spki) == 0 || len(spki) > cockpitapi.ApprovalMaxPublicKeyBytes {
		return nil, fmt.Errorf("the public key is not 1 to %d bytes", cockpitapi.ApprovalMaxPublicKeyBytes)
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("the public key is not a SubjectPublicKeyInfo this opskit reads")
	}
	if again, err := x509.MarshalPKIXPublicKey(pub); err != nil || !bytes.Equal(again, spki) {
		return nil, errors.New("the public key is not in its canonical DER encoding")
	}
	switch alg {
	case cockpitapi.ApprovalAlgES256:
		if k, ok := pub.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			return k, nil
		}
	case cockpitapi.ApprovalAlgEdDSA:
		if k, ok := pub.(ed25519.PublicKey); ok {
			return k, nil
		}
	case cockpitapi.ApprovalAlgRS256:
		if k, ok := pub.(*rsa.PublicKey); ok {
			if k.N.BitLen() < minRSABits {
				return nil, fmt.Errorf("the RSA key is shorter than %d bits", minRSABits)
			}
			return k, nil
		}
	default:
		return nil, fmt.Errorf("%s is not an algorithm this opskit accepts (ES256, EdDSA, RS256)", AlgName(alg))
	}
	return nil, fmt.Errorf("the public key is not a key for %s", AlgName(alg))
}

// verifySignature checks sig over signed with key, by alg, which is always the pinned algorithm, never one the
// assertion names. ES256 takes an ASN.1 DER signature (crypto/ecdsa.VerifyASN1), EdDSA the 64-byte signature
// over the message itself, RS256 PKCS #1 v1.5 over SHA-256.
func verifySignature(alg int, key crypto.PublicKey, signed, sig []byte) bool {
	switch alg {
	case cockpitapi.ApprovalAlgES256:
		k, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		h := sha256.Sum256(signed)
		return ecdsa.VerifyASN1(k, h[:], sig)
	case cockpitapi.ApprovalAlgEdDSA:
		k, ok := key.(ed25519.PublicKey)
		if !ok || len(k) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(k, signed, sig)
	case cockpitapi.ApprovalAlgRS256:
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return false
		}
		h := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	return false
}

// assertionWant is what one assertion must show: the challenge this machine computed, the pinned origin, the
// pinned relying party, the pinned key and algorithm, the pinned backup-eligible flag and the stored counter.
type assertionWant struct {
	challenge      [32]byte
	origin         string
	rpID           string
	alg            int
	key            crypto.PublicKey // nil: the key could not be read (V10 fails)
	keyErr         string
	backupEligible *bool // nil at enrolment: nothing is pinned yet
	signCount      uint32
}

// assertionSeen is what a checked assertion showed.
type assertionSeen struct {
	flags     AuthFlags
	signCount uint32
}

// checkAssertionParts runs V4 to V10 on an assertion's decoded parts and returns every check that failed, in
// order. A check that cannot run because what it reads did not parse is not run (its failure is the parse's).
func checkAssertionParts(w assertionWant, authRaw, clientRaw, sig []byte, sigOK bool) (assertionSeen, []*CheckError) {
	var fails []*CheckError
	add := func(e *CheckError) {
		if e != nil {
			fails = append(fails, e)
		}
	}
	cd, cdErr := parseClientData(clientRaw)
	add(cdErr)
	if cdErr == nil {
		if cd.Type != ClientDataGet {
			add(fail(CheckV4, "the client data is not of type "+ClientDataGet))
		}
		got, ok := decodeB64(cd.Challenge)
		if !ok || len(got) != len(w.challenge) || subtle.ConstantTimeCompare(got, w.challenge[:]) != 1 {
			add(fail(CheckV5, "the signed challenge is not this request's own"))
		}
		switch {
		case w.origin == "" || cd.Origin != w.origin:
			add(fail(CheckV6, "the origin is not the pinned origin"))
		case cd.CrossOrigin:
			add(fail(CheckV6, "the passkey was used from a cross-origin frame"))
		case cd.HasTopOrigin:
			add(fail(CheckV6, "the passkey was used inside another site's page"))
		}
	}
	ad, adErr := parseAuthenticatorData(authRaw)
	add(adErr)
	var seen assertionSeen
	if adErr == nil {
		seen = assertionSeen{flags: ad.Flags(), signCount: ad.signCount}
		want := sha256.Sum256([]byte(w.rpID))
		if w.rpID == "" || subtle.ConstantTimeCompare(ad.rpIDHash, want[:]) != 1 {
			add(fail(CheckV7, "the assertion is for another relying party"))
		}
		add(checkFlags(ad.flags, w.backupEligible))
		if w.signCount != 0 && ad.signCount <= w.signCount {
			add(fail(CheckV9, "the signature counter did not grow (a copied passkey?)"))
		}
	}
	switch {
	case !sigOK:
		add(fail(CheckV10, fmt.Sprintf("the signature is not base64url of 1 to %d bytes", cockpitapi.ApprovalMaxSignatureBytes)))
	case w.key == nil:
		add(fail(CheckV10, "the pinned key cannot be used: "+w.keyErr))
	default:
		h := sha256.Sum256(clientRaw)
		signed := append(append([]byte{}, authRaw...), h[:]...)
		if !verifySignature(w.alg, w.key, signed, sig) {
			add(fail(CheckV10, "the signature does not verify with the pinned key"))
		}
	}
	return seen, fails
}

// checkFlags is V8: user present and user verified are both set; a backup state without backup eligibility is
// refused (WebAuthn says it cannot happen); the backup-eligible flag equals the one pinned at enrolment (it never
// changes for one credential); and, when AllowSyncedPasskeys is false, a backup-eligible key is refused.
func checkFlags(f byte, pinnedBE *bool) *CheckError {
	be := f&flagBE != 0
	switch {
	case f&flagUP == 0:
		return fail(CheckV8, "the passkey did not report a person present")
	case f&flagUV == 0:
		return fail(CheckV8, "the passkey did not verify the person (no PIN or biometric)")
	case f&flagBS != 0 && !be:
		return fail(CheckV8, "the passkey reports a backup without being able to back up")
	case pinnedBE != nil && *pinnedBE != be:
		return fail(CheckV8, "the passkey's backup-eligible flag differs from the one pinned at enrolment")
	case be && !AllowSyncedPasskeys:
		return fail(CheckV8, "the passkey can be backed up to an account, and only device-bound passkeys are allowed")
	}
	return nil
}

// assertionParts decodes an assertion's fields. The credential id and the user handle are not read here: the
// caller finds the credential (V3), and no check reads the user handle.
func assertionParts(a cockpitapi.ApprovalAssertion) (authRaw, clientRaw, sig []byte, sigOK bool, fails []*CheckError) {
	authRaw, ok := decodeB64(a.AuthenticatorData)
	if !ok {
		fails = append(fails, fail(CheckV7, "the authenticator data is not base64url"))
	}
	clientRaw, ok = decodeB64(a.ClientDataJSON)
	if !ok {
		fails = append(fails, fail(CheckV4, "the client data is not base64url"))
	}
	sig, sigOK = decodeB64(a.Signature)
	sigOK = sigOK && len(sig) > 0 && len(sig) <= cockpitapi.ApprovalMaxSignatureBytes
	return authRaw, clientRaw, sig, sigOK, fails
}

// runAssertion is decode plus checkAssertionParts. Parts that did not decode skip the checks that read them.
func runAssertion(w assertionWant, a cockpitapi.ApprovalAssertion) (assertionSeen, []*CheckError) {
	authRaw, clientRaw, sig, sigOK, fails := assertionParts(a)
	var cdFail, adFail bool
	for _, f := range fails {
		cdFail = cdFail || f.Check == CheckV4
		adFail = adFail || f.Check == CheckV7
	}
	if cdFail || adFail {
		// A field that is not base64url cannot be signed over as sent: report its own check, and the signature
		// check only for the signature itself.
		if !sigOK {
			fails = append(fails, fail(CheckV10, fmt.Sprintf("the signature is not base64url of 1 to %d bytes", cockpitapi.ApprovalMaxSignatureBytes)))
		}
		return assertionSeen{}, fails
	}
	return checkAssertionParts(w, authRaw, clientRaw, sig, sigOK)
}
