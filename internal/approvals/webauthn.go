package approvals

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/webauthn"
)

// This file checks a passkey's answer (a WebAuthn assertion) the way ADR-0008 Decision 5 lists the checks. It
// uses the standard library only, and reads no CBOR: the key arrives as SubjectPublicKeyInfo DER at enrolment
// (cockpitapi.EnrolmentCompletion), so no attestation object is ever decoded. The parsing and the signature check
// are the public package webauthn, which decides nothing: every comparison with what this machine expects, every
// size limit of the contract and every check name is here.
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

// The client data types.
const (
	ClientDataGet    = webauthn.TypeGet
	ClientDataCreate = webauthn.TypeCreate
)

// AuthFlags are the flags an authenticator reported, as the trust file records them.
type AuthFlags struct {
	UserPresent    bool `json:"user_present"`
	UserVerified   bool `json:"user_verified"`
	BackupEligible bool `json:"backup_eligible"`
	BackupState    bool `json:"backup_state"`
}

func authFlags(f byte) AuthFlags {
	return AuthFlags{UserPresent: f&webauthn.FlagUP != 0, UserVerified: f&webauthn.FlagUV != 0, BackupEligible: f&webauthn.FlagBE != 0, BackupState: f&webauthn.FlagBS != 0}
}

// parseAuthenticatorData reads an assertion's authenticator data (webauthn.ParseAuthenticatorData) after the
// contract's size limit. It is exactly 37 bytes, unless the extension flag (ED) is set: then the bytes after the 37
// are the extensions, which are not read (ADR-0008 V8: tolerated, not interpreted). The attested-data flag (AT)
// belongs to a registration and is refused in an assertion. Every failure is V7, the check of the authenticator
// data's shape and relying party.
func parseAuthenticatorData(b []byte) (webauthn.AuthenticatorData, *CheckError) {
	if len(b) > cockpitapi.ApprovalMaxAuthenticatorDataBytes {
		return webauthn.AuthenticatorData{}, fail(CheckV7, fmt.Sprintf("the authenticator data is larger than %d bytes", cockpitapi.ApprovalMaxAuthenticatorDataBytes))
	}
	a, err := webauthn.ParseAuthenticatorData(b)
	if err != nil {
		return webauthn.AuthenticatorData{}, fail(CheckV7, err.Error())
	}
	return a, nil
}

// parseClientData reads clientDataJSON strictly (webauthn.ParseClientData) after the contract's size limit: at most
// cockpitapi.ApprovalMaxClientDataBytes bytes of valid UTF-8 holding exactly one JSON object, with no key twice in
// any object and nothing after it. type, challenge and origin are strings, crossOrigin is a boolean when present.
// Other keys are allowed and not read (browsers add some on purpose). Every failure is V4.
func parseClientData(b []byte) (webauthn.ClientData, *CheckError) {
	if len(b) > cockpitapi.ApprovalMaxClientDataBytes {
		return webauthn.ClientData{}, fail(CheckV4, fmt.Sprintf("the client data is larger than %d bytes", cockpitapi.ApprovalMaxClientDataBytes))
	}
	cd, err := webauthn.ParseClientData(b)
	if err != nil {
		return webauthn.ClientData{}, fail(CheckV4, err.Error())
	}
	return cd, nil
}

// decodeB64 decodes unpadded base64url with zero padding bits, the encoding of every assertion field, and nothing
// else: no CR or LF either, which the standard library's decoder would skip, so one value has one spelling.
func decodeB64(s string) ([]byte, bool) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil
}

// AlgName is an algorithm's name, or its number for one this opskit does not use.
func AlgName(alg int) string { return webauthn.AlgName(alg) }

// parsePublicKey reads a SubjectPublicKeyInfo of at most the contract's size and checks that it is a key of alg
// (webauthn.ParsePublicKey): a P-256 key for ES256, an Ed25519 key for EdDSA, an RSA key of at least 2048 bits for
// RS256. The DER must be the one canonical encoding of the key (it re-encodes to the same bytes), so a key has one
// fingerprint.
func parsePublicKey(spki []byte, alg int) (webauthn.PublicKey, error) {
	if len(spki) == 0 || len(spki) > cockpitapi.ApprovalMaxPublicKeyBytes {
		return webauthn.PublicKey{}, fmt.Errorf("the public key is not 1 to %d bytes", cockpitapi.ApprovalMaxPublicKeyBytes)
	}
	return webauthn.ParsePublicKey(spki, alg)
}

// assertionWant is what one assertion must show: the challenge this machine computed, the pinned origin, the
// pinned relying party, the pinned key read for the pinned algorithm, the pinned backup-eligible flag and the
// stored counter.
type assertionWant struct {
	challenge      [32]byte
	origin         string
	rpID           string
	key            webauthn.PublicKey // bound to the pinned algorithm
	keyOK          bool               // false: the key could not be read (V10 fails)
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
		got, err := cd.Challenge()
		if err != nil || len(got) != len(w.challenge) || subtle.ConstantTimeCompare(got, w.challenge[:]) != 1 {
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
		seen = assertionSeen{flags: authFlags(ad.Flags), signCount: ad.SignCount}
		want := sha256.Sum256([]byte(w.rpID))
		if w.rpID == "" || subtle.ConstantTimeCompare(ad.RPIDHash[:], want[:]) != 1 {
			add(fail(CheckV7, "the assertion is for another relying party"))
		}
		add(checkFlags(ad.Flags, w.backupEligible))
		if w.signCount != 0 && ad.SignCount <= w.signCount {
			add(fail(CheckV9, "the signature counter did not grow (a copied passkey?)"))
		}
	}
	switch {
	case !sigOK:
		add(fail(CheckV10, fmt.Sprintf("the signature is not base64url of 1 to %d bytes", cockpitapi.ApprovalMaxSignatureBytes)))
	case !w.keyOK:
		add(fail(CheckV10, "the pinned key cannot be used: "+w.keyErr))
	default:
		if !w.key.Verify(authRaw, clientRaw, sig) {
			add(fail(CheckV10, "the signature does not verify with the pinned key"))
		}
	}
	return seen, fails
}

// checkFlags is V8: user present and user verified are both set; a backup state without backup eligibility is
// refused (WebAuthn says it cannot happen); the backup-eligible flag equals the one pinned at enrolment (it never
// changes for one credential); and, when AllowSyncedPasskeys is false, a backup-eligible key is refused.
func checkFlags(f byte, pinnedBE *bool) *CheckError {
	be := f&webauthn.FlagBE != 0
	switch {
	case f&webauthn.FlagUP == 0:
		return fail(CheckV8, "the passkey did not report a person present")
	case f&webauthn.FlagUV == 0:
		return fail(CheckV8, "the passkey did not verify the person (no PIN or biometric)")
	case f&webauthn.FlagBS != 0 && !be:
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
