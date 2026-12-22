// Package webauthn reads and checks the parts of a WebAuthn assertion (a passkey's answer) with the Go standard
// library only. It reads no CBOR: the public key arrives as SubjectPublicKeyInfo DER (the browser's
// getPublicKey()), so no attestation object is ever decoded. It imports nothing outside the standard library, so a
// server can depend on it without any of the kit's internals.
//
// # What it checks
//
//   - ParseClientData reads clientDataJSON strictly: valid UTF-8 holding exactly one JSON object, with no key
//     twice in any object, nesting at most 16 deep, and nothing after the object. type, challenge and origin
//     must be strings; crossOrigin, when present, must be true or false. Other keys are allowed and not read
//     (browsers add some on purpose). ClientData.Challenge decodes the challenge as unpadded base64url with zero
//     padding bits and no CR or LF, and refuses an empty one.
//   - ParseAuthenticatorData reads an assertion's authenticator data only: the RP ID hash (32 bytes), the flags (1)
//     and the signature counter (4, big endian). It is exactly 37 bytes, unless the extension flag (ED) is set:
//     then bytes must follow, and they are not read. The attested-data flag (AT) belongs to a registration and
//     is refused, since this package reads no attested credential data.
//   - ParsePublicKey reads a SubjectPublicKeyInfo for one algorithm, fixed by the caller: a P-256 key for ES256
//     (AlgES256, COSE -7), an Ed25519 key for EdDSA (AlgEdDSA, -8), an RSA key of at least 2048 bits for RS256
//     (AlgRS256, -257). No other
//     algorithm is accepted. The DER must be the one canonical encoding of the key (it re-encodes to the same
//     bytes), so one key has one encoding.
//   - PublicKey.Verify checks the signature over authenticatorData ‖ SHA-256(clientDataJSON) with that key and
//     its algorithm: ES256 an ASN.1 DER signature (crypto/ecdsa.VerifyASN1), EdDSA the 64-byte signature over
//     the message itself, RS256 PKCS #1 v1.5 over SHA-256.
//
// # What it deliberately does not check
//
// It decides nothing about policy. The caller compares every parsed value with what it expects, and so must:
//
//   - the client data's type (TypeGet for an assertion, TypeCreate for a registration);
//   - the decoded challenge, against the one the caller issued, in constant time and at the caller's own fixed
//     length (this package only refuses an empty one);
//   - the origin, exactly, and that CrossOrigin is false and HasTopOrigin is not set, when the caller allows
//     neither;
//   - the RP ID hash, against SHA-256 of the relying party id the caller expects;
//   - the flags it requires (FlagUP, FlagUV, and its rule for FlagBE and FlagBS);
//   - the signature counter, against the one it stored; a counter of 0 means the authenticator keeps none
//     (synced passkeys report 0), so a stored 0 and a reported 0 must not be refused;
//   - which credential signed, its user handle, and that the algorithm passed to ParsePublicKey is the one fixed
//     when the key was registered, never one the assertion names.
//
// It also keeps no state, so a caller must:
//
//   - use each challenge once: spend it only after the signature verified, and refuse it after that;
//   - never use signature bytes as an identifier or a replay key: an ES256 signature has a second valid encoding
//     (crypto/ecdsa.VerifyASN1 accepts the high-S twin), so two different byte strings can be one signature;
//   - pass Verify the exact raw bytes that were parsed, as received, never a re-encoding of them.
//
// It sets no size limits: the caller bounds every input before it parses it. It decodes none of the assertion's
// transport fields (base64url in a JSON body); the caller does. It reads no attestation, so it cannot tell a
// hardware authenticator from a software key.
//
// # Versioning
//
// The exported names are bound by semantic versioning with the module. Errors have no identity: their texts are
// for people and logs, a caller must not compare them, and they may change in a minor release. Each function's own
// documentation says so too.
package webauthn
