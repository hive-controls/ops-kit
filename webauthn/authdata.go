package webauthn

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// The authenticator data flags a caller checks (WebAuthn, "Authenticator Data").
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible: the credential can be backed up to an account
	FlagBS = 0x10 // backup state: the credential is backed up
)

// The flags ParseAuthenticatorData itself reads.
const (
	flagAT = 0x40 // attested credential data follows
	flagED = 0x80 // extension data follows
)

// authDataLen is the size of authenticator data with no attested credential data and no extensions: the RP ID
// hash (32), the flags (1) and the signature counter (4).
const authDataLen = 37

// AuthenticatorData is what ParseAuthenticatorData read. The caller compares RPIDHash with SHA-256 of the
// relying party id it expects, checks the flags it requires and compares SignCount with the counter it stored.
type AuthenticatorData struct {
	RPIDHash  [32]byte
	Flags     byte
	SignCount uint32
}

// ParseAuthenticatorData reads the authenticator data of an assertion only, and refuses a registration's (the
// attested-data flag AT set: this package reads no attested credential data). It is exactly 37 bytes, unless the
// extension flag (ED) is set: then the bytes after the 37 are the extensions, which are not read. It sets no size
// limit: the caller bounds b first. The error texts are for people and logs: do not compare them.
//
// A SignCount of 0 means the authenticator keeps no counter (synced passkeys report 0): a caller that stored 0 and
// reads 0 must not refuse, and must not require the counter to grow.
func ParseAuthenticatorData(b []byte) (AuthenticatorData, error) {
	if len(b) < authDataLen {
		return AuthenticatorData{}, fmt.Errorf("the authenticator data is shorter than %d bytes", authDataLen)
	}
	a := AuthenticatorData{Flags: b[32], SignCount: binary.BigEndian.Uint32(b[33:37])}
	copy(a.RPIDHash[:], b[:32])
	switch {
	case a.Flags&flagAT != 0:
		return AuthenticatorData{}, errors.New("the authenticator data of an assertion carries attested credential data")
	case a.Flags&flagED == 0 && len(b) != authDataLen:
		return AuthenticatorData{}, errors.New("the authenticator data has bytes after its signature counter")
	case a.Flags&flagED != 0 && len(b) == authDataLen:
		return AuthenticatorData{}, errors.New("the authenticator data says extensions follow, and none do")
	}
	return a, nil
}
