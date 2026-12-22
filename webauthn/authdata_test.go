package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func authData(rpID string, flags byte, count uint32, extra ...byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append(append([]byte{}, h[:]...), flags)
	b = binary.BigEndian.AppendUint32(b, count)
	return append(b, extra...)
}

func TestParseAuthenticatorDataReadsTheFields(t *testing.T) {
	b := authData("passkey.example.test", FlagUP|FlagUV|FlagBE, 0xfeedbeef)
	a, err := ParseAuthenticatorData(b)
	if err != nil {
		t.Fatal(err)
	}
	if a.RPIDHash != sha256.Sum256([]byte("passkey.example.test")) || a.Flags != FlagUP|FlagUV|FlagBE || a.SignCount != 0xfeedbeef {
		t.Fatalf("%+v", a)
	}
	// The result does not alias the input.
	b[0] ^= 0xff
	if a.RPIDHash[0] == b[0] {
		t.Fatal("the RP ID hash aliases the input")
	}
	// Every flag a caller checks is reported, not judged: none set is read too.
	if a, err := ParseAuthenticatorData(authData("x", 0, 0)); err != nil || a.Flags != 0 || a.SignCount != 0 {
		t.Fatalf("no flags: %+v, %v", a, err)
	}
	// Extensions after the 37 bytes, with their flag, are tolerated and not read.
	if a, err := ParseAuthenticatorData(authData("x", FlagUP|flagED, 5, 0xa0)); err != nil || a.Flags != FlagUP|flagED || a.SignCount != 5 {
		t.Fatalf("extensions: %+v, %v", a, err)
	}
	if FlagUP != 0x01 || FlagUV != 0x04 || FlagBE != 0x08 || FlagBS != 0x10 || flagAT != 0x40 || flagED != 0x80 {
		t.Fatal("a flag's bit is not the one WebAuthn assigns")
	}
}

// Each rule of ParseAuthenticatorData, negated alone, is refused with its own reason; so is every truncation.
func TestParseAuthenticatorDataRefusesEachRule(t *testing.T) {
	good := authData("x", FlagUP|FlagUV, 1)
	short := "the authenticator data is shorter than 37 bytes"
	for n := 0; n < len(good); n++ {
		if _, err := ParseAuthenticatorData(good[:n]); err == nil || err.Error() != short {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	for _, c := range []struct {
		name string
		in   []byte
		want string
	}{
		{"one trailing byte", append(append([]byte{}, good...), 0), "the authenticator data has bytes after its signature counter"},
		{"trailing CBOR-looking bytes", append(append([]byte{}, good...), 0xa1, 0x01, 0x02), "the authenticator data has bytes after its signature counter"},
		{"attested data flag", authData("x", FlagUP|FlagUV|flagAT, 1), "the authenticator data of an assertion carries attested credential data"},
		{"attested data flag, with data", authData("x", FlagUP|FlagUV|flagAT, 1, bytes.Repeat([]byte{1}, 60)...), "the authenticator data of an assertion carries attested credential data"},
		{"attested data and extension flags", authData("x", FlagUP|flagAT|flagED, 1, 0xa0), "the authenticator data of an assertion carries attested credential data"},
		{"extension flag with no extensions", authData("x", FlagUP|FlagUV|flagED, 1), "the authenticator data says extensions follow, and none do"},
	} {
		if _, err := ParseAuthenticatorData(c.in); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}
