package webauthn

import (
	"bytes"
	"crypto/subtle"
	"strings"
	"testing"
)

const goodClient = `{"type":"webauthn.get","challenge":"AAECAw","origin":"https://passkey.example.test","crossOrigin":false}`

func TestParseClientDataReadsTheFields(t *testing.T) {
	cd, err := ParseClientData([]byte(goodClient))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := cd.Challenge()
	if err != nil || !bytes.Equal(ch, []byte{0, 1, 2, 3}) {
		t.Fatalf("challenge %x, %v", ch, err)
	}
	if cd.Type != TypeGet || cd.Origin != "https://passkey.example.test" || cd.CrossOrigin || cd.HasTopOrigin {
		t.Fatalf("%+v", cd)
	}
	// The values are reported as sent, for the caller to compare: another type, crossOrigin true and a
	// topOrigin of any value are not refused here.
	cd, err = ParseClientData([]byte(`{"type":"webauthn.create","challenge":"","origin":"","crossOrigin":true,"topOrigin":7}`))
	if err != nil {
		t.Fatal(err)
	}
	// The empty challenge member parses (it is a string); Challenge refuses it (TestClientDataEmptyChallengeRefused).
	if ch, err := cd.Challenge(); err == nil {
		t.Fatalf("an empty challenge: %x", ch)
	}
	if cd.Type != TypeCreate || cd.Origin != "" || !cd.CrossOrigin || !cd.HasTopOrigin {
		t.Fatalf("%+v", cd)
	}
	// Unknown keys are allowed and not read, nested ones included; crossOrigin may be absent.
	if _, err := ParseClientData([]byte(`{"type":"webauthn.get","challenge":"AA","origin":"o","other_keys_can_be_added_here":"x","tokenBinding":{"status":"present","list":[1,{"a":null}]}}`)); err != nil {
		t.Fatal(err)
	}
	// Whitespace around and inside the object is JSON, and allowed.
	if _, err := ParseClientData([]byte(" \n{ \"type\" : \"webauthn.get\" , \"challenge\":\"AA\",\"origin\":\"o\" }\n ")); err != nil {
		t.Fatal(err)
	}
}

// Each rule of ParseClientData, negated alone, is refused with its own reason.
func TestParseClientDataRefusesEachRule(t *testing.T) {
	nested := func(depth int) string {
		return `{"type":"webauthn.get","challenge":"AA","origin":"o","x":` + strings.Repeat(`[`, depth) + strings.Repeat(`]`, depth) + `}`
	}
	notObject := "the client data is not one JSON object: "
	for _, c := range []struct {
		name, in, want string
	}{
		{"empty", ``, notObject + "it does not parse"},
		{"not UTF-8", `{"type":"webauthn.get","challenge":"AA","origin":"o","x":"` + "\xff" + `"}`, "the client data is not valid UTF-8"},
		{"an overlong UTF-8 encoding", `{"type":"webauthn.get","challenge":"AA","origin":"o","x":"` + "\xc0\xaf" + `"}`, "the client data is not valid UTF-8"},
		{"not JSON", `type=webauthn.get`, notObject + "it does not parse"},
		{"an array", `["webauthn.get"]`, notObject + "it is not an object"},
		{"a string", `"webauthn.get"`, notObject + "it is not an object"},
		{"a number", `7`, notObject + "it is not an object"},
		{"null", `null`, notObject + "it is not an object"},
		{"a second object", goodClient + ` {}`, notObject + "something follows the object"},
		{"trailing garbage", goodClient + `x`, notObject + "something follows the object"},
		{"a trailing comma inside", `{"type":"webauthn.get","challenge":"AA","origin":"o",}`, notObject + "it does not parse"},
		{"truncated", goodClient[:len(goodClient)-1], notObject + "it does not parse"},
		{"truncated inside a string", goodClient[:20], notObject + "it does not parse"},
		{"a key not a string", `{1:"webauthn.get"}`, notObject + "it does not parse"},
		{"duplicate key, the valid value last", `{"type":"x","type":"webauthn.get","challenge":"AA","origin":"o"}`, notObject + "a key appears twice"},
		{"duplicate challenge", `{"type":"webauthn.get","challenge":"AA","origin":"o","challenge":"AQ"}`, notObject + "a key appears twice"},
		{"duplicate key in a nested object", `{"type":"webauthn.get","challenge":"AA","origin":"o","t":{"s":"a","s":"b"}}`, notObject + "a key appears twice"},
		{"duplicate key in an object in an array", `{"type":"webauthn.get","challenge":"AA","origin":"o","t":[{"s":1,"s":2}]}`, notObject + "a key appears twice"},
		{"nested 16 deep", nested(16), notObject + "it is nested too deeply"},
		{"no type", `{"challenge":"AA","origin":"o"}`, "the client data has no type string"},
		{"no challenge", `{"type":"webauthn.get","origin":"o"}`, "the client data has no challenge string"},
		{"no origin", `{"type":"webauthn.get","challenge":"AA"}`, "the client data has no origin string"},
		{"type a number", `{"type":1,"challenge":"AA","origin":"o"}`, "the client data has no type string"},
		{"type null", `{"type":null,"challenge":"AA","origin":"o"}`, "the client data has no type string"},
		{"challenge an array", `{"type":"webauthn.get","challenge":["AA"],"origin":"o"}`, "the client data has no challenge string"},
		{"origin an object", `{"type":"webauthn.get","challenge":"AA","origin":{}}`, "the client data has no origin string"},
		{"crossOrigin a string", `{"type":"webauthn.get","challenge":"AA","origin":"o","crossOrigin":"false"}`, "the client data's crossOrigin is not true or false"},
		{"crossOrigin null", `{"type":"webauthn.get","challenge":"AA","origin":"o","crossOrigin":null}`, "the client data's crossOrigin is not true or false"},
		{"crossOrigin a number", `{"type":"webauthn.get","challenge":"AA","origin":"o","crossOrigin":0}`, "the client data's crossOrigin is not true or false"},
	} {
		_, err := ParseClientData([]byte(c.in))
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// One level less than the limit is read.
	if _, err := ParseClientData([]byte(nested(15))); err != nil {
		t.Errorf("nested 15 deep: %v", err)
	}
}

// The challenge is unpadded base64url with zero padding bits, and nothing else.
func TestClientDataChallengeIsStrictBase64URL(t *testing.T) {
	with := func(ch string) ClientData {
		t.Helper()
		cd, err := ParseClientData([]byte(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"o"}`))
		if err != nil {
			t.Fatal(err)
		}
		return cd
	}
	if b, err := with("_-8").Challenge(); err != nil || !bytes.Equal(b, []byte{0xff, 0xef}) {
		t.Fatalf("the URL alphabet: %x, %v", b, err)
	}
	for name, ch := range map[string]string{
		"padded":                "AAECAw==",
		"the standard alphabet": "+/8",
		"non-zero padding bits": "AAECAx",
		"one character":         "A",
		"not base64":            "*",
		"a space":               "AA EC",
	} {
		if b, err := with(ch).Challenge(); err == nil {
			t.Errorf("%s: decoded to %x", name, b)
		}
	}
	// The standard library's decoder skips CR and LF; Challenge does not, so one challenge has one spelling. Each
	// of these would decode to 00010203 if they were skipped.
	for name, ch := range map[string]string{
		"LF inside":     `AAEC\nAw`,
		"CR inside":     `AAEC\rAw`,
		"CRLF inside":   `AAEC\r\nAw`,
		"LF at the end": `AAECAw\n`,
		"LF first":      `\nAAECAw`,
		"only LF":       `\n`,
	} {
		if b, err := with(ch).Challenge(); err == nil || err.Error() != "the challenge is not unpadded base64url" {
			t.Errorf("%s: %x, %v", name, b, err)
		}
	}
}

// An empty challenge member, and the zero ClientData, give no challenge: so a caller whose own expected
// challenge is missing (nil or empty) can never get a match from them.
func TestClientDataEmptyChallengeRefused(t *testing.T) {
	// The hazard is real: an empty result compares equal to a missing expectation.
	if subtle.ConstantTimeCompare([]byte{}, nil) != 1 || !bytes.Equal([]byte{}, nil) {
		t.Fatal("the standard library no longer treats an empty and a nil slice as equal")
	}
	cd, err := ParseClientData([]byte(`{"type":"webauthn.get","challenge":"","origin":"o"}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]ClientData{"an empty member": cd, "the zero ClientData": {}} {
		got, err := c.Challenge()
		if err == nil || err.Error() != "the challenge is empty" || got != nil {
			t.Errorf("%s: %x, %v", name, got, err)
		}
		// The way a caller goes wrong: it compares without looking at the error, against an expected challenge it
		// failed to find. Both compares of an empty result with an empty expectation would say "equal"; the nil
		// result with the error is what the caller must stop at, and the error is always there.
		for _, want := range [][]byte{nil, {}} {
			if err == nil && subtle.ConstantTimeCompare(got, want) == 1 {
				t.Errorf("%s: matched an expected challenge of %d bytes", name, len(want))
			}
		}
	}
	// One byte is the shortest challenge the package gives; any longer rule is the caller's.
	if b, err := (ClientData{challenge: "AA"}).Challenge(); err != nil || !bytes.Equal(b, []byte{0}) {
		t.Fatalf("one byte: %x, %v", b, err)
	}
}
