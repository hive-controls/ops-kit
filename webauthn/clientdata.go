package webauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// The client data types (WebAuthn, "CollectedClientData"). The caller checks which one it expects.
const (
	TypeGet    = "webauthn.get"    // an assertion
	TypeCreate = "webauthn.create" // a registration
)

// ClientData is what ParseClientData read from clientDataJSON. The caller compares every field with what it
// expects; nothing here has been compared with anything.
type ClientData struct {
	Type         string // the type member, as sent
	Origin       string // the origin member, as sent
	CrossOrigin  bool   // the crossOrigin member; false when absent
	HasTopOrigin bool   // a topOrigin member is present, of any value
	challenge    string
}

// Challenge decodes the challenge member: unpadded base64url with zero padding bits, and nothing else (no padding,
// no other alphabet, and no CR or LF, which the standard library's decoder would skip). It refuses an empty
// challenge, so the zero ClientData has none to give. It sets no other length rule: compare the result in constant
// time with the challenge you issued, at your own fixed length; this package only refuses an empty one. The error
// texts are for people and logs: do not compare them.
func (c ClientData) Challenge() ([]byte, error) {
	if c.challenge == "" {
		return nil, errors.New("the challenge is empty")
	}
	if strings.ContainsAny(c.challenge, "\r\n") {
		return nil, errors.New("the challenge is not unpadded base64url")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(c.challenge)
	if err != nil {
		return nil, errors.New("the challenge is not unpadded base64url")
	}
	return b, nil
}

// maxJSONDepth bounds the nesting a client data object may have.
const maxJSONDepth = 16

// ParseClientData reads clientDataJSON strictly: valid UTF-8 holding exactly one JSON object, with no key twice in
// any object and nothing after it. type, challenge and origin are strings, crossOrigin is a boolean when present.
// Other keys are allowed and not read. It sets no size limit: the caller bounds b first. The error texts are for
// people and logs: do not compare them.
func ParseClientData(b []byte) (ClientData, error) {
	if !utf8.Valid(b) {
		return ClientData{}, errors.New("the client data is not valid UTF-8")
	}
	if err := strictJSONObject(b); err != nil {
		return ClientData{}, errors.New("the client data is not one JSON object: " + err.Error())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return ClientData{}, errors.New("the client data is not one JSON object")
	}
	var cd ClientData
	for _, f := range []struct {
		key string
		to  *string
	}{{"type", &cd.Type}, {"challenge", &cd.challenge}, {"origin", &cd.Origin}} {
		v, ok := raw[f.key]
		if !ok || len(v) == 0 || v[0] != '"' {
			return ClientData{}, fmt.Errorf("the client data has no %s string", f.key)
		}
		if err := json.Unmarshal(v, f.to); err != nil {
			return ClientData{}, fmt.Errorf("the client data's %s is not a string", f.key)
		}
	}
	if v, ok := raw["crossOrigin"]; ok {
		if err := json.Unmarshal(v, &cd.CrossOrigin); err != nil || (string(v) != "true" && string(v) != "false") {
			return ClientData{}, errors.New("the client data's crossOrigin is not true or false")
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
