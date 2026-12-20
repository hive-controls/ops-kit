package formats

import (
	"errors"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// leakValue looks like a token someone pasted where a reference belongs.
const leakValue = "tok-PASTED-0123456789abcdef0123456789"

func TestSchemaErrorNeverRepeatsTheValue(t *testing.T) {
	cases := []struct {
		name  string
		load  func([]byte) error
		doc   string
		where string // the location the error must name
	}{
		{"pattern (token ref)", loadProfile, "version: 1\ncockpit:\n  ingest_token_ref: " + leakValue + "\n", "/cockpit/ingest_token_ref"},
		{"enum", loadProfile, "version: 1\ndefault_profile: " + leakValue + "\n", "/default_profile"},
		{"type", loadProfile, "version: 1\nhooks:\n  enabled: " + leakValue + "\n", "/hooks/enabled"},
		{"const", loadProfile, "version: " + leakValue + "\n", "/version"},
		{"min length", loadProfile, "version: 1\ncockpit_url: ''\n", "/cockpit_url"},
		{"equip secret value", loadEquip, "version: 1\nsecrets:\n  GITHUB_TOKEN: " + leakValue + "\n", "/secrets/GITHUB_TOKEN"},
		{"mcp env ref", loadProfile, "version: 1\nmcps:\n  x:\n    command: x\n    env_refs:\n      API_KEY: " + leakValue + "\n", "/mcps/x/env_refs/API_KEY"},
		{"fleet seed token", loadFleet, "version: 1\nseed:\n  cockpit:\n    read_token_ref: " + leakValue + "\n", "/seed/cockpit/read_token_ref"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.load([]byte(tc.doc))
			if err == nil {
				t.Fatal("the document was accepted")
			}
			if strings.Contains(err.Error(), leakValue) || strings.Contains(err.Error(), "PASTED") {
				t.Fatalf("the error repeats the value: %v", err)
			}
			if !strings.Contains(err.Error(), "'"+tc.where+"'") {
				t.Fatalf("the error does not name %s: %v", tc.where, err)
			}
			var se *SchemaError
			var ve *jsonschema.ValidationError
			if !errors.As(err, &se) || !errors.As(err, &ve) {
				t.Fatalf("want a *SchemaError wrapping the validator's error, got %T", err)
			}
		})
	}
}

func TestSchemaErrorNamesUnknownAndMissingKeys(t *testing.T) {
	err := loadProfile([]byte("cokpit_url: https://cockpit.example\n"))
	if err == nil || !strings.Contains(err.Error(), "cokpit_url") || !strings.Contains(err.Error(), "version") {
		t.Fatalf("an unknown key and a missing key should both be named: %v", err)
	}
	if strings.Contains(err.Error(), "cockpit.example") {
		t.Fatalf("the value of the unknown key was repeated: %v", err)
	}
}

func loadProfile(b []byte) error { _, err := LoadProfileYAML(b); return err }
func loadEquip(b []byte) error   { _, err := LoadEquipYAML(b); return err }
func loadFleet(b []byte) error   { _, err := LoadFleetYAML(b); return err }
