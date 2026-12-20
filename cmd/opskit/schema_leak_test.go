package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pastedToken looks like a token typed where a reference belongs.
const pastedToken = "tok-PASTED-0123456789abcdef0123456789"

func assertNoPastedToken(t *testing.T, what, out string) {
	t.Helper()
	if strings.Contains(out, pastedToken) || strings.Contains(out, "PASTED") {
		t.Fatalf("%s printed the token value:\n%s", what, out)
	}
}

func TestEquipSecretDoesNotPrintAValue(t *testing.T) {
	_, cfgDir, _ := isolateEnv(t, t.TempDir())
	var out, errb bytes.Buffer
	code := run([]string{"equip", "secret", "GITHUB_TOKEN", pastedToken}, &out, &errb)
	if code == 0 {
		t.Fatalf("a token value was accepted as a reference:\n%s%s", out.String(), errb.String())
	}
	assertNoPastedToken(t, "equip secret", out.String()+errb.String())
	if !strings.Contains(errb.String(), "/secrets/GITHUB_TOKEN") {
		t.Fatalf("the refusal does not say where:\n%s", errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(cfgDir, "equip.yaml")); strings.Contains(string(b), pastedToken) {
		t.Fatal("the token value reached equip.yaml")
	}
}

func TestProfileSetMCPDoesNotPrintAValue(t *testing.T) {
	_, cfgDir, _ := isolateEnv(t, t.TempDir())
	profilePath := filepath.Join(cfgDir, "profile.yaml")
	if err := os.WriteFile(profilePath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := run([]string{"profile", "set-mcp", "x", "--command", "x", "--env-ref", "API_KEY=" + pastedToken}, &out, &errb)
	if code == 0 {
		t.Fatalf("a token value was accepted as an env reference:\n%s%s", out.String(), errb.String())
	}
	assertNoPastedToken(t, "profile set-mcp", out.String()+errb.String())
	if b, _ := os.ReadFile(profilePath); strings.Contains(string(b), pastedToken) {
		t.Fatal("the token value reached profile.yaml")
	}
}

// TestCockpitCommandsDoNotPrintAValueInTheFile: profile.yaml already holds a
// token where a reference belongs (the hand edit this command replaces). No
// cockpit command may print it, and none may change the file.
func TestCockpitCommandsDoNotPrintAValueInTheFile(t *testing.T) {
	profilePath := cockpitTestEnv(t)
	doc := "version: 1\ncockpit_url: https://cockpit.example\ncockpit:\n  machine_id: workstation\n  ingest_token_ref: " + pastedToken + "\n"
	if err := os.WriteFile(profilePath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"connect", "--url", "https://cockpit.example", "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--no-check"},
		{"connect", "--url", "https://cockpit.example", "--machine-id", "workstation", "--machine-token-ref", "env.TEST_COCKPIT_MACHINE", "--dry-run"},
		{"disconnect"},
		{"status"},
	} {
		code, out, errOut := runCockpitCLI(t, args...)
		if code == 0 {
			t.Errorf("%v: exit 0 on an invalid profile.yaml\n%s%s", args, out, errOut)
		}
		assertNoPastedToken(t, strings.Join(args[:1], " "), out+errOut)
		if !strings.Contains(errOut, "/cockpit/ingest_token_ref") {
			t.Errorf("%v: the error does not say where:\n%s", args, errOut)
		}
		if got := readFileOrEmpty(t, profilePath); got != doc {
			t.Fatalf("%v changed profile.yaml:\n%s", args, got)
		}
	}
}
