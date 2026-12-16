package envclean_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/envclean"
)

func TestSanitizeForOS(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"HOME=/Users/example",
		"BWS_ACCESS_TOKEN=secret-bws",
		"bws_access_token=lower-bws",
		"OPSKIT_COCKPIT_READ_TOKEN=secret-cockpit",
		"opskit_cockpit_admin_token=lower-cockpit",
		"CLAUDE_OPS_TOKEN=secret-claude",
		"claude_ops_extra=lower-claude",
		"CUSTOM_SECRET=secret-custom",
		"custom_secret=lower-custom",
		"MALFORMED_NO_EQUALS",
		"KEEP_ME=ok",
	}
	baseSnapshot := slices.Clone(base)

	unixGot := envclean.SanitizeForOS("linux", base, []string{" CUSTOM_SECRET ", "", "   "})
	unixWant := []string{
		"PATH=/usr/bin",
		"HOME=/Users/example",
		"bws_access_token=lower-bws",
		"custom_secret=lower-custom",
		"KEEP_ME=ok",
	}
	if !reflect.DeepEqual(unixGot, unixWant) {
		t.Fatalf("SanitizeForOS(linux) = %v, want %v", unixGot, unixWant)
	}
	if !reflect.DeepEqual(base, baseSnapshot) {
		t.Fatalf("SanitizeForOS mutated input slice")
	}

	winGot := envclean.SanitizeForOS("windows", base, []string{"CUSTOM_SECRET"})
	winWant := []string{
		"PATH=/usr/bin",
		"HOME=/Users/example",
		"KEEP_ME=ok",
	}
	if !reflect.DeepEqual(winGot, winWant) {
		t.Fatalf("SanitizeForOS(windows) = %v, want %v", winGot, winWant)
	}

	// Sanitize uses runtime.GOOS.
	gotHost := envclean.Sanitize(base, []string{"CUSTOM_SECRET"})
	if runtime.GOOS == "windows" {
		if !reflect.DeepEqual(gotHost, winWant) {
			t.Fatalf("Sanitize() on windows = %v, want %v", gotHost, winWant)
		}
	} else {
		if !reflect.DeepEqual(gotHost, unixWant) {
			t.Fatalf("Sanitize() on %s = %v, want %v", runtime.GOOS, gotHost, unixWant)
		}
	}
}

func TestEquipSecretKeys(t *testing.T) {
	dir := t.TempDir()

	// Empty/whitespace path or missing file returns (nil, nil).
	for _, blank := range []string{"", "   "} {
		got, err := envclean.EquipSecretKeys(blank)
		if err != nil || got != nil {
			t.Fatalf("EquipSecretKeys(%q) = (%v, %v), want (nil, nil)", blank, got, err)
		}
	}
	if got, err := envclean.EquipSecretKeys(filepath.Join(dir, "missing.yaml")); err != nil || got != nil {
		t.Fatalf("EquipSecretKeys(missing) = (%v, %v), want (nil, nil)", got, err)
	}

	// Directory path, malformed YAML, plaintext secrets, and secrets: null fail closed.
	if got, err := envclean.EquipSecretKeys(dir); err == nil || got != nil {
		t.Fatalf("EquipSecretKeys(dir) = (%v, %v), want (nil, error)", got, err)
	}
	badPath := filepath.Join(dir, "bad-equip.yaml")
	if err := os.WriteFile(badPath, []byte("secrets: [not-a-map\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := envclean.EquipSecretKeys(badPath); err == nil || got != nil {
		t.Fatalf("EquipSecretKeys(bad YAML) = (%v, %v), want (nil, error)", got, err)
	}
	nullSecretsPath := filepath.Join(dir, "null-secrets.yaml")
	if err := os.WriteFile(nullSecretsPath, []byte("version: 1\nsecrets: null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := envclean.EquipSecretKeys(nullSecretsPath); err == nil || got != nil {
		t.Fatalf("EquipSecretKeys(secrets: null) = (%v, %v), want (nil, error)", got, err)
	}
	plaintextPath := filepath.Join(dir, "plaintext-equip.yaml")
	if err := os.WriteFile(plaintextPath, []byte("version: 1\nsecrets:\n  API_KEY: raw-plaintext-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := envclean.EquipSecretKeys(plaintextPath); err == nil || got != nil {
		t.Fatalf("EquipSecretKeys(plaintext secret) = (%v, %v), want (nil, error)", got, err)
	}

	// Valid equip.yaml without secrets returns (nil, nil).
	emptySecretsPath := filepath.Join(dir, "empty-secrets.yaml")
	if err := os.WriteFile(emptySecretsPath, []byte("version: 1\nproviders:\n  llm: example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := envclean.EquipSecretKeys(emptySecretsPath); err != nil || got != nil {
		t.Fatalf("EquipSecretKeys(no secrets) = (%v, %v), want (nil, nil)", got, err)
	}

	// Valid equip.yaml returns sorted unique key names only (never values).
	equipPath := filepath.Join(dir, "equip.yaml")
	equipYAML := `version: 1
secrets:
  ZEBRA_KEY: env.ZEBRA_KEY
  ALPHA_KEY: bws:00000000-0000-0000-0000-000000000001
  MID_KEY: keychain:opskit/mid
`
	if err := os.WriteFile(equipPath, []byte(equipYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := envclean.EquipSecretKeys(equipPath)
	if err != nil {
		t.Fatalf("EquipSecretKeys(valid) error: %v", err)
	}
	want := []string{"ALPHA_KEY", "MID_KEY", "ZEBRA_KEY"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("EquipSecretKeys() = %v, want %v", got, want)
	}

	// Symlinked equip.yaml and symlinked parent directory must fail closed.
	linkPath := filepath.Join(dir, "equip-link.yaml")
	if err := os.Symlink(equipPath, linkPath); err == nil {
		if got, err := envclean.EquipSecretKeys(linkPath); err == nil || got != nil {
			t.Fatalf("EquipSecretKeys(symlink) = (%v, %v), want (nil, error)", got, err)
		}
	}
	realSub := filepath.Join(dir, "real-sub")
	if err := os.MkdirAll(realSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSub, "equip.yaml"), []byte(equipYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	linkSub := filepath.Join(dir, "link-sub")
	if err := os.Symlink(realSub, linkSub); err == nil {
		if got, err := envclean.EquipSecretKeys(filepath.Join(linkSub, "equip.yaml")); err == nil || got != nil {
			t.Fatalf("EquipSecretKeys(parent dir symlink) = (%v, %v), want (nil, error)", got, err)
		}
	}
}

func TestEnvcleanDenylistClean(t *testing.T) {
	findings, err := denylist.ScanDir(".", denylist.Options{StrictCredentials: true})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected denylist findings: %+v", findings)
	}
}
