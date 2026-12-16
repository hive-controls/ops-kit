package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The policy's path checks go through the bounded resolver: a path it does not understand is not exempt as a
// template, and a link to a network path is checked by name without a lookup on the network.
func TestTemplateExemptionNeedsAUnderstoodPath(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, ".env.sample"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !isExemptEnvTemplate(base, ".env.sample") {
		t.Fatal("a template in the working directory was not exempt")
	}
	for _, p := range []string{
		`//example-host.invalid/share/.env.sample`,
		`\\example-host.invalid\share\.env.sample`,
	} {
		if isExemptEnvTemplate(base, p) {
			t.Errorf("isExemptEnvTemplate(%q) = true: a path on another machine was exempted without being looked at", p)
		}
	}
}

func TestSecretTargetThroughALinkToANetworkPath(t *testing.T) {
	base := t.TempDir()
	target := `//example-host.invalid/share/.env`
	if runtime.GOOS == "windows" {
		target = `\\example-host.invalid\share\.env`
	}
	if err := os.Symlink(target, filepath.Join(base, "innocent.txt")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	start := time.Now()
	hit := isSecretTarget(base, "innocent.txt", nil)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("checking a link to a network path took %v", d)
	}
	// The link's name is innocent; its target is not looked up but is read by name, and nothing hangs.
	if !hit {
		t.Errorf("a link to a network .env was not reported by the name its target gives")
	}
	if !isSecretTarget(base, target, nil) {
		t.Errorf("the secret name %q on a network path was not reported", target)
	}
}
