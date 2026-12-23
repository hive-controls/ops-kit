package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/hive-controls/ops-kit/internal/paths"
)

// The policy's path checks go through the bounded resolver: a path it does not understand is not exempt as a
// template, and a link to a network path is checked by name without a lookup on the network.
func TestTemplateExemptionNeedsAUnderstoodPath(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, ".env.sample"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !isExemptEnvTemplate(base, ".env.sample", testAnalysisTimeout) {
		t.Fatal("a template in the working directory was not exempt")
	}
	for _, p := range []string{
		`//example-host.invalid/share/.env.sample`,
		`\\example-host.invalid\share\.env.sample`,
	} {
		if isExemptEnvTemplate(base, p, testAnalysisTimeout) {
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
	looked := recordLookups(t)
	hit := isSecretTargetMemo(nil, base, "innocent.txt", nil, testAnalysisTimeout)
	// The link's name is innocent; its target is not looked up but is read by name.
	if seen := looked(); !lookedAt(seen, "innocent.txt") {
		t.Errorf("the link itself was not looked at (lookups %q): the check below sees nothing", seen)
	} else if lookedAt(seen, "example-host.invalid") {
		t.Errorf("checking a link to a network path looked it up on the network: %q", seen)
	}
	if !hit {
		t.Errorf("a link to a network .env was not reported by the name its target gives")
	}
	if !isSecretTargetMemo(nil, base, target, nil, testAnalysisTimeout) {
		t.Errorf("the secret name %q on a network path was not reported", target)
	}
}

// recordLookups records the path of every file-system lookup the resolver makes until the test ends, stalling none:
// a test proves what was looked up by what the code did, not by how long it took. looked returns them so far.
func recordLookups(t *testing.T) (looked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	restore := paths.StallLookupsForTest(0, func(p string, _ bool) {
		mu.Lock()
		seen = append(seen, p)
		mu.Unlock()
	})
	t.Cleanup(restore)
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// lookedAt reports whether one of the lookups names part, case ignored (Windows lookups are folded).
func lookedAt(lookups []string, part string) bool {
	for _, p := range lookups {
		if strings.Contains(strings.ToLower(p), strings.ToLower(part)) {
			return true
		}
	}
	return false
}
