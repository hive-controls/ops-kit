package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

// TestSyncHealsAnOlderClaudeMatcherInPlace: an installation an earlier release synced (its PreToolUse and
// PostToolUse matchers without PowerShell, recorded as such in kit.lock) is rewritten by the next sync with the
// PowerShell tool in the matcher. The entry is replaced, not joined by a second one, the user's own hook stays,
// and a further sync changes nothing.
func TestSyncHealsAnOlderClaudeMatcherInPlace(t *testing.T) {
	const older, current = `"matcher": "Bash|Read|Edit|Write|MultiEdit"`, `"matcher": "Bash|PowerShell|Read|Edit|Write|MultiEdit"`
	s := newHooksScenario(t)
	s.setHooks("true")
	s.mustSync()
	settings := filepath.Join(s.home, ".claude", "settings.json")
	raw, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), current) != 2 {
		t.Fatalf("sync must write the PowerShell matcher on PreToolUse and PostToolUse:\n%s", raw)
	}

	// What the earlier release left: its matcher in the file and the digest of that projection in kit.lock.
	old := strings.ReplaceAll(string(raw), current, older)
	if err := os.WriteFile(settings, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := harness.HookEventsDigest([]byte(old), []string{"hooks"}, []string{"SessionStart", "PreToolUse", "PostToolUse", "Stop"})
	if digest == "" {
		t.Fatal("no opskit hook entries in the older projection")
	}
	lockPath := filepath.Join(s.data, "kit.lock")
	lockRaw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	var lock map[string]any
	if err := json.Unmarshal(lockRaw, &lock); err != nil {
		t.Fatal(err)
	}
	entries, _ := lock["entries"].(map[string]any)
	patched := false
	for key, v := range entries {
		if e, ok := v.(map[string]any); ok && strings.HasSuffix(filepath.ToSlash(key), ".claude/settings.json") {
			e["sha256"] = digest
			patched = true
		}
	}
	if !patched {
		t.Fatalf("kit.lock has no entry for Claude Code's settings:\n%s", lockRaw)
	}
	out, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, out, 0o600); err != nil {
		t.Fatal(err)
	}

	s.mustSync()
	healed, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	h := string(healed)
	if strings.Contains(h, older) || strings.Count(h, current) != 2 {
		t.Fatalf("sync did not heal the older matcher in place:\n%s", h)
	}
	if n := strings.Count(h, "opskit hook claude PreToolUse"); n != 1 {
		t.Fatalf("sync left %d opskit PreToolUse entries, want 1:\n%s", n, h)
	}
	if !strings.Contains(h, "/opt/user/pre-guard") {
		t.Fatalf("the user's own hook was lost:\n%s", h)
	}
	s.lockShas()
	if code, stdout, errOut := s.sync("--check"); code != 0 {
		t.Fatalf("a further sync must change nothing: code=%d stdout=%s stderr=%s", code, stdout, errOut)
	}
}
