package hookrt_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/hookrt"
)

// Through the hook, a command that removes the data directory by a relative name after a cd to its parent is
// refused as the permanent guard-file rule, like the absolute form; the same text elsewhere is allowed.
func TestHookRefusesTheDataDirectoryAfterACd(t *testing.T) {
	e := newDenyEnv(t)
	parent := filepath.ToSlash(filepath.Dir(e.data))
	name := filepath.Base(e.data)
	run := func(cmd string) string {
		payload := `{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Bash","tool_input":{"command":` + mustJSON(t, cmd) + `},"cwd":` + mustJSON(t, e.repo) + `}`
		var out, errBuf bytes.Buffer
		hookrt.Run(hookrt.Options{Harness: "claude", Event: "PreToolUse", Resolver: e.resolver("linux"), OverridesDir: e.over}, strings.NewReader(payload), &out, &errBuf)
		return out.String()
	}
	for _, cmd := range []string{
		"cd " + parent + " && rm -rf " + name,
		"cd " + parent + " && mv " + name + " " + name + ".old",
		"cd " + filepath.ToSlash(e.data) + " && rm -rf .",
		"cd " + filepath.ToSlash(e.data) + " && mkfifo approvals-trust.json",
	} {
		if got := run(cmd); !strings.Contains(got, "override-tamper") || strings.Contains(got, "opskit override --rule") {
			t.Errorf("%q: want the permanent override-tamper refusal, got %s", cmd, got)
		}
	}
	if got := run("cd " + filepath.ToSlash(e.repo) + " && rm -rf " + name); strings.Contains(got, "deny") {
		t.Errorf("a folder in the repository named like the data directory: want allow, got %s", got)
	}
}
