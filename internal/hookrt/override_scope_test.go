package hookrt_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// A trusted blocking pre_tool_use lifecycle hook runs after the policy decision: when it blocks, the override the
// policy relied on must still be there. The second half (no hooks: allowed, token consumed) proves the token did
// match, so the first half is not passing vacuously.
func TestLifecycleBlockAfterPolicyAllowSpendsNoOverride(t *testing.T) {
	t.Setenv("HOOK_TEST_HELPER", "1")
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	overDir := filepath.Join(root, "overrides")
	repoDir := filepath.Join(root, "repo")
	for _, d := range []string{homeDir, cfgDir, dataDir, overDir, repoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := isolatedResolver(homeDir, cfgDir, dataDir)
	if _, _, err := policy.CreateOverride(overDir, "git-force-push", "git:push:force", repoDir, "test", 10*time.Minute, time.Time{}); err != nil {
		t.Fatal(err)
	}
	tokens := func() int {
		matches, _ := filepath.Glob(filepath.Join(overDir, "override.*.json"))
		return len(matches)
	}
	run := func() (int, string) {
		var out, errBuf bytes.Buffer
		code := hookrt.Run(hookrt.Options{
			Harness: "claude", Event: "PreToolUse", HomeDir: homeDir, DataDir: dataDir, Resolver: res, OverridesDir: overDir,
			AnalysisTimeout: testAnalysisTimeout,
		}, strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin feat/x"},"cwd":`+mustJSON(t, repoDir)+`}`), &out, &errBuf)
		return code, out.String()
	}

	blockCfg := &formats.LifecycleHooksConfig{PreToolUse: []formats.LifecycleHookSpec{{
		Name: "pre-blocker", Argv: helperArgv(t, "record", filepath.Join(root, "cap.json"), "1", "-", "blocked by repo hook"),
		Matcher: "Bash", OnFailure: "block",
	}}}
	writeOpskitLifecycleYAML(t, repoDir, blockCfg)
	if _, err := hookrt.RecordTrustedLifecycleHooks(dataDir, repoDir, blockCfg); err != nil {
		t.Fatal(err)
	}
	if code, out := run(); code != 2 || !strings.Contains(out, "blocked by repo hook") {
		t.Fatalf("want the lifecycle hook to block, code=%d out=%s", code, out)
	}
	if n := tokens(); n != 1 {
		t.Fatalf("a call blocked by a lifecycle hook must not spend the override: %d tokens left, want 1", n)
	}

	writeOpskitLifecycleYAML(t, repoDir, nil)
	if code, out := run(); code != 0 || strings.Contains(out, "deny") {
		t.Fatalf("control: without hooks the override must allow the call, code=%d out=%s", code, out)
	}
	if n := tokens(); n != 0 {
		t.Fatalf("control: the allowed call must consume the override, %d left", n)
	}
}
