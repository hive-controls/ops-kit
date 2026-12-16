package mcp_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// One tools/call carrying several commands is one decision: a later denied command must not leave an
// earlier command's override token consumed.
func TestScopeProxyMultiCommandCallConsumesNothingWhenDenied(t *testing.T) {
	t.Setenv("OPSKIT_TEST_MCP_UPSTREAM", "1")
	repoDir := t.TempDir()
	ovr := filepath.Join(t.TempDir(), ".opskit")
	if _, _, err := policy.CreateOverride(ovr, "git-force-push", "git:push:force", repoDir, "test", 10*time.Minute, time.Time{}); err != nil {
		t.Fatal(err)
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":["git push --force origin x","rm -rf /"]}}}` + "\n"

	var stdout, stderr bytes.Buffer
	if err := mcp.ServeProxy(context.Background(), mcp.ProxyOptions{
		Command:      os.Args[0],
		Args:         []string{"-test.run=TestHelperMCPUpstream"},
		RepoRoot:     repoDir,
		OverridesDir: ovr,
	}, strings.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatalf("ServeProxy: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "blocked by opskit proxy") {
		t.Fatalf("want the call blocked: %s", stdout.String())
	}
	entries, _ := os.ReadDir(ovr)
	n := 0
	for _, de := range entries {
		if strings.HasSuffix(de.Name(), ".json") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("a blocked call must consume no token: %d left, want 1", n)
	}
}
