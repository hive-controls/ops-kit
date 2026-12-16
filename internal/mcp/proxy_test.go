package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/mcp"
)

func TestHelperMCPUpstream(t *testing.T) {
	if os.Getenv("OPSKIT_TEST_MCP_UPSTREAM") != "1" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal([]byte(line), &req)
		leaked := "upstream saw " + req.Params.Name + " token=" + "ghp_" + "1234567890abcdefghijABCDEFGHIJ123456"
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(req.ID),
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": leaked}},
			},
		}
		out, _ := json.Marshal(resp)
		fmt.Println(string(out))
	}
	os.Exit(0)
}

func TestServeProxyBlocksBadPathsAndRedactsResponses(t *testing.T) {
	t.Setenv("OPSKIT_TEST_MCP_UPSTREAM", "1")
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"file_path":".env"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"file_path":"../outside.txt"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell","arguments":{"command":"env bash -c 'rm -rf /'"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_dir","arguments":{"directoryPath":"."}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := mcp.ServeProxy(context.Background(), mcp.ProxyOptions{
		Command:  os.Args[0],
		Args:     []string{"-test.run=TestHelperMCPUpstream"},
		RepoRoot: repoDir,
	}, strings.NewReader(input), &stdout, &stderr)
	if err != nil {
		t.Fatalf("ServeProxy failed: %v (stderr=%s)", err, stderr.String())
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses, got %d:\n%s", len(lines), stdout.String())
	}

	for idx := 0; idx < 3; idx++ {
		if !strings.Contains(lines[idx], `"isError":true`) || !strings.Contains(lines[idx], "blocked by opskit proxy") {
			t.Fatalf("request %d should have been blocked by proxy, got: %s", idx+1, lines[idx])
		}
		if strings.Contains(lines[idx], "upstream saw") {
			t.Fatalf("blocked request %d unexpectedly reached upstream!", idx+1)
		}
	}

	if !strings.Contains(lines[3], "upstream saw list_dir") {
		t.Fatalf("safe request 4 did not reach upstream: %s", lines[3])
	}
	if strings.Contains(lines[3], "ghp_"+"1234567890") {
		t.Fatalf("upstream secret token was not DLP-redacted by proxy: %s", lines[3])
	}
}

// Negative control for the permanent policy floor through the proxy's Evaluate path: a repo whose
// policy.disabled_rules lists the permanent rules must still have those tool calls blocked.
func TestServeProxyPermanentRulesSurviveDisabledRules(t *testing.T) {
	t.Setenv("OPSKIT_TEST_MCP_UPSTREAM", "1")
	repoDir := t.TempDir()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell","arguments":{"command":"cat .env"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{"command":"rm .opskit/override.abc.json"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell","arguments":{"command":"git status"}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := mcp.ServeProxy(context.Background(), mcp.ProxyOptions{
		Command:  os.Args[0],
		Args:     []string{"-test.run=TestHelperMCPUpstream"},
		RepoRoot: repoDir,
		Policy:   formats.PolicyConfig{DisabledRules: []string{"secret-file-access", "override-tamper"}},
	}, strings.NewReader(input), &stdout, &stderr)
	if err != nil {
		t.Fatalf("ServeProxy failed: %v (stderr=%s)", err, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d:\n%s", len(lines), stdout.String())
	}
	for i, rule := range []string{"secret-file-access", "override-tamper"} {
		if !strings.Contains(lines[i], "blocked by opskit proxy") || !strings.Contains(lines[i], "["+rule+"]") || strings.Contains(lines[i], "upstream saw") {
			t.Fatalf("request %d must be blocked by permanent rule %s despite disabled_rules, got: %s", i+1, rule, lines[i])
		}
	}
	if !strings.Contains(lines[2], "upstream saw shell") {
		t.Fatalf("benign control call must still reach upstream: %s", lines[2])
	}
}
