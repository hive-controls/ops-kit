package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

// `opskit override ... < /dev/null` (or `< NUL` on Windows) must not pass for a human at a terminal. The ancestry
// check is the second gate; here it is made to say "human" so the terminal check alone has to refuse.
func TestHumanOnlyCommandsRefuseNullDeviceStdin(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if isStdinTTY(null) {
		t.Fatalf("isStdinTTY(%s) must be false", os.DevNull)
	}
	human := func() ([]proctree.Ancestor, error) { return []proctree.Ancestor{{PID: 100, Name: "zsh"}}, nil }
	isTTY := func() bool { return isStdinTTY(null) }

	root := t.TempDir()
	overDir := filepath.Join(root, "overrides")
	var stdout, stderr bytes.Buffer
	code := runOverrideWithDeps([]string{"--rule", "destructive-fs", "--action", "rm:-rf:/", "--reason", "test", "--cwd", root}, humanGate{isTTY: isTTY, ancestry: human, answers: strings.NewReader("yes\n")}, overDir, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("override with null-device stdin must be refused, code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if tokens, _ := filepath.Glob(filepath.Join(overDir, "override.*.json")); len(tokens) != 0 {
		t.Fatalf("no override token may be minted, found %v", tokens)
	}

	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := runGitGateTrustWithDeps(repo, filepath.Join(root, "data"), humanGate{isTTY: isTTY, ancestry: human, answers: strings.NewReader("yes\n")}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("git-gate trust with null-device stdin must be refused, code=%d stderr=%s", code, stderr.String())
	}
	stderr.Reset()
	if code := runHookTrustWithDeps([]string{"--repo", repo}, paths.Resolver{GOOS: runtime.GOOS, HomeDir: func() (string, error) { return root, nil }, LookupEnv: func(k string) (string, bool) {
		return map[string]string{"OPSKIT_CONFIG_DIR": filepath.Join(root, "cfg"), "OPSKIT_DATA_DIR": filepath.Join(root, "data")}[k], k == "OPSKIT_CONFIG_DIR" || k == "OPSKIT_DATA_DIR"
	}}, filepath.Join(root, "data"), humanGate{isTTY: isTTY, ancestry: human, answers: strings.NewReader("yes\n")}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("hook trust with null-device stdin must be refused, code=%d stderr=%s", code, stderr.String())
	}
	stderr.Reset()
	res := paths.Resolver{GOOS: runtime.GOOS, HomeDir: func() (string, error) { return root, nil }, LookupEnv: func(k string) (string, bool) {
		v, ok := map[string]string{"OPSKIT_CONFIG_DIR": filepath.Join(root, "cfg"), "OPSKIT_DATA_DIR": filepath.Join(root, "data")}[k]
		return v, ok
	}}
	if code := runFleetTrust(res, []string{"my-overlay"}, stdinGate(null), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a terminal") {
		t.Fatalf("fleet trust with null-device stdin must be refused, code=%d stderr=%s", code, stderr.String())
	}
}
