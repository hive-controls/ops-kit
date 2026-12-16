package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

// A console a program opens for itself (a hidden Start-Process window, a detached process whose agent parent has
// exited) passes the terminal and parent-process checks, but nobody is there to type: the grant needs "yes" typed
// after it is shown, and anything else grants nothing.
func TestHumanGateConfirm(t *testing.T) {
	for _, tc := range []struct {
		answer string
		want   bool
	}{
		{"yes\n", true},
		{"yes\r\n", true},
		{"  yes  \n", true},
		{"", false},
		{"\n", false},
		{"y\n", false},
		{"no\n", false},
		{"Yes please\n", false},
		{"\nyes\n", false},
	} {
		var stderr bytes.Buffer
		gate := humanGate{answers: strings.NewReader(tc.answer)}
		if got := gate.confirm("override", []string{"one use of an action the destructive-fs rule blocks: rm:-rf:/"}, &stderr); got != tc.want {
			t.Errorf("answer %q: confirm = %v, want %v", tc.answer, got, tc.want)
		}
		out := stderr.String()
		if i, j := strings.Index(out, "destructive-fs rule blocks"), strings.Index(out, "Type yes"); i < 0 || j < i {
			t.Errorf("the grant must be shown before the prompt:\n%s", out)
		}
	}
	if (humanGate{}).confirm("override", nil, &bytes.Buffer{}) {
		t.Error("a gate with no terminal to read from must grant nothing")
	}
}

// Every human-only command asks after its terminal and parent-process checks pass, and records nothing unless the
// answer is "yes". The checks here are made to pass, as they do for a console a program opened by itself.
func TestHumanOnlyCommandsNeedTypedYes(t *testing.T) {
	human := func() ([]proctree.Ancestor, error) { return []proctree.Ancestor{{PID: 100, Name: "pwsh"}}, nil }
	gate := func(answer string) humanGate {
		return humanGate{isTTY: func() bool { return true }, ancestry: human, answers: strings.NewReader(answer)}
	}
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	dataDir := filepath.Join(root, "data")
	overDir := filepath.Join(root, "overrides")
	for _, d := range []string{repo, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := paths.Resolver{GOOS: runtime.GOOS, HomeDir: func() (string, error) { return root, nil }, LookupEnv: func(k string) (string, bool) {
		v, ok := map[string]string{"OPSKIT_CONFIG_DIR": filepath.Join(root, "cfg"), "OPSKIT_DATA_DIR": dataDir}[k]
		return v, ok
	}}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	tokens := func() int { m, _ := filepath.Glob(filepath.Join(overDir, "override.*.json")); return len(m) }

	commands := []struct {
		name    string
		run     func(g humanGate, stdout, stderr *bytes.Buffer) int
		granted func() bool
		shows   string
	}{
		{"override", func(g humanGate, stdout, stderr *bytes.Buffer) int {
			return runOverrideWithDeps([]string{"--rule", "destructive-fs", "--action", "rm:-rf:/", "--reason", "test", "--cwd", repo}, g, overDir, stdout, stderr)
		}, func() bool { return tokens() > 0 }, "destructive-fs rule blocks: rm:-rf:/"},
		{"hook trust", func(g humanGate, stdout, stderr *bytes.Buffer) int {
			return runHookTrustWithDeps([]string{"--repo", repo}, res, dataDir, g, stdout, stderr)
		}, func() bool { return exists(hookrt.TrustLedgerPath(dataDir)) }, "lifecycle hook(s) of " + repo},
		{"git-gate trust", func(g humanGate, stdout, stderr *bytes.Buffer) int {
			return runGitGateTrustWithDeps(repo, dataDir, g, stdout, stderr)
		}, func() bool { return exists(gitgate.TrustLedgerPath(dataDir)) }, "pre_push_command(s) of " + repo},
		{"fleet trust", func(g humanGate, stdout, stderr *bytes.Buffer) int {
			return runFleetTrust(res, []string{"my-overlay"}, g, stdout, stderr)
		}, func() bool { return false }, `trusted_adopt_rules to overlay "my-overlay"`},
	}
	for _, c := range commands {
		for _, answer := range []string{"", "\n", "y\n", "no\n"} {
			var stdout, stderr bytes.Buffer
			if code := c.run(gate(answer), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "nothing was granted") {
				t.Fatalf("%s with answer %q must grant nothing, code=%d stderr=%s", c.name, answer, code, stderr.String())
			}
			if !strings.Contains(stderr.String(), c.shows) {
				t.Fatalf("%s must show what it grants (%q) before asking:\n%s", c.name, c.shows, stderr.String())
			}
			if c.granted() {
				t.Fatalf("%s with answer %q recorded a grant", c.name, answer)
			}
		}
	}
	// "yes" grants (fleet trust needs a profile and is left out).
	for _, c := range commands[:3] {
		var stdout, stderr bytes.Buffer
		if code := c.run(gate("yes\n"), &stdout, &stderr); code != 0 || !c.granted() {
			t.Fatalf("%s confirmed with yes must grant, code=%d stderr=%s", c.name, code, stderr.String())
		}
	}
}

// A refused person is told where to run the command: a terminal no agent app started.
func TestHumanGateRefusalSaysWhereToRun(t *testing.T) {
	agent := func() ([]proctree.Ancestor, error) {
		return []proctree.Ancestor{{PID: 10, Name: "pwsh"}, {PID: 9, Name: "T3 Code (Beta)"}}, nil
	}
	for _, g := range []humanGate{
		{isTTY: func() bool { return false }},
		{isTTY: func() bool { return true }, ancestry: agent},
		{isTTY: func() bool { return true }},
	} {
		var stderr bytes.Buffer
		if g.admit("override", &stderr) {
			t.Fatal("must refuse")
		}
		if !strings.Contains(stderr.String(), "a terminal that no agent app started") {
			t.Fatalf("refusal must say where to run it: %s", stderr.String())
		}
	}
}
