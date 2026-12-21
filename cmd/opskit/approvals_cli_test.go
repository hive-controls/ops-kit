package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/policy"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

// The opskit binary, on the best-prepared machine this version allows (phone approval on, a rule listed, a phone
// enrolled, a machine id, no daemon sessions), still offers nothing: it says why, and writes no request.
func TestShippedHookNeverWritesAnInbox(t *testing.T) {
	home := t.TempDir()
	cfg, data, repo := filepath.Join(home, "cfg"), filepath.Join(home, "data"), filepath.Join(home, "repo")
	for _, d := range []string{cfg, data, repo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfg)
	t.Setenv("OPSKIT_DATA_DIR", data)
	if err := os.WriteFile(filepath.Join(cfg, "profile.yaml"), []byte("version: 1\ncockpit:\n  machine_id: machine-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trust := `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[{"id":"cGhvbmUtMQ"}]}`
	if err := os.WriteFile(approvals.TrustPath(data), []byte(trust), 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := mustJSONString(t, repo)
	for _, c := range []struct{ harness, event, payload string }{
		{"claude", "PreToolUse", `{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"Bash","tool_input":{"command":"git push --force origin feature"},"cwd":` + cwd + `}`},
		{"gemini", "BeforeTool", `{"hook_event_name":"BeforeTool","session_id":"s-1","tool_name":"run_shell_command","tool_input":{"command":"git push --force origin feature"},"cwd":` + cwd + `}`},
		{"antigravity", "PreToolUse", `{"hookEventName":"PreToolUse","conversationId":"c-1","cwd":` + cwd + `,"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"git push --force origin feature"}}}`},
	} {
		var stdout, stderr bytes.Buffer
		runWithStdin([]string{"hook", c.harness, c.event}, strings.NewReader(c.payload), &stdout, &stderr)
		if !strings.Contains(stdout.String(), `"deny"`) || !strings.Contains(stdout.String(), "phone approval: not offered (this opskit cannot check a phone's answer yet)") {
			t.Fatalf("%s: %s", c.harness, stdout.String())
		}
	}
	if _, err := os.Stat(approvals.Dir(data)); !os.IsNotExist(err) {
		t.Fatalf("the shipped binary made the approvals folder (%v)", err)
	}
	var stdout, stderr bytes.Buffer
	if code := runWithStdin([]string{"approvals", "status"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Phone approval: present-inert (this opskit cannot check a phone's answer yet)") {
		t.Fatalf("status %d: %s %s", code, stdout.String(), stderr.String())
	}
}

func agentAncestry() ([]proctree.Ancestor, error) {
	return []proctree.Ancestor{{PID: 100, Name: "claude"}}, nil
}

func personAncestry() ([]proctree.Ancestor, error) {
	return []proctree.Ancestor{{PID: 100, Name: "zsh"}}, nil
}

func TestApprovalsTrustHumanGate(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }
	refusals := []struct {
		name string
		gate humanGate
		args []string
		code int
		want string
	}{
		{"no terminal", humanGate{isTTY: func() bool { return false }, answers: strings.NewReader("yes\n")}, []string{"--rule", "git-force-push"}, 1, "not a terminal"},
		{"agent parent", humanGate{isTTY: func() bool { return true }, ancestry: agentAncestry, answers: strings.NewReader("yes\n")}, []string{"--rule", "git-force-push"}, 1, "under the agent program"},
		{"not yes", humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("y\n")}, []string{"--rule", "git-force-push"}, 1, ""},
		{"never-list rule", humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("yes\n")}, []string{"--rule", "pipe-to-shell"}, 2, "can never be approved by phone"},
		{"permanent rule", humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("yes\n")}, []string{"--rule", "secret-file-access"}, 2, "can never be approved by phone"},
		{"unknown rule", humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("yes\n")}, []string{"--rule", "no-such-rule"}, 2, "not a rule this opskit knows"},
	}
	for _, r := range refusals {
		data := t.TempDir()
		var stdout, stderr bytes.Buffer
		code := runApprovalsWithDeps(append([]string{"trust"}, r.args...), data, r.gate, now, time.Millisecond, &stdout, &stderr)
		if code != r.code || !strings.Contains(stderr.String(), r.want) {
			t.Errorf("%s: exit %d, stderr %q", r.name, code, stderr.String())
		}
		if _, err := os.Stat(approvals.TrustPath(data)); !os.IsNotExist(err) {
			t.Errorf("%s: a trust file was written", r.name)
		}
	}

	// A person at the terminal: written, unknown keys kept, and the state is still not armed.
	data := t.TempDir()
	if err := os.WriteFile(approvals.TrustPath(data), []byte(`{"version":1,"x_later":{"a":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	gate := humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("yes\n")}
	if code := runApprovalsWithDeps([]string{"trust", "--rule", "git-force-push", "--rule", "git-no-verify"}, data, gate, now, time.Millisecond, &stdout, &stderr); code != 0 {
		t.Fatalf("trust: %d %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state: present-inert (no phone is enrolled on this machine)") {
		t.Fatalf("trust output: %s", stdout.String())
	}
	b, _ := os.ReadFile(approvals.TrustPath(data))
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil || raw["enabled"] != true || raw["x_later"] == nil {
		t.Fatalf("trust file: %s", b)
	}
	if rules, _ := raw["rules"].([]any); len(rules) != 2 || rules[0] != "git-force-push" || rules[1] != "git-no-verify" {
		t.Fatalf("rules: %s", b)
	}
	if !strings.Contains(stdout.String(), "limits: a fresh limits file was written (limits.json is missing)") {
		t.Fatalf("the first switch-on did not say it wrote the limits file: %s", stdout.String())
	}
	// No --rule lists none (O5: none by default). The limits file is usable now, so it is kept and not mentioned.
	stdout.Reset()
	gate.answers = strings.NewReader("yes\n")
	if code := runApprovalsWithDeps([]string{"trust"}, data, gate, now, time.Millisecond, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "rules: none") || strings.Contains(stdout.String(), "limits:") {
		t.Fatalf("trust with no rule: %d %s", code, stdout.String())
	}
}

func approvalsCLIRequest(t *testing.T, data string, now time.Time) *approvals.Request {
	t.Helper()
	if _, err := approvals.EnsureLimits(data, now); err != nil {
		t.Fatal(err)
	}
	out := approvals.Offer(data, approvals.Input{
		State:    approvals.StateArmed,
		Trust:    approvals.Trust{Present: true, Version: 1, Enabled: true, Rules: []string{"git-force-push"}, RequestTTL: approvals.DefaultRequestTTL, MaxPerHour: approvals.DefaultMaxPerHour},
		Findings: []policy.Finding{{RuleID: "git-force-push", ActionKey: "git:push:force", ActionDigest: "aa", ScopeRoot: "/work/repo"}},
		Dialect:  policy.DialectBash, Tool: "Bash", Command: "git push --force origin feature",
		Cwd: "/work/repo", RepoRoot: "/work/repo", Harness: "claude", SessionID: "session-1", MachineID: "m-1", Now: now,
		ShellMeasured: true, // a test record; the CLI reads records whatever shell made them
	})
	if !out.Offered {
		t.Fatal(out.Reason)
	}
	return out.Request
}

func TestApprovalsVerbs(t *testing.T) {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := start
	now := func() time.Time { return clock }
	noGate := humanGate{}
	run := func(data string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runApprovalsWithDeps(args, data, noGate, now, time.Millisecond, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	var stdout, stderr bytes.Buffer
	if code := runApprovals(nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("no verb: %d", code)
	}
	if code := runApprovals([]string{"--help"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "never armed") {
		t.Fatalf("help: %d %s", code, stdout.String())
	}
	data := t.TempDir()
	if code, out, _ := run(data, "status"); code != 0 || !strings.Contains(out, "Phone approval: absent") || !strings.Contains(out, "Shells: "+hookrt.PhoneApprovalShellLine(runtime.GOOS)) {
		t.Fatalf("status: %d %s", code, out)
	}
	if code, out, _ := run(data, "list"); code != 0 || !strings.Contains(out, "no requests") {
		t.Fatalf("list: %d %s", code, out)
	}
	for _, args := range [][]string{{"show"}, {"show", "../x"}, {"deny", "ABC"}, {"wait"}, {"wait", "0123456789abcdef0123456789abcdef", "--timeout", "601"}, {"nope"}} {
		if code, _, _ := run(data, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code, _, errOut := run(data, "show", "0123456789abcdef0123456789abcdef"); code != 1 || !strings.Contains(errOut, "no such request") {
		t.Fatalf("show unknown: %d %s", code, errOut)
	}

	r := approvalsCLIRequest(t, data, start)
	if code, out, _ := run(data, "list"); code != 0 || !strings.Contains(out, r.RequestID+"  pending") {
		t.Fatalf("list: %s", out)
	}
	if code, out, _ := run(data, "show", r.RequestID); code != 0 || !strings.Contains(out, "git push --force origin feature") || !strings.Contains(out, r.ApprovalCode) {
		t.Fatalf("show: %s", out)
	}
	if code, out, _ := run(data, "status"); code != 0 || !strings.Contains(out, "Waiting: request "+r.RequestID) {
		t.Fatalf("status: %s", out)
	}
	// wait gives up at its timeout while nothing decides; the id may follow --timeout.
	if code, out, _ := run(data, "wait", "--timeout", "0", r.RequestID); code != 1 || !strings.Contains(out, "still waiting") {
		t.Fatalf("wait pending: %d %s", code, out)
	}
	if code, out, _ := run(data, "deny", r.RequestID); code != 0 || !strings.Contains(out, "refused request") {
		t.Fatalf("deny: %d %s", code, out)
	}
	if code, out, _ := run(data, "deny", r.RequestID); code != 0 || !strings.Contains(out, "nothing changed") {
		t.Fatalf("deny twice: %d %s", code, out)
	}
	if code, out, _ := run(data, "wait", r.RequestID); code != 1 || !strings.Contains(out, "refused") {
		t.Fatalf("wait after deny: %d %s", code, out)
	}
	// A request that runs out is reported as expired.
	data2 := t.TempDir()
	r2 := approvalsCLIRequest(t, data2, start)
	clock = start.Add(approvals.DefaultRequestTTL + time.Second)
	if code, out, _ := run(data2, "wait", r2.RequestID); code != 1 || !strings.Contains(out, "expired") {
		t.Fatalf("wait expired: %d %s", code, out)
	}
}

// The review's hand-made inbox file (a decided state, an escape sequence in the command, an OSC title sequence in
// the decision time): wait does not report it approved, and show and list print no control character.
func TestApprovalsHandMadeInboxFile(t *testing.T) {
	data := t.TempDir()
	t.Setenv("OPSKIT_DATA_DIR", data)
	now := time.Now().UTC()
	r := approvalsCLIRequest(t, data, now)
	body := `{"version":1,"request_id":"` + r.RequestID + `","created_at":"` + r.CreatedAt + `","expires_at":"` + r.ExpiresAt +
		`","command":"git push \u001b[31m--force\nState: approved","state":"approved","decided_at":"\u001b]0;owned\u0007","source":"phone"}`
	if err := os.WriteFile(filepath.Join(approvals.InboxDir(data), r.RequestID+".json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"show", r.RequestID}, {"list"}, {"status"}, {"wait", r.RequestID, "--timeout", "0"}} {
		var stdout, stderr bytes.Buffer
		code := runApprovals(args, strings.NewReader(""), &stdout, &stderr)
		out := stdout.String() + stderr.String()
		if strings.ContainsAny(out, "\x1b\x07") {
			t.Errorf("%v printed a control character: %q", args, out)
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "State: approved") || strings.HasPrefix(line, "approved") || strings.HasPrefix(line, "Decided:") {
				t.Errorf("%v reported the hand-made state: %q", args, out)
			}
		}
		if args[0] == "wait" && (code != 1 || !strings.Contains(out, "still waiting")) {
			t.Errorf("wait: exit %d %q", code, out)
		}
	}
}

// `approvals trust --off` switches phone approval off and keeps the rules; it passes the same human gate.
func TestApprovalsTrustOff(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }
	data := t.TempDir()
	person := func() humanGate {
		return humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("yes\n")}
	}
	var stdout, stderr bytes.Buffer
	if code := runApprovalsWithDeps([]string{"trust", "--off"}, data, person(), now, time.Millisecond, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "already off") {
		t.Fatalf("off with no file: %d %s %s", code, stdout.String(), stderr.String())
	}
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", now()); err != nil {
		t.Fatal(err)
	}
	for name, gate := range map[string]humanGate{
		"no terminal":  {isTTY: func() bool { return false }, answers: strings.NewReader("yes\n")},
		"agent parent": {isTTY: func() bool { return true }, ancestry: agentAncestry, answers: strings.NewReader("yes\n")},
		"not yes":      {isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("no\n")},
	} {
		if code := runApprovalsWithDeps([]string{"trust", "--off"}, data, gate, now, time.Millisecond, &stdout, &stderr); code != 1 {
			t.Errorf("%s: exit %d", name, code)
		}
		if tr, _ := approvals.LoadTrust(data); !tr.Enabled {
			t.Errorf("%s: phone approval was switched off", name)
		}
	}
	if code := runApprovalsWithDeps([]string{"trust", "--off", "--rule", "git-force-push"}, data, person(), now, time.Millisecond, &stdout, &stderr); code != 2 {
		t.Errorf("--off with --rule: exit %d", code)
	}
	stdout.Reset()
	if code := runApprovalsWithDeps([]string{"trust", "--off"}, data, person(), now, time.Millisecond, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "phone approval is off") {
		t.Fatalf("off: %d %s %s", code, stdout.String(), stderr.String())
	}
	tr, err := approvals.LoadTrust(data)
	if err != nil || tr.Enabled || len(tr.Rules) != 1 {
		t.Fatalf("after off: %+v %v", tr, err)
	}
	if st, _ := approvals.StateOf(tr, nil); st != approvals.StatePresentInert {
		t.Fatalf("state after off: %s", st)
	}
}
