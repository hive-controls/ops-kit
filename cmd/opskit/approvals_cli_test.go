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

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/policy"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/shells"
)

// The opskit binary's own hook command and status, on a machine prepared one step at a time: a request is written
// only once every part is in place (on, a rule listed, a phone whose key can be checked, the limits file, a fresh
// daemon report, a machine id), and only for a call on a measured shell: Antigravity's run_command, on Windows only.
// Before that, every refusal says why nothing is offered and nothing is written; Claude and Gemini are never offered.
func TestShippedHookOffersOnlyWithEveryPart(t *testing.T) {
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
	cwd := mustJSONString(t, repo)
	calls := []struct{ harness, event, payload string }{
		{"claude", "PreToolUse", `{"hook_event_name":"PreToolUse","session_id":"session-1","tool_name":"Bash","tool_input":{"command":"git push --force origin feature"},"cwd":` + cwd + `}`},
		{"gemini", "BeforeTool", `{"hook_event_name":"BeforeTool","session_id":"session-1","tool_name":"run_shell_command","tool_input":{"command":"git push --force origin feature"},"cwd":` + cwd + `}`},
		{"antigravity", "PreToolUse", `{"hookEventName":"PreToolUse","conversationId":"conversation-1","cwd":` + cwd + `,"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"git push --force origin feature"}}}`},
	}
	const notMeasured = "phone approval: not offered (the shell that runs this call is not known for certain"
	// hooks runs the three calls through the shipped hook command; want gives the line each must carry.
	hooks := func(step string, want func(harness string) string) {
		t.Helper()
		for _, c := range calls {
			var stdout, stderr bytes.Buffer
			runWithStdin([]string{"hook", c.harness, c.event}, strings.NewReader(c.payload), &stdout, &stderr)
			if !strings.Contains(stdout.String(), `"deny"`) || !strings.Contains(stdout.String(), want(c.harness)) {
				t.Fatalf("%s, %s: %s, want %q", step, c.harness, stdout.String(), want(c.harness))
			}
		}
	}
	inbox := func() int {
		entries, err := os.ReadDir(approvals.InboxDir(data))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return len(entries)
	}
	status := func(step, want string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := runWithStdin([]string{"approvals", "status"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), want) {
			t.Fatalf("%s: status %d: %s %s, want %q", step, code, stdout.String(), stderr.String(), want)
		}
	}
	same := func(line string) func(string) string { return func(string) string { return line } }

	// 1. A trust file, on, with a rule and an entry that names a phone but holds no key this opskit can check.
	trust := `{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[{"id":"cGhvbmUtMQ"}]}`
	if err := os.WriteFile(approvals.TrustPath(data), []byte(trust), 0o600); err != nil {
		t.Fatal(err)
	}
	const noKey = "no enrolled phone has a key this opskit can check"
	hooks("no usable phone", same("phone approval: not offered ("+noKey+")"))
	if _, err := os.Stat(approvals.Dir(data)); !os.IsNotExist(err) {
		t.Fatalf("the hook made the approvals folder with no usable phone (%v)", err)
	}
	status("no usable phone", "Phone approval: present-inert ("+noKey+")")
	status("no usable phone, the list", "Enrolled phones: 0\n")
	status("no usable phone, the entry", "key cannot be read; approves nothing")

	// 2. Switched on as a person does (the limits file is written), a real passkey pinned: no daemon report yet.
	if err := os.Remove(approvals.TrustPath(data)); err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	k := pk.New(cockpitapi.ApprovalAlgES256)
	cur, err := approvals.LoadTrust(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.PinCredential(data, approvals.Credential{
		ID: pk.B64(k.ID), Label: "test phone", Alg: k.Alg, PublicKeySPKI: pk.B64(k.SPKI), RPID: "cockpit.example.test", Origin: "https://cockpit.example.test",
		EnrolledAt: time.Now().UTC().Format(time.RFC3339), EnrolmentID: strings.Repeat("e", 32), Transports: []string{},
		Flags: approvals.AuthFlags{UserPresent: true, UserVerified: true},
	}, cur.SHA256, time.Now()); err != nil {
		t.Fatal(err)
	}
	// On a host where no harness's shell is measured, that is the reason from here on (review M1): nothing can ever
	// be offered there, whatever the daemon reports.
	measured := runtime.GOOS == "windows"
	notHere := shells.PhoneApprovalShellLine(runtime.GOOS)
	noReport := "the daemon has not reached the Cockpit for phone approval yet"
	if !measured {
		noReport = notHere
	}
	hooks("no daemon report", same("phone approval: not offered ("+noReport+")"))
	if n := inbox(); n != 0 {
		t.Fatalf("no daemon report: %d inbox files", n)
	}
	status("no daemon report", "Phone approval: present-inert ("+noReport+")")

	// 3. The daemon reached the Cockpit just now: armed. Only the measured shell is offered.
	if err := approvals.UpdateMachineState(data, time.Now(), func(ms *approvals.MachineState) {
		ms.PulledAt, ms.PollSeconds = time.Now().UTC().Format(time.RFC3339), 3600
	}); err != nil {
		t.Fatal(err)
	}
	hooks("armed", func(harness string) string {
		switch {
		case !measured:
			return "phone approval: not offered (" + notHere + ")"
		case harness == "antigravity":
			return "phone approval: request "
		}
		return notMeasured
	})
	want := 0
	if measured {
		want = 1
	}
	if n := inbox(); n != want {
		t.Fatalf("armed on %s: %d inbox files, want %d", runtime.GOOS, n, want)
	}
	if !measured {
		status("every part but the host", "Phone approval: present-inert ("+notHere+")")
		return
	}
	status("armed", "Phone approval: armed\n")
	status("armed, the note", "Note: "+approvals.WeakerThanTerminal+"\n")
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
	if code := runApprovals([]string{"--help"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "status says\nwhich part is missing") {
		t.Fatalf("help: %d %s", code, stdout.String())
	}
	data := t.TempDir()
	if code, out, _ := run(data, "status"); code != 0 || !strings.Contains(out, "Phone approval: absent") || !strings.Contains(out, "Shells: "+shells.PhoneApprovalShellLine(runtime.GOOS)) {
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

// `opskit approvals test` up to and past its state gate, with the host given (no dependence on the runner's OS): on
// a host where no harness's shell is measured it sends nothing and says why (review M1); on Windows, every other part
// in place, it sends a test request through the same admission as the hook's offer.
func TestApprovalsTestVerbOnEachHost(t *testing.T) {
	for _, c := range []struct {
		goos string
		sent bool
	}{{"linux", false}, {"darwin", false}, {"windows", true}} {
		t.Run(c.goos, func(t *testing.T) {
			data := t.TempDir()
			now := time.Now
			if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", now()); err != nil {
				t.Fatal(err)
			}
			cur, err := approvals.LoadTrust(data)
			if err != nil {
				t.Fatal(err)
			}
			k := pk.New(cockpitapi.ApprovalAlgES256)
			if _, err := approvals.PinCredential(data, approvals.Credential{
				ID: pk.B64(k.ID), Label: "test phone", Alg: k.Alg, PublicKeySPKI: pk.B64(k.SPKI), RPID: "cockpit.example.test", Origin: "https://cockpit.example.test",
				EnrolledAt: now().UTC().Format(time.RFC3339), EnrolmentID: strings.Repeat("e", 32), Transports: []string{},
				Flags: approvals.AuthFlags{UserPresent: true, UserVerified: true},
			}, cur.SHA256, now()); err != nil {
				t.Fatal(err)
			}
			if err := approvals.UpdateMachineState(data, now(), func(ms *approvals.MachineState) {
				ms.PulledAt, ms.PollSeconds = now().UTC().Format(time.RFC3339), 300
			}); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := runApprovalsTest([]string{"--timeout", "0"}, data, c.goos, now, time.Millisecond, func() (string, error) { return "machine-test", nil }, &stdout, &stderr)
			recs, err := approvals.ListRequests(data)
			if err != nil {
				t.Fatal(err)
			}
			if !c.sent {
				if code != 1 || !strings.Contains(stdout.String(), "phone approval is present-inert (not offered on this host: no harness's shell is measured on "+c.goos) ||
					!strings.Contains(stdout.String(), "nothing was sent") || len(recs) != 0 {
					t.Fatalf("exit %d, %d requests: %s %s", code, len(recs), stdout.String(), stderr.String())
				}
				return
			}
			if code != 1 || !strings.Contains(stdout.String(), "test request ") || !strings.Contains(stdout.String(), "still waiting for an answer") ||
				len(recs) != 1 || !recs[0].Test || recs[0].State != approvals.StatePending {
				t.Fatalf("exit %d, %d requests %+v: %s %s", code, len(recs), recs, stdout.String(), stderr.String())
			}
		})
	}
}
