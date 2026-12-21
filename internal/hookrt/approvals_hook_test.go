package hookrt_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/hookrt"
)

func loadDenyGoldens(t *testing.T) map[string]denyGolden {
	t.Helper()
	b, err := os.ReadFile(denyGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var list []denyGolden
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	m := map[string]denyGolden{}
	for _, g := range list {
		g.Stdout = fromMain(g.Stdout)
		m[g.Name] = g
	}
	return m
}

// reasonOf takes the refusal text out of a harness's hook answer and puts a marker in its place.
func reasonOf(t *testing.T, harness, stdout string) (reason string, rest map[string]any) {
	t.Helper()
	if err := json.Unmarshal([]byte(stdout), &rest); err != nil {
		t.Fatalf("hook answer is not JSON: %v: %q", err, stdout)
	}
	holder, key, decisionKey := rest, "reason", "decision"
	if harness == "claude" {
		holder, _ = rest["hookSpecificOutput"].(map[string]any)
		key, decisionKey = "permissionDecisionReason", "permissionDecision"
	}
	if holder == nil || holder[decisionKey] != "deny" {
		t.Fatalf("not a refusal: %q", stdout)
	}
	reason, _ = holder[key].(string)
	holder[key] = "<REASON>"
	return reason, rest
}

func writeTrustFile(t *testing.T, dataDir string, rules ...string) {
	t.Helper()
	if _, err := approvals.WriteTrust(dataDir, approvals.TrustEdit{Enabled: true, Rules: rules}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
}

type approvalsMode struct {
	name  string
	setup func(t *testing.T, e denyEnv)
	seam  func(*approvals.Input)
	// offerable says whether the mode may write a request (forced armed only, for a call every check accepts).
	offerable bool
}

// folderNames lists the names under dir, nil when it does not exist.
func folderNames(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		names = append(names, p)
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return names
}

// forceArmed makes the checks see an armed machine with a machine id and no daemon sessions, which no shipped code
// path reaches in this version.
func forceArmed(in *approvals.Input) {
	in.State, in.StateReason, in.MachineID, in.DaemonSession = approvals.StateArmed, "", "machine-test", false
}

// forceArmedAnyShell is forceArmed that also pretends the shell is measured, to test the checks after that one on
// harnesses whose rows are not measured. TestPhoneApprovalNeedsAMeasuredShell uses the real table.
func forceArmedAnyShell(in *approvals.Input) {
	forceArmed(in)
	in.ShellMeasured = true
}

var approvalsModes = []approvalsMode{
	{name: "trust file, phone approval off", setup: func(t *testing.T, e denyEnv) {
		if err := os.WriteFile(approvals.TrustPath(e.data), []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{name: "trust file, rules listed, no phone", setup: func(t *testing.T, e denyEnv) {
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
	}},
	{name: "trust file cannot be used", setup: func(t *testing.T, e denyEnv) {
		if err := os.WriteFile(approvals.TrustPath(e.data), []byte(`{"version":1,"enabled":true,"rules":["secret-file-access"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{name: "trust file is a folder", setup: func(t *testing.T, e denyEnv) {
		if err := os.Mkdir(approvals.TrustPath(e.data), 0o700); err != nil {
			t.Fatal(err)
		}
	}},
	{name: "forced armed", offerable: true, setup: func(t *testing.T, e denyEnv) {
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
	}, seam: func(in *approvals.Input) {
		in.State, in.StateReason, in.MachineID, in.DaemonSession = approvals.StateArmed, "", "machine-test", false
	}},
	{name: "forced live", offerable: true, setup: func(t *testing.T, e denyEnv) {
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
	}, seam: func(in *approvals.Input) {
		in.State, in.StateReason, in.MachineID, in.DaemonSession = approvals.StateLive, "", "machine-test", false
	}},
}

func runDenyCase(t *testing.T, e denyEnv, c denyCase, seam func(*approvals.Input), payload string) (int, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	// DataDir is given outright: a resolver that plays another OS rewrites OPSKIT_DATA_DIR in that OS's spelling,
	// which on this host is a different, relative path.
	code := hookrt.Run(hookrt.Options{Harness: c.harness, Event: c.event, Resolver: e.resolver(c.goos), OverridesDir: e.over, DataDir: e.data, ApprovalsInput: seam},
		strings.NewReader(payload), &out, &errBuf)
	return code, e.normalise(out.String())
}

// With a trust file, a refusal is today's refusal plus exactly one line about phone approval, in every harness and
// every state, the forced ones included. No code path in this slice turns a refusal into anything else: the exit
// code, the decision and every other byte of the answer stay as they were.
func TestPhoneApprovalNeverChangesARefusal(t *testing.T) {
	goldens := loadDenyGoldens(t)
	for _, mode := range approvalsModes {
		for _, c := range denyCases {
			t.Run(mode.name+"/"+c.name, func(t *testing.T) {
				e := newDenyEnv(t)
				mode.setup(t, e)
				before := folderNames(t, approvals.Dir(e.data))
				code, stdout := runDenyCase(t, e, c, mode.seam, e.payload(t, c))
				want := goldens[c.name]
				if code != want.Exit {
					t.Fatalf("exit %d, was %d", code, want.Exit)
				}
				gotReason, gotRest := reasonOf(t, c.harness, stdout)
				wantReason, wantRest := reasonOf(t, c.harness, want.Stdout)
				if !reflect.DeepEqual(gotRest, wantRest) {
					t.Fatalf("the answer changed beyond its reason:\n got  %v\n want %v", gotRest, wantRest)
				}
				line, ok := strings.CutPrefix(gotReason, wantReason+"\n")
				if !ok {
					t.Fatalf("the refusal is not today's refusal plus a line:\n got  %q\n want %q + line", gotReason, wantReason)
				}
				if strings.Contains(line, "\n") || !strings.HasPrefix(line, "phone approval: ") {
					t.Fatalf("added text %q is not one phone-approval line", line)
				}
				if strings.Contains(line, "<ROOT>") {
					t.Fatalf("the added line names a path in the machine's folders: %q", line)
				}
				offered := strings.HasPrefix(line, "phone approval: request ")
				inbox, _ := os.ReadDir(approvals.InboxDir(e.data))
				if offered != (len(inbox) == 1) || len(inbox) > 1 {
					t.Fatalf("line %q with %d inbox files", line, len(inbox))
				}
				if offered && !mode.offerable {
					t.Fatalf("offered in mode %q: %q", mode.name, line)
				}
				if !offered && !strings.HasPrefix(line, "phone approval: not offered (") {
					t.Fatalf("line %q", line)
				}
				if !mode.offerable {
					// Switching phone approval on writes the limits file (approvals/limits.json); the hook adds nothing.
					if after := folderNames(t, approvals.Dir(e.data)); !reflect.DeepEqual(before, after) {
						t.Fatalf("the hook wrote to the approvals folder in mode %q: %v, then %v", mode.name, before, after)
					}
				}
			})
		}
	}
}

// Which calls a forced-armed machine offers: only the force push, a phone rule, in plain text, from a named
// session. Everything else names its reason.
func TestForcedArmedOffersOnlyEligibleCalls(t *testing.T) {
	want := map[string]string{
		"claude-bash-force-push":            "phone approval: request ",
		"claude-powershell-force-push":      "phone approval: request ",
		"gemini-shell-force-push":           "phone approval: request ",
		"antigravity-powershell-force-push": "phone approval: request ",
		"claude-bash-no-verify":             "git-no-verify is not listed",
		"antigravity-bash-no-verify":        "git-no-verify is not listed",
		"claude-bash-secret":                "never approved",
		"claude-read-secret":                "never approved",
		"gemini-read-secret":                "never approved",
		"claude-bash-override-token":        "never approved",
		"claude-bash-pipe-to-shell":         "never approved",
		"claude-bash-eval":                  "never approved",
		"claude-bash-unparsed":              "never approved",
		"claude-bash-env-bash-c":            `"env" is not a command a phone may approve`,
		// "rm -rf /": a path that is only a root is not the plain-text path shape, however it is spelled.
		"claude-bash-rm-rf": `not plain text (rm takes a path here, not "/")`,
		// Plain text in PowerShell, but its action key ends in a backslash, so the terminal prints no override
		// command for it: a phone may not approve it either.
		"claude-powershell-remove": "the terminal prints no override command for destructive-fs",
	}
	for _, c := range denyCases {
		w, ok := want[c.name]
		if !ok {
			t.Errorf("no expectation for %s", c.name)
			continue
		}
		e := newDenyEnv(t)
		writeTrustFile(t, e.data, "git-force-push", "destructive-fs")
		_, stdout := runDenyCase(t, e, c, forceArmedAnyShell, e.payload(t, c))
		reason, _ := reasonOf(t, c.harness, stdout)
		if !strings.Contains(reason, w) {
			t.Errorf("%s: %q does not contain %q", c.name, reason, w)
		}
	}
}

// The session comes from the key each harness uses, and only that key; no session means no offer.
func TestPhoneApprovalSessionBinding(t *testing.T) {
	byName := map[string]denyCase{}
	for _, c := range denyCases {
		byName[c.name] = c
	}
	cases := []struct {
		name, from, old, new, wantSession string
	}{
		{"claude session_id", "claude-bash-force-push", "", "", "session-claude"},
		{"gemini session_id", "gemini-shell-force-push", "", "", "session-gemini"},
		{"antigravity conversationId", "antigravity-powershell-force-push", "", "", "conversation-agy"},
		{"claude without a session", "claude-bash-force-push", `"session_id":"session-claude",`, ``, ""},
		{"claude with only conversationId", "claude-bash-force-push", `"session_id":"session-claude",`, `"conversationId":"conversation-1",`, ""},
		{"antigravity with only session_id", "antigravity-powershell-force-push", `"conversationId":"conversation-agy",`, `"session_id":"session-1",`, ""},
		{"antigravity with an empty conversationId", "antigravity-powershell-force-push", `"conversationId":"conversation-agy",`, `"conversationId":"",`, ""},
		{"gemini with a number for session_id", "gemini-shell-force-push", `"session_id":"session-gemini",`, `"session_id":7,`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := byName[tc.from]
			e := newDenyEnv(t)
			writeTrustFile(t, e.data, "git-force-push")
			payload := e.payload(t, c)
			if tc.old != "" {
				if !strings.Contains(payload, tc.old) {
					t.Fatalf("payload lacks %s", tc.old)
				}
				payload = strings.Replace(payload, tc.old, tc.new, 1)
			}
			_, stdout := runDenyCase(t, e, c, forceArmedAnyShell, payload)
			reason, _ := reasonOf(t, c.harness, stdout)
			files, _ := filepath.Glob(filepath.Join(approvals.InboxDir(e.data), "*.json"))
			if tc.wantSession == "" {
				if len(files) != 0 || !strings.Contains(reason, "not offered (") || !strings.Contains(reason, "session") {
					t.Fatalf("offered without a session: %q, %d files", reason, len(files))
				}
				return
			}
			if len(files) != 1 {
				t.Fatalf("no request: %q", reason)
			}
			b, _ := os.ReadFile(files[0])
			var r approvals.Request
			if err := json.Unmarshal(b, &r); err != nil || r.SessionID != tc.wantSession || r.Harness != c.harness {
				t.Fatalf("request %s (%v)", b, err)
			}
		})
	}
}

// A session the daemon launched (a session start or a relay turn) carries approvals.DaemonSessionEnv. It is offered
// like any other (owner decision O4), and the request the hook writes and its audit line say that the session
// carried the mark; a session a person started says nothing of it.
func TestPhoneApprovalOfferedInASessionTheDaemonLaunched(t *testing.T) {
	c := denyCases[0]
	// Force only the state, and the shell as measured (this test is about the daemon; the shell has its own test):
	// the machine facts come from the profile and the environment.
	armed := func(in *approvals.Input) { in.State, in.ShellMeasured = approvals.StateArmed, true }
	for _, tc := range []struct {
		name, profile string
		marked        bool
		offered       bool
	}{
		{"marked session", "version: 1\ncockpit:\n  machine_id: m-1\n", true, true},
		{"marked session, daemon starts sessions", "version: 1\ndaemon:\n  start_sessions: true\ncockpit:\n  machine_id: m-1\n", true, true},
		{"unmarked session, daemon starts sessions", "version: 1\ndaemon:\n  start_sessions: true\ncockpit:\n  machine_id: m-1\n", false, true},
		{"unmarked session, relay turns", "version: 1\ncockpit:\n  machine_id: m-1\n  api_url: https://cockpit.example.invalid\n", false, true},
		{"no machine id", "version: 1\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newDenyEnv(t)
			if err := os.WriteFile(filepath.Join(e.cfg, "profile.yaml"), []byte(tc.profile), 0o600); err != nil {
				t.Fatal(err)
			}
			writeTrustFile(t, e.data, "git-force-push")
			res := e.resolver(c.goos)
			base := res.LookupEnv
			res.LookupEnv = func(k string) (string, bool) {
				if k == approvals.DaemonSessionEnv && tc.marked {
					return "1", true
				}
				return base(k)
			}
			var out, errBuf bytes.Buffer
			hookrt.Run(hookrt.Options{Harness: c.harness, Event: c.event, Resolver: res, OverridesDir: e.over, DataDir: e.data, ApprovalsInput: armed},
				strings.NewReader(e.payload(t, c)), &out, &errBuf)
			reason, _ := reasonOf(t, c.harness, e.normalise(out.String()))
			if got := strings.Contains(reason, "phone approval: request "); got != tc.offered {
				t.Fatalf("offered = %v, want %v: %q", got, tc.offered, reason)
			}
			if _, err := os.Stat(approvals.InboxDir(e.data)); !tc.offered && !os.IsNotExist(err) {
				t.Fatal("an inbox was made")
			}
			if !tc.offered {
				return
			}
			entries, err := os.ReadDir(approvals.InboxDir(e.data))
			if err != nil || len(entries) != 1 {
				t.Fatalf("the inbox: %v %v", entries, err)
			}
			b, err := os.ReadFile(filepath.Join(approvals.InboxDir(e.data), entries[0].Name()))
			if err != nil {
				t.Fatal(err)
			}
			var req approvals.Request
			if err := json.Unmarshal(b, &req); err != nil {
				t.Fatal(err)
			}
			if req.DaemonSession != tc.marked {
				t.Fatalf("the request says daemon_session=%v, the session carried the mark: %v", req.DaemonSession, tc.marked)
			}
			logged := false
			ab, err := os.ReadFile(approvals.AuditPath(e.data))
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range bytes.Split(bytes.TrimSpace(ab), []byte("\n")) {
				var ev approvals.AuditEvent
				if err := json.Unmarshal(line, &ev); err != nil {
					t.Fatal(err)
				}
				if ev.Event == "requested" && ev.RequestID == req.RequestID {
					logged = true
					if ev.DaemonSession != tc.marked {
						t.Fatalf("the audit line says daemon_session=%v, the session carried the mark: %v", ev.DaemonSession, tc.marked)
					}
				}
			}
			if !logged {
				t.Fatal("no requested line in the audit log")
			}
		})
	}
}

// Nothing is offered unless the shell that runs the text is known for certain: only a measured row of the dialect
// table (today Antigravity run_command on Windows, PowerShell 7) may offer. The review's quote-splitting text is
// refused on that row by the quoted-word class, and on the others the shell is not known.
func TestPhoneApprovalNeedsAMeasuredShell(t *testing.T) {
	const quoteSplit = `git push --force origin 'main\" \"--receive-pack=evil'`
	for _, c := range []struct {
		harness, event, goos, payload, want string
	}{
		{"gemini", "BeforeTool", "windows", `{"hook_event_name":"BeforeTool","session_id":"session-gemini","tool_name":"run_shell_command","tool_input":{"command":"` + quoteSplit + `"},"cwd":{{CWD}}}`, "the shell that runs this call is not known"},
		{"gemini", "BeforeTool", "windows", `{"hook_event_name":"BeforeTool","session_id":"session-gemini","tool_name":"run_shell_command","tool_input":{"command":"git push --force origin main"},"cwd":{{CWD}}}`, "the shell that runs this call is not known"},
		{"gemini", "BeforeTool", "linux", `{"hook_event_name":"BeforeTool","session_id":"session-gemini","tool_name":"run_shell_command","tool_input":{"command":"git push --force origin main"},"cwd":{{CWD}}}`, "the shell that runs this call is not known"},
		{"claude", "PreToolUse", "windows", `{"hook_event_name":"PreToolUse","session_id":"session-claude","tool_name":"PowerShell","tool_input":{"command":"` + quoteSplit + `"},"cwd":{{CWD}}}`, "the shell that runs this call is not known"},
		{"claude", "PreToolUse", "windows", `{"hook_event_name":"PreToolUse","session_id":"session-claude","tool_name":"Bash","tool_input":{"command":"git push --force origin main"},"cwd":{{CWD}}}`, "the shell that runs this call is not known"},
		{"claude", "PreToolUse", "linux", `{"hook_event_name":"PreToolUse","session_id":"session-claude","tool_name":"Bash","tool_input":{"command":"git push --force origin main"},"cwd":{{CWD}}}`, "the shell that runs this call is not known"},
		{"antigravity", "PreToolUse", "darwin", `{"hookEventName":"PreToolUse","conversationId":"conversation-agy","cwd":{{CWD}},"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":"git push --force origin main"}}}`, "the shell that runs this call is not known"},
		{"antigravity", "PreToolUse", "linux", `{"hookEventName":"PreToolUse","conversationId":"conversation-agy","cwd":{{CWD}},"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":"git push --force origin main"}}}`, "the shell that runs this call is not known"},
		{"antigravity", "PreToolUse", "windows", `{"hookEventName":"PreToolUse","conversationId":"conversation-agy","cwd":{{CWD}},"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":"` + quoteSplit + `"}}}`, "a quoted word holds a character phone approval does not allow"},
		{"antigravity", "PreToolUse", "windows", `{"hookEventName":"PreToolUse","conversationId":"conversation-agy","cwd":{{CWD}},"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":"git push --force origin main"}}}`, "phone approval: request "},
	} {
		dc := denyCase{c.harness + "-" + c.goos, c.harness, c.event, c.goos, c.payload}
		e := newDenyEnv(t)
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
		code, stdout := runDenyCase(t, e, dc, forceArmed, e.payload(t, dc))
		reason, _ := reasonOf(t, dc.harness, stdout)
		if code != 2 && c.harness != "antigravity" || !strings.Contains(reason, c.want) {
			t.Errorf("%s/%s %.60s: exit %d, %q", c.harness, c.goos, c.payload, code, reason)
		}
		_, err := os.Stat(approvals.InboxDir(e.data))
		if offered := c.want == "phone approval: request "; offered == os.IsNotExist(err) {
			t.Errorf("%s/%s %.60s: inbox made = %v, want %v", c.harness, c.goos, c.payload, !os.IsNotExist(err), offered)
		}
	}
}

// What the terminal cannot release, a phone may not release: a refusal whose action key cannot be pasted as an
// override command is never offered, whatever the trust file lists (review finding 2).
// TestPhoneApprovalOnlyForListedCommands: a refusal whose command is off the phone allowlist is not offered, with a
// reason that names the command; the terminal override is printed as before. cmd.exe's del and rd in a bash payload
// are refused by destructive-fs and are not on the bash list either.
func TestPhoneApprovalOnlyForListedCommands(t *testing.T) {
	for _, c := range []struct{ tool, command, name string }{
		{"Bash", "dd if=/dev/zero of=/dev/sda", "dd"},
		{"Bash", "chmod -R 777 /", "chmod"},
		{"Bash", "chown -R u:g /", "chown"},
		{"Bash", "mkfs.ext4 /dev/sda1", "mkfs.ext4"},
		{"Bash", "del /s /q /", "del"},
		{"Bash", "rd /s /q /", "rd"},
		{"PowerShell", "Format-Volume -DriveLetter C", "Format-Volume"},
		{"PowerShell", "Clear-Disk -Number 0", "Clear-Disk"},
	} {
		dc := denyCase{"off-list-" + c.name, "claude", "PreToolUse", "linux",
			`{"hook_event_name":"PreToolUse","session_id":"session-claude","tool_name":"` + c.tool + `","tool_input":{"command":"` + c.command + `"},"cwd":{{CWD}}}`}
		e := newDenyEnv(t)
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
		code, stdout := runDenyCase(t, e, dc, forceArmedAnyShell, e.payload(t, dc))
		reason, _ := reasonOf(t, dc.harness, stdout)
		if code != 2 || !strings.Contains(reason, "destructive-fs") || !strings.Contains(reason, "opskit override") ||
			!strings.Contains(reason, `phone approval: not offered ("`+c.name+`" is not a command a phone may approve)`) {
			t.Errorf("%s: exit %d, %q", c.command, code, reason)
		}
		if _, err := os.Stat(approvals.InboxDir(e.data)); !os.IsNotExist(err) {
			t.Errorf("%s: an inbox was made", c.command)
		}
	}
}

func TestPhoneApprovalNeedsAPrintableOverride(t *testing.T) {
	for _, command := range []string{`Remove-Item -Recurse -Force C:\\`, `rm -r -fo C:\\`, `Remove-Item -Recurse -Force \\`} {
		c := denyCase{"ps-" + command, "claude", "PreToolUse", "windows",
			`{"hook_event_name":"PreToolUse","session_id":"session-claude","tool_name":"PowerShell","tool_input":{"command":"` + command + `"},"cwd":{{CWD}}}`}
		e := newDenyEnv(t)
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
		code, stdout := runDenyCase(t, e, c, forceArmed, e.payload(t, c))
		reason, _ := reasonOf(t, c.harness, stdout)
		if code != 2 || !strings.Contains(reason, "cannot be allowed by a pasted override command") ||
			!strings.Contains(reason, "phone approval: not offered (the terminal prints no override command for destructive-fs") {
			t.Errorf("%s: exit %d, %q", command, code, reason)
		}
		if _, err := os.Stat(approvals.InboxDir(e.data)); !os.IsNotExist(err) {
			t.Errorf("%s: an inbox was made", command)
		}
	}
}
