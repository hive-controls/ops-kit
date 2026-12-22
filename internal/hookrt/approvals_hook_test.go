package hookrt_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/shells"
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

// testMachineID is the machine id the armed modes configure (as OPSKIT_COCKPIT_MACHINE_ID would).
const testMachineID = "machine-test"

// pinPhone pins a software passkey into the trust file, as `opskit approvals enroll` does after its two
// confirmations.
func pinPhone(t *testing.T, dataDir string) {
	t.Helper()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	cred := approvals.Credential{
		ID: pk.B64(k.ID), Label: "test phone", Alg: k.Alg, PublicKeySPKI: pk.B64(k.SPKI), RPID: "cockpit.example.test",
		Origin: "https://cockpit.example.test", EnrolledAt: time.Now().UTC().Format(time.RFC3339), EnrolmentID: strings.Repeat("e", 32),
		Transports: []string{}, Flags: approvals.AuthFlags{UserPresent: true, UserVerified: true},
	}
	cur, err := approvals.LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.PinCredential(dataDir, cred, cur.SHA256, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// writeReport writes the daemon's report as a pass that just reached the Cockpit does, with the longest poll a
// profile allows; verified also records a verified answer (live).
func writeReport(t *testing.T, dataDir string, verified bool) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	if err := approvals.UpdateMachineState(dataDir, time.Now(), func(ms *approvals.MachineState) {
		ms.PulledAt, ms.PollSeconds = now, approvals.MaxReportPollSeconds
		if verified {
			ms.VerifiedAt = now
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// armMachine sets up an armed machine the way a person does, with nothing forced: phone approval switched on with
// rules (which writes the limits file), a phone pinned and a daemon report of a fresh pull (live adds a verified
// answer). The hook reads every part as the binary does; the machine id comes from the resolver's environment
// (machineResolver).
func armMachine(t *testing.T, e denyEnv, live bool, rules ...string) {
	t.Helper()
	writeTrustFile(t, e.data, rules...)
	pinPhone(t, e.data)
	writeReport(t, e.data, live)
}

// machineResolver is the case's resolver with the machine id configured through the environment, so a resolver
// that plays another OS (whose profile path does not exist on this host) still knows it.
func machineResolver(e denyEnv, goos string) *paths.Resolver {
	r := e.resolver(goos)
	base := r.LookupEnv
	r.LookupEnv = func(k string) (string, bool) {
		if k == "OPSKIT_COCKPIT_MACHINE_ID" {
			return testMachineID, true
		}
		return base(k)
	}
	return r
}

type approvalsMode struct {
	name  string
	setup func(t *testing.T, e denyEnv)
	// offerable says whether the mode may write a request (an armed or live machine, for a call every check accepts).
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
	{name: "a phone, no rule listed", setup: func(t *testing.T, e denyEnv) {
		writeTrustFile(t, e.data)
		pinPhone(t, e.data)
		writeReport(t, e.data, true)
	}},
	{name: "rules and a phone, no daemon report", setup: func(t *testing.T, e denyEnv) {
		writeTrustFile(t, e.data, approvals.PhoneRules()...)
		pinPhone(t, e.data)
	}},
	{name: "armed, then switched off", setup: func(t *testing.T, e denyEnv) {
		armMachine(t, e, true, approvals.PhoneRules()...)
		cur, err := approvals.LoadTrust(e.data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.WriteTrust(e.data, approvals.TrustEdit{Enabled: false, Rules: approvals.PhoneRules()}, cur.SHA256, time.Now()); err != nil {
			t.Fatal(err)
		}
	}},
	{name: "armed", offerable: true, setup: func(t *testing.T, e denyEnv) {
		armMachine(t, e, false, approvals.PhoneRules()...)
	}},
	{name: "live", offerable: true, setup: func(t *testing.T, e denyEnv) {
		armMachine(t, e, true, approvals.PhoneRules()...)
	}},
}

// runDenyCase runs the hook on one case as the binary would: nothing is forced, the state is read from the files.
func runDenyCase(t *testing.T, e denyEnv, c denyCase, payload string) (int, string) {
	t.Helper()
	return runDenyCaseOn(t, e, c, payload, "")
}

// runDenyCaseOn is runDenyCase with the dialect OS dialectGOOS ("" for the case's own): the OS whose measured rows
// the hook and the machine's state read (DialectGOOS), while paths stay the case's.
func runDenyCaseOn(t *testing.T, e denyEnv, c denyCase, payload, dialectGOOS string) (int, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	// DataDir is given outright: a resolver that plays another OS rewrites OPSKIT_DATA_DIR in that OS's spelling,
	// which on this host is a different, relative path.
	code := hookrt.Run(hookrt.Options{Harness: c.harness, Event: c.event, Resolver: machineResolver(e, c.goos), OverridesDir: e.over, DataDir: e.data, DialectGOOS: dialectGOOS, AnalysisTimeout: testAnalysisTimeout},
		strings.NewReader(payload), &out, &errBuf)
	return code, e.normalise(out.String())
}

// unmeasuredWhy is why an armed machine's call on goos whose shell is not measured is not offered: on a host where
// no harness's shell is measured the machine is present-inert with the shell line (review M1); on a host where one
// is, the call's own shell is the reason.
func unmeasuredWhy(goos string) string {
	if len(shells.MeasuredShells(goos)) == 0 {
		return "no harness's shell is measured on " + goos
	}
	return "the shell that runs this call is not known"
}

// With a trust file, a refusal is today's refusal plus exactly one line about phone approval, in every harness and
// every state, armed and live included. No code path turns a refusal into anything else: the exit code, the
// decision and every other byte of the answer stay as they were. Only an armed or live machine writes a request,
// and only for a call every check accepts: on the measured shell (Antigravity's run_command on Windows) and for a
// listed rule.
func TestPhoneApprovalNeverChangesARefusal(t *testing.T) {
	goldens := loadDenyGoldens(t)
	for _, mode := range approvalsModes {
		for _, c := range denyCases {
			t.Run(mode.name+"/"+c.name, func(t *testing.T) {
				e := newDenyEnv(t)
				mode.setup(t, e)
				before := folderNames(t, approvals.Dir(e.data))
				code, stdout := runDenyCase(t, e, c, e.payload(t, c))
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
				// The one eligible call (a listed rule, on the measured shell) is offered by an armed or live machine,
				// so this test runs the offering path and not only the refusals.
				if mode.offerable && c.name == "antigravity-powershell-force-push" && !offered {
					t.Fatalf("not offered in mode %q: %q", mode.name, line)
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

// Which calls an armed machine offers: only the force push, a listed rule, in plain text, from a named session, on
// the one measured shell (Antigravity's run_command on Windows). Everything else names its reason; a refusal no
// phone may release (a rule on the never list, override-tamper among them) names that before anything else. Each
// case runs on a host where a shell is measured (the dialect OS Windows), so the machine is armed and every check
// is reached; on its own OS, where that has no measured shell, the machine is present-inert with the shell line.
func TestArmedOffersOnlyEligibleCalls(t *testing.T) {
	const notMeasured = "the shell that runs this call is not known for certain"
	want := map[string]string{
		"claude-bash-force-push":            notMeasured,
		"claude-powershell-force-push":      notMeasured,
		"gemini-shell-force-push":           notMeasured,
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
		"claude-bash-env-bash-c":            notMeasured,
		"claude-bash-rm-rf":                 notMeasured,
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
		armMachine(t, e, false, "git-force-push", "destructive-fs")
		_, stdout := runDenyCaseOn(t, e, c, e.payload(t, c), "windows")
		reason, _ := reasonOf(t, c.harness, stdout)
		if !strings.Contains(reason, w) {
			t.Errorf("%s on an armed host: %q does not contain %q", c.name, reason, w)
		}
		if len(shells.MeasuredShells(c.goos)) == 0 {
			e := newDenyEnv(t)
			armMachine(t, e, false, "git-force-push", "destructive-fs")
			_, stdout := runDenyCase(t, e, c, e.payload(t, c))
			if reason, _ := reasonOf(t, c.harness, stdout); !strings.Contains(reason, "phone approval: not offered (not offered on this host: "+unmeasuredWhy(c.goos)) {
				t.Errorf("%s on %s: %q", c.name, c.goos, reason)
			}
			if _, err := os.Stat(approvals.InboxDir(e.data)); !os.IsNotExist(err) {
				t.Errorf("%s on %s: an inbox was made", c.name, c.goos)
			}
		}
	}
}

// The session comes from the key each harness uses, and only that key; no session means no offer. Only Antigravity's
// run_command on Windows is measured, so only its calls can be offered: a Claude or Gemini call is never offered,
// with a session or without.
func TestPhoneApprovalSessionBinding(t *testing.T) {
	byName := map[string]denyCase{}
	for _, c := range denyCases {
		byName[c.name] = c
	}
	cases := []struct {
		name, from, old, new, wantSession string
	}{
		{"claude session_id", "claude-bash-force-push", "", "", ""},
		{"gemini session_id", "gemini-shell-force-push", "", "", ""},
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
			armMachine(t, e, false, "git-force-push")
			payload := e.payload(t, c)
			if tc.old != "" {
				if !strings.Contains(payload, tc.old) {
					t.Fatalf("payload lacks %s", tc.old)
				}
				payload = strings.Replace(payload, tc.old, tc.new, 1)
			}
			_, stdout := runDenyCase(t, e, c, payload)
			reason, _ := reasonOf(t, c.harness, stdout)
			files, _ := filepath.Glob(filepath.Join(approvals.InboxDir(e.data), "*.json"))
			if tc.wantSession == "" {
				wantWhy := "session"
				if c.harness != "antigravity" {
					wantWhy = unmeasuredWhy(c.goos)
				}
				if len(files) != 0 || !strings.Contains(reason, "not offered (") || !strings.Contains(reason, wantWhy) {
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
	var c denyCase
	for _, dc := range denyCases {
		if dc.name == "antigravity-powershell-force-push" {
			c = dc
		}
	}
	// The machine facts come from the profile and the environment, read as the binary reads them: the resolver is
	// this host's (so profile.yaml is found on every host) and only the dialect plays Windows, the measured row.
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
			pinPhone(t, e.data)
			writeReport(t, e.data, false)
			res := e.resolver(runtime.GOOS)
			base := res.LookupEnv
			res.LookupEnv = func(k string) (string, bool) {
				if k == approvals.DaemonSessionEnv && tc.marked {
					return "1", true
				}
				return base(k)
			}
			var out, errBuf bytes.Buffer
			hookrt.Run(hookrt.Options{Harness: c.harness, Event: c.event, Resolver: res, OverridesDir: e.over, DataDir: e.data, DialectGOOS: c.goos, AnalysisTimeout: testAnalysisTimeout},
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
		armMachine(t, e, false, approvals.PhoneRules()...)
		code, stdout := runDenyCase(t, e, dc, e.payload(t, dc))
		reason, _ := reasonOf(t, dc.harness, stdout)
		want := c.want
		if want == "the shell that runs this call is not known" {
			want = unmeasuredWhy(c.goos)
		}
		if code != 2 && c.harness != "antigravity" || !strings.Contains(reason, want) {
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
// TestPhoneApprovalOnlyForListedCommands: a refusal whose command is off the phone allowlist is not offered; the
// terminal override is printed as before. On the measured shell (Antigravity's run_command on Windows, read as
// PowerShell) the reason names the command. A Claude Bash call is never offered at all: no bash shell is measured, so
// the shell is the reason (the bash allowlist itself is pinned by the policy and approvals tests). cmd.exe's del and
// rd in a bash payload are refused by destructive-fs as well.
func TestPhoneApprovalOnlyForListedCommands(t *testing.T) {
	for _, c := range []struct{ tool, command, name string }{
		{"Bash", "dd if=/dev/zero of=/dev/sda", "dd"},
		{"Bash", "chmod -R 777 /", "chmod"},
		{"Bash", "chown -R u:g /", "chown"},
		{"Bash", "mkfs.ext4 /dev/sda1", "mkfs.ext4"},
		{"Bash", "del /s /q /", "del"},
		{"Bash", "rd /s /q /", "rd"},
		{"run_command", "Format-Volume -DriveLetter C", "Format-Volume"},
		{"run_command", "Clear-Disk -Number 0", "Clear-Disk"},
	} {
		dc := denyCase{"off-list-" + c.name, "claude", "PreToolUse", "linux",
			`{"hook_event_name":"PreToolUse","session_id":"session-claude","tool_name":"` + c.tool + `","tool_input":{"command":"` + c.command + `"},"cwd":{{CWD}}}`}
		wantCode, wantWhy := 2, "not offered on this host: "+unmeasuredWhy("linux")
		if c.tool == "run_command" {
			dc = denyCase{"off-list-" + c.name, "antigravity", "PreToolUse", "windows",
				`{"hookEventName":"PreToolUse","conversationId":"conversation-agy","cwd":{{CWD}},"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":"` + c.command + `"}}}`}
			wantCode, wantWhy = 0, `"`+c.name+`" is not a command a phone may approve`
		}
		e := newDenyEnv(t)
		armMachine(t, e, false, approvals.PhoneRules()...)
		code, stdout := runDenyCase(t, e, dc, e.payload(t, dc))
		reason, _ := reasonOf(t, dc.harness, stdout)
		if code != wantCode || !strings.Contains(reason, "destructive-fs") || !strings.Contains(reason, "opskit override") ||
			!strings.Contains(reason, "phone approval: not offered ("+wantWhy) {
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
		armMachine(t, e, false, approvals.PhoneRules()...)
		code, stdout := runDenyCase(t, e, c, e.payload(t, c))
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
