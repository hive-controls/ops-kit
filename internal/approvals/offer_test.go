package approvals

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// armedInput is a refused call on a machine whose state is forced to armed, which no shipped code path reaches in
// this version: every check passes.
func armedInput() Input {
	return Input{
		State:    StateArmed,
		Trust:    Trust{Present: true, Version: 1, Enabled: true, Rules: []string{"git-force-push"}, RequestTTL: DefaultRequestTTL, MaxPerHour: DefaultMaxPerHour},
		Findings: []policy.Finding{{RuleID: "git-force-push", ActionKey: "git:push:force", ActionDigest: "aa", ScopeRoot: "/work/repo"}},
		Dialect:  policy.DialectBash, Tool: "Bash", Command: "git push --force origin feature",
		Cwd: "/work/repo", RepoRoot: "/work/repo", Harness: "claude", SessionID: "session-1", MachineID: "m-1", Now: testNow,
		ShellMeasured: true,
	}
}

// armedDir is a data folder where phone approval was switched on: it holds a fresh limits file (EnsureLimits, as
// WriteTrust writes it).
func armedDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := EnsureLimits(dir, testNow); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCheckEveryReason(t *testing.T) {
	if reason, ok := Check(armedInput(), Local{}); !ok {
		t.Fatalf("the armed input is not offered: %s", reason)
	}
	pending := &Record{Request: Request{RequestID: "0123456789abcdef0123456789abcdef", CommandDigest: "other"}}
	cases := []struct {
		name  string
		mod   func(*Input)
		local Local
		want  string
	}{
		{"absent", func(in *Input) { in.State, in.StateReason = StateAbsent, "no trust file" }, Local{}, "no trust file"},
		{"present-inert", func(in *Input) { in.State, in.StateReason = StatePresentInert, "no phone is enrolled" }, Local{}, "no phone"},
		{"no finding", func(in *Input) { in.Findings = nil }, Local{}, "no finding"},
		{"permanent rule", func(in *Input) {
			in.Findings = append(in.Findings, policy.Finding{RuleID: "secret-file-access"})
			in.Trust.Rules = append(in.Trust.Rules, "secret-file-access")
		}, Local{}, "never approved"},
		{"never list rule even when listed", func(in *Input) {
			in.Findings = []policy.Finding{{RuleID: "pipe-to-shell", ActionKey: "pipe-to-shell"}}
			in.Trust.Rules = []string{"pipe-to-shell"}
		}, Local{}, "never approved"},
		{"analysis-budget", func(in *Input) { in.Findings = []policy.Finding{{RuleID: "analysis-budget"}} }, Local{}, "never approved"},
		{"unparsed-shell", func(in *Input) { in.Findings = []policy.Finding{{RuleID: "unparsed-shell"}} }, Local{}, "never approved"},
		{"indirect-shell-exec", func(in *Input) { in.Findings = []policy.Finding{{RuleID: "indirect-shell-exec"}} }, Local{}, "never approved"},
		{"a second finding not listed", func(in *Input) {
			in.Findings = append(in.Findings, policy.Finding{RuleID: "destructive-fs", ActionKey: "rm", ScopeRoot: "/work/repo"})
		}, Local{}, "destructive-fs is not listed"},
		{"more commands", func(in *Input) { in.MoreCommands = true }, Local{}, "more than one command"},
		{"not plain", func(in *Input) { in.Command = "git push --force origin $BRANCH" }, Local{}, "not plain text"},
		{"shell not measured", func(in *Input) { in.ShellMeasured = false }, Local{}, "shell that runs this call is not known"},
		{"command not on the phone list", func(in *Input) { in.Command = "dd if=/dev/zero of=/dev/sda" }, Local{}, `"dd" is not a command a phone may approve`},
		{"no session", func(in *Input) { in.SessionID = "  " }, Local{}, "session"},
		{"no machine id", func(in *Input) { in.MachineID = "" }, Local{}, "machine id"},
		{"session id shorter than its hint", func(in *Input) { in.SessionID = "s-1" }, Local{}, "shorter than the 8 characters"},
		{"another pending", func(*Input) {}, Local{Pending: pending}, "already waiting"},
		{"hourly limit", func(*Input) {}, Local{RequestedLastHour: 10}, "10 requests an hour"},
		{"lower hourly limit", func(in *Input) { in.Trust.MaxPerHour = 2 }, Local{RequestedLastHour: 2}, "2 requests an hour"},
		{"cooldown", func(*Input) {}, Local{CooledUntil: testNow.Add(time.Minute)}, "refused at 11:46 UTC"},
		{"cooldown list full", func(*Input) {}, Local{FullUntil: testNow.Add(time.Minute)}, "nothing is offered before 12:01 UTC"},
		{"no override printable: key ends in a backslash", func(in *Input) {
			in.Trust.Rules = append(in.Trust.Rules, "destructive-fs")
			in.Findings = append(in.Findings, policy.Finding{RuleID: "destructive-fs", ActionKey: `rm-rf:C:\`, ScopeRoot: "/work/repo"})
		}, Local{}, "the terminal prints no override command for destructive-fs"},
		{"no override printable: no scope root", func(in *Input) { in.Findings[0].ScopeRoot = "" }, Local{}, "the terminal prints no override command for git-force-push"},
		{"no override printable: scope root with a double quote", func(in *Input) { in.Findings[0].ScopeRoot = `/work/re"po` }, Local{}, "the terminal prints no override command"},
		{"session id with a control character", func(in *Input) { in.SessionID = "s\x1b[31m" }, Local{}, "session id is not plain text"},
		{"session id too long", func(in *Input) { in.SessionID = strings.Repeat("s", 129) }, Local{}, "session id is not plain text"},
		{"session id padded", func(in *Input) { in.SessionID = " session-1" }, Local{}, "session id is not plain text"},
		{"harness name not ascii", func(in *Input) { in.Harness = "clau\u00e9de" }, Local{}, "harness name is not plain text"},
		{"machine id too long", func(in *Input) { in.MachineID = strings.Repeat("m", 200) }, Local{}, "machine id is not plain text"},
	}
	for _, c := range cases {
		in := armedInput()
		c.mod(&in)
		reason, ok := Check(in, c.local)
		if ok || !strings.Contains(reason, c.want) {
			t.Errorf("%s: offered=%v reason=%q, want not offered with %q", c.name, ok, reason, c.want)
		}
	}
	// A session the daemon started is offered like any other (owner decision O4).
	marked := armedInput()
	marked.DaemonSession = true
	if reason, ok := Check(marked, Local{}); !ok {
		t.Errorf("a session the daemon started was not offered: %s", reason)
	}
	// A cooldown that has ended, and one below the hourly limit, do not stop it.
	if _, ok := Check(armedInput(), Local{CooledUntil: testNow, RequestedLastHour: 9}); !ok {
		t.Error("an ended cooldown or a count under the limit stopped the offer")
	}
	// The same command while it is pending is offered again (the same request).
	in := armedInput()
	same := &Record{Request: Request{RequestID: "0123456789abcdef0123456789abcdef", CommandDigest: mustDigest(t, in.commandInput())}}
	if _, ok := Check(in, Local{Pending: same}); !ok {
		t.Error("the same command while pending was not offered")
	}
	// The same command from another session is another command.
	in.SessionID = "session-2"
	if _, ok := Check(in, Local{Pending: same}); ok {
		t.Error("the same text from another session matched the pending request")
	}
}

func readInbox(t *testing.T, dataDir string) []string {
	t.Helper()
	entries, err := os.ReadDir(InboxDir(dataDir))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// Not armed: Offer reads and writes nothing, not even the approvals folder.
func TestOfferWritesNothingUnlessArmed(t *testing.T) {
	for _, st := range []State{StateAbsent, StatePresentInert} {
		dir := t.TempDir()
		in := armedInput()
		in.State, in.StateReason = st, "because"
		out := Offer(dir, in)
		if out.Offered || out.Reason != "because" {
			t.Errorf("%s: %+v", st, out)
		}
		if _, err := os.Stat(Dir(dir)); !os.IsNotExist(err) {
			t.Errorf("%s: the approvals folder was made", st)
		}
	}
}

func TestOfferWritesOneRequestAndReusesIt(t *testing.T) {
	dir := armedDir(t)
	in := armedInput()
	out := Offer(dir, in)
	if !out.Offered || out.Request == nil || out.Reused {
		t.Fatalf("not offered: %+v", out)
	}
	r := out.Request
	if !ValidRequestID(r.RequestID) || len(r.ApprovalCode) != 8 || len(r.Nonce) != 32 {
		t.Fatalf("request shape: %+v", r)
	}
	if r.ExpiresAt != testNow.Add(DefaultRequestTTL).Format(time.RFC3339) {
		t.Fatalf("expires %s", r.ExpiresAt)
	}
	names := readInbox(t, dir)
	if len(names) != 1 || names[0] != r.RequestID+".json" {
		t.Fatalf("inbox: %v", names)
	}
	path := filepath.Join(InboxDir(dir), names[0])
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("inbox file mode %v, want 0600", info.Mode().Perm())
		}
		if info, _ := os.Stat(InboxDir(dir)); info.Mode().Perm() != 0o700 {
			t.Errorf("inbox folder mode %v, want 0700", info.Mode().Perm())
		}
	}
	var onDisk Request
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &onDisk); err != nil || onDisk.Command != in.Command || onDisk.SessionID != "session-1" || onDisk.Harness != "claude" {
		t.Fatalf("inbox file: %s (%v)", b, err)
	}
	// The challenge and code in the file are what Challenge gives for the file's own fields.
	ch := Challenge(ChallengeInput{RequestID: onDisk.RequestID, MachineID: onDisk.MachineID, Covers: onDisk.Covers, CommandDigest: onDisk.CommandDigest, ExpiresAt: onDisk.Expiry(), Nonce: mustHex(t, onDisk.Nonce)})
	if ChallengeText(ch) != onDisk.Challenge || ApprovalCode(ch) != onDisk.ApprovalCode {
		t.Fatal("the request's challenge does not match its fields")
	}

	again := Offer(dir, in)
	if !again.Offered || !again.Reused || again.Request.RequestID != r.RequestID {
		t.Fatalf("same command again: %+v", again)
	}
	other := armedInput()
	other.Command = "git push --force origin other"
	if o := Offer(dir, other); o.Offered || !strings.Contains(o.Reason, r.RequestID) {
		t.Fatalf("a second command while one is pending: %+v", o)
	}
	if names := readInbox(t, dir); len(names) != 1 {
		t.Fatalf("inbox after the second command: %v", names)
	}
	line := Line(in, again)
	for _, want := range []string{r.RequestID, r.ApprovalCode, r.ExpiresAt, "opskit approvals wait " + r.RequestID, "retry the identical command"} {
		if !strings.Contains(line, want) {
			t.Errorf("line %q lacks %q", line, want)
		}
	}
	if strings.Contains(line, "\n") {
		t.Errorf("line %q is more than one line", line)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				v |= byte(c-'a') + 10
			default:
				t.Fatalf("not hex: %q", s)
			}
		}
		b[i] = v
	}
	return b
}

// N15: the hourly limit and the refusal cooldown, read from the machine's limits file.
func TestOfferRateLimitAndCooldown(t *testing.T) {
	dir := armedDir(t)
	in := armedInput()
	var lim Limits
	for i := 0; i < DefaultMaxPerHour; i++ {
		id, _, _ := randomHex(16)
		lim.Requested = append(lim.Requested, RequestedAt{RequestID: id, At: testNow.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339)})
	}
	writeLimitsForTest(t, dir, lim, testNow)
	if out := Offer(dir, in); out.Offered || !strings.Contains(out.Reason, "requests an hour") {
		t.Fatalf("over the hourly limit: %+v", out)
	}
	if names := readInbox(t, dir); len(names) != 0 {
		t.Fatalf("a request was written over the limit: %v", names)
	}
	// An hour later the limit no longer holds.
	in.Now = testNow.Add(time.Hour)
	out := Offer(dir, in)
	if !out.Offered {
		t.Fatalf("an hour later: %+v", out)
	}
	// Refused here: the command cools down for 15 minutes, in every session.
	if _, changed, err := DenyLocal(dir, out.Request.RequestID, in.Now); err != nil || !changed {
		t.Fatalf("deny: %v %v", changed, err)
	}
	if names := readInbox(t, dir); len(names) != 0 {
		t.Fatalf("the refused request is still in the inbox: %v", names)
	}
	in.Now = in.Now.Add(14 * time.Minute)
	in.SessionID = "another-session"
	if o := Offer(dir, in); o.Offered || !strings.Contains(o.Reason, "refused at") {
		t.Fatalf("during the cooldown: %+v", o)
	}
	in.Now = in.Now.Add(2 * time.Minute)
	if o := Offer(dir, in); !o.Offered {
		t.Fatalf("after the cooldown: %+v", o)
	}
}

// A limits file that is missing, does not parse or holds what it may not, or a request file that is not one,
// offers nothing (ruling 2: never read as "no limits").
func TestOfferFailsClosedOnBrokenRecords(t *testing.T) {
	if o := Offer(t.TempDir(), armedInput()); o.Offered || !strings.Contains(o.Reason, LimitsFileName+" is missing") {
		t.Fatalf("no limits file: %+v", o)
	}
	for name, body := range map[string]string{
		"not json":       "{not json\n",
		"unknown key":    `{"version":1,"requested":[],"cooldowns":[],"x":1}`,
		"other version":  `{"version":2,"requested":[],"cooldowns":[]}`,
		"bad cooldown":   `{"version":1,"requested":[],"cooldowns":[{"key":"k","until":"2026-12-20T12:00:00Z"}]}`,
		"too many":       `{"version":1,"requested":[` + strings.Repeat(`{"request_id":"0123456789abcdef0123456789abcdef","at":"2026-12-20T12:00:00Z"},`, MaxPerHourCeiling) + `{"request_id":"0123456789abcdef0123456789abcdef","at":"2026-12-20T12:00:00Z"}],"cooldowns":[]}`,
		"bad request id": `{"version":1,"requested":[{"request_id":"../x","at":"2026-12-20T12:00:00Z"}],"cooldowns":[]}`,
	} {
		dir := armedDir(t)
		if err := os.WriteFile(LimitsPath(dir), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if o := Offer(dir, armedInput()); o.Offered || !strings.Contains(o.Reason, "cannot be read") {
			t.Errorf("%s: %+v", name, o)
		}
		if names := readInbox(t, dir); len(names) != 0 {
			t.Errorf("%s: a request was written: %v", name, names)
		}
	}
	dir := armedDir(t)
	if err := os.MkdirAll(InboxDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(InboxDir(dir), "0123456789abcdef0123456789abcdef.json"), []byte(`{"request_id":"ffffffffffffffffffffffffffffffff"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := Offer(dir, armedInput()); o.Offered {
		t.Fatalf("a request file whose id does not match its name: %+v", o)
	}
}

func TestLineAbsentIsEmpty(t *testing.T) {
	in := armedInput()
	in.State = StateAbsent
	if l := Line(in, Outcome{Reason: "no trust file"}); l != "" {
		t.Fatalf("absent line = %q, want empty", l)
	}
	in.State = StatePresentInert
	if l := Line(in, Outcome{Reason: "no phone is enrolled\non this machine"}); l != "phone approval: not offered (no phone is enrolled?on this machine)" {
		t.Fatalf("inert line = %q", l)
	}
	if l := Line(in, Outcome{Reason: strings.Repeat("x", 1000)}); len(l) > maxLineBytes {
		t.Fatalf("line of %d bytes", len(l))
	}
}

func TestWaitAndRecords(t *testing.T) {
	dir := armedDir(t)
	out := Offer(dir, armedInput())
	if !out.Offered {
		t.Fatal(out.Reason)
	}
	id := out.Request.RequestID
	if w, done, err := WaitOnce(dir, id, testNow); err != nil || done || w.State != StatePending {
		t.Fatalf("pending: %+v %v %v", w, done, err)
	}
	if w, done, _ := WaitOnce(dir, id, testNow.Add(DefaultRequestTTL)); !done || w.State != StateExpired {
		t.Fatalf("at expiry: %+v %v", w, done)
	}
	recs, err := ListRecords(dir)
	if err != nil || len(recs) != 1 || !recs[0].InInbox {
		t.Fatalf("list: %+v %v", recs, err)
	}
	if _, changed, err := DenyLocal(dir, id, testNow); err != nil || !changed {
		t.Fatalf("deny: %v %v", changed, err)
	}
	if _, changed, err := DenyLocal(dir, id, testNow); err != nil || changed {
		t.Fatalf("deny twice: %v %v", changed, err)
	}
	w, done, _ := WaitOnce(dir, id, testNow)
	if !done || w.State != StateDenied || !strings.Contains(w.Line, "refused by a person at this machine") {
		t.Fatalf("after deny: %+v", w)
	}
	rec, err := LoadRecord(dir, id)
	if err != nil || rec.State != StateDenied || rec.InInbox || rec.Source != "cli" {
		t.Fatalf("record: %+v %v", rec, err)
	}
	if _, err := LoadRecord(dir, "ffffffffffffffffffffffffffffffff"); err != ErrNoRequest {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := LoadRecord(dir, "../../x"); err == nil {
		t.Fatal("a path was taken as a request id")
	}
}
