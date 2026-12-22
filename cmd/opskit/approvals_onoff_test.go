package main

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
)

// typedInTurn is a terminal on which the person types one answer per prompt. Each answer is worked out when its
// prompt reads it, so the enrolment code can be typed once the enrolment exists.
type typedInTurn struct {
	answers []func() string
	cur     *strings.Reader
}

func (t *typedInTurn) Read(b []byte) (int, error) {
	for t.cur == nil || t.cur.Len() == 0 {
		if len(t.answers) == 0 {
			return 0, os.ErrClosed
		}
		t.cur, t.answers = strings.NewReader(t.answers[0]()+"\n"), t.answers[1:]
	}
	return t.cur.Read(b)
}

func says(s string) func() string { return func() string { return s } }

func personTyping(answers ...func() string) humanGate {
	return humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: &typedInTurn{answers: answers}}
}

type onRun struct {
	code           int
	stdout, stderr string
	cockpitLoads   int
}

func runOn(t *testing.T, data string, gate humanGate, srv *pageServer, args ...string) onRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	calls := 0
	now := func() time.Time { return time.Now().UTC() }
	code := runApprovalsOn(args, data, gate, now, time.Millisecond, fixedCockpit(srv, &calls), linkCode{}, &stdout, &stderr)
	return onRun{code, stdout.String(), stderr.String(), calls}
}

func noTrustFile(t *testing.T, name, data string) {
	t.Helper()
	if _, err := os.Stat(approvals.TrustPath(data)); !os.IsNotExist(err) {
		t.Errorf("%s: a trust file was written (%v)", name, err)
	}
}

// pinTestPhone switches phone approval on with git-force-push and pins the software passkey k, as trust and enroll do.
func pinTestPhone(t *testing.T, data string, k pk.Key, now time.Time) {
	t.Helper()
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", now); err != nil {
		t.Fatal(err)
	}
	pinKey(t, data, k, "test phone", now)
}

// pinKey pins the software passkey k with label into the trust file, as enroll does, and returns its short id.
func pinKey(t *testing.T, data string, k pk.Key, label string, now time.Time) string {
	t.Helper()
	cur, err := approvals.LoadTrust(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.PinCredential(data, approvals.Credential{
		ID: pk.B64(k.ID), Label: label, Alg: k.Alg, PublicKeySPKI: pk.B64(k.SPKI), RPID: "cockpit.example.test", Origin: cliCockpitURL,
		EnrolledAt: now.UTC().Format(time.RFC3339), EnrolmentID: strings.Repeat("e", 32), Transports: []string{},
		Flags: approvals.AuthFlags{UserPresent: true, UserVerified: true},
	}, cur.SHA256, now); err != nil {
		t.Fatal(err)
	}
	return approvals.Credential{ID: pk.B64(k.ID)}.ShortID()
}

// The person chooses the rules: an empty answer trusts nothing and stops; "all", "*", a range, 0, a number past the
// list, a sign or a leading zero, an unknown rule and a rule that can never be approved by phone are refused;
// nothing is written in any of these cases.
func TestApprovalsOnRuleChoiceRefusals(t *testing.T) {
	for _, c := range []struct {
		answer string
		code   int
		want   string
	}{
		{"", 1, "no rule chosen; nothing was written"},
		{"   ", 1, "no rule chosen; nothing was written"},
		{"all", 2, `"all" is not a number from 1 to 5 or a rule's name from the list`},
		{"*", 2, `"*" is not a number from 1 to 5`},
		{"git-force-push no-such-rule", 2, `"no-such-rule" is not a number from 1 to 5`},
		{"pipe-to-shell", 2, `"pipe-to-shell" is not a number from 1 to 5`},
		{"1-3", 2, `"1-3" is not a number from 1 to 5`},
		{"0", 2, `"0" is not a number from 1 to 5`},
		{"6", 2, `"6" is not a number from 1 to 5`},
		{"3 10", 2, `"10" is not a number from 1 to 5`},
		{"+1", 2, `"+1" is not a number from 1 to 5`},
		{"-1", 2, `"-1" is not a number from 1 to 5`},
		{"01", 2, `"01" is not a number from 1 to 5`},
		{"1.0", 2, `"1.0" is not a number from 1 to 5`},
		{"\uff13", 2, "is not a number from 1 to 5"},
		{"3 all", 2, `"all" is not a number from 1 to 5`},
		{"Git-Force-Push", 2, `"Git-Force-Push" is not a number from 1 to 5`},
	} {
		data := t.TempDir()
		r := runOn(t, data, personTyping(says(c.answer), says("yes")), &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)})
		if r.code != c.code || !strings.Contains(r.stderr, c.want) || !strings.Contains(r.stderr, "opskit approvals on stopped. In place now:\n  phone approval: off (there is no trust file)\n  enrolled phones: none\n") {
			t.Errorf("answer %q: exit %d, stderr %q", c.answer, r.code, r.stderr)
		}
		if strings.Contains(r.stderr, "will grant") {
			t.Errorf("answer %q: the trust confirmation was shown", c.answer)
		}
		noTrustFile(t, "answer "+c.answer, data)
	}
	// --rule skips the question but not the confirmation: anything but yes writes nothing.
	data := t.TempDir()
	r := runOn(t, data, personTyping(says("y")), &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}, "--rule", "git-force-push")
	if r.code != 1 || strings.Contains(r.stderr, "Which rules") || !strings.Contains(r.stderr, "opskit approvals trust will grant:") || !strings.Contains(r.stderr, "not confirmed; nothing was granted") {
		t.Errorf("--rule, not yes: exit %d, stderr %q", r.code, r.stderr)
	}
	noTrustFile(t, "--rule, not yes", data)
	for _, args := range [][]string{{"--rule", "all"}, {"--rule", ""}, {"--rule", "pipe-to-shell"}, {"extra"}, {"--label", "bad\x01label"}} {
		data := t.TempDir()
		if r := runOn(t, data, personTyping(says("yes")), &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}, args...); r.code != 2 || r.cockpitLoads != 0 {
			t.Errorf("%q: exit %d, cockpit loaded %d times, stderr %q", args, r.code, r.cockpitLoads, r.stderr)
		}
		noTrustFile(t, strings.Join(args, " "), data)
	}
}

// One command, start to end: the rules the person typed are exactly the rules written, each step shows what it
// pins and asks for its own yes, and it ends with the state line status prints and the next step.
func TestApprovalsOnWholeWay(t *testing.T) {
	data := t.TempDir()
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgEdDSA)}
	r := runOn(t, data, personTyping(says("git-no-verify, git-force-push"), says("yes"), func() string { return srv.code() }, says("yes")), srv, "--label", "work phone")
	if r.code != 0 {
		t.Fatalf("on: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	tr, err := approvals.LoadTrust(data)
	if err != nil || !tr.Enabled || !slices.Equal(tr.Rules, []string{"git-force-push", "git-no-verify"}) || len(tr.UsableCredentials()) != 1 || tr.UsableCredentials()[0].Label != "work phone" {
		t.Fatalf("trust file after on: %+v %v", tr, err)
	}
	for _, want := range []string{
		"Which rules may a phone approve?",
		"  git-force-push             force push\n",
		"Step 1 of 2:",
		"opskit approvals trust will grant:\n  phone approval switched on for this machine (" + approvals.TrustPath(data) + ")\n  rules a phone may approve, each for one exact command at a time: git-no-verify, git-force-push\n",
		"Step 2 of 2:",
		approvals.KeyFingerprint(srv.key.SPKI),
		"type yes to pin the passkey",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("the prompts do not hold %q:\n%s", want, r.stderr)
		}
	}
	_, line := stateLine(data, tr, nil, time.Now().UTC())
	if !strings.HasSuffix(r.stdout, line+"\nNext: run opskit approvals test. It sends the phone a request that runs nothing and checks the answer.\n") {
		t.Errorf("on does not end with the state line %q and the next step:\n%s", line, r.stdout)
	}
	if r.cockpitLoads != 1 {
		t.Errorf("the Cockpit was loaded %d times", r.cockpitLoads)
	}
}

// Without a terminal, or under an agent, on is refused before it asks anything, loads the Cockpit or writes anything.
func TestApprovalsOnHumanGate(t *testing.T) {
	for _, c := range []struct {
		name string
		gate humanGate
		want string
	}{
		{"no terminal", humanGate{isTTY: func() bool { return false }, answers: strings.NewReader("git-force-push\nyes\n")}, "not a terminal"},
		{"agent parent", humanGate{isTTY: func() bool { return true }, ancestry: agentAncestry, answers: strings.NewReader("git-force-push\nyes\n")}, "under the agent program"},
	} {
		for _, args := range [][]string{nil, {"--rule", "git-force-push"}} {
			data := t.TempDir()
			r := runOn(t, data, c.gate, &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}, args...)
			if r.code != 1 || !strings.Contains(r.stderr, "opskit approvals on: ") || !strings.Contains(r.stderr, c.want) || strings.Contains(r.stderr, "Which rules") || r.cockpitLoads != 0 {
				t.Errorf("%s %q: exit %d, cockpit loaded %d times, stderr %q", c.name, args, r.code, r.cockpitLoads, r.stderr)
			}
			noTrustFile(t, c.name, data)
		}
	}
}

// Phone approval switched off with a phone enrolled: on switches it on again through the same confirmation and
// enrols no other phone. With both in place, on writes nothing.
func TestApprovalsOnStepsAlreadyInPlace(t *testing.T) {
	now := time.Now().UTC()
	data := t.TempDir()
	pinTestPhone(t, data, pk.New(cockpitapi.ApprovalAlgES256), now)
	off := approvals.TrustEdit{Enabled: false, Rules: []string{"git-force-push"}}
	cur, _ := approvals.LoadTrust(data)
	if _, err := approvals.WriteTrust(data, off, cur.SHA256, now); err != nil {
		t.Fatal(err)
	}
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}
	r := runOn(t, data, personTyping(says("git-force-push"), says("yes")), srv)
	tr, err := approvals.LoadTrust(data)
	if r.code != 0 || err != nil || !tr.Enabled || len(tr.UsableCredentials()) != 1 || r.cockpitLoads != 0 {
		t.Fatalf("on with trust off and a phone: exit %d, cockpit loaded %d, trust %+v %v\n%s", r.code, r.cockpitLoads, tr, err, r.stderr)
	}
	if !strings.Contains(r.stderr, "Chosen before: git-force-push") || !strings.Contains(r.stderr, "opskit approvals trust will grant:") ||
		!strings.Contains(r.stderr, "Step 2 of 2: 1 phone is already enrolled (") || strings.Contains(r.stderr, "Open this page") {
		t.Errorf("on with trust off and a phone:\n%s", r.stderr)
	}

	before, err := os.ReadFile(approvals.TrustPath(data))
	if err != nil {
		t.Fatal(err)
	}
	r = runOn(t, data, personTyping(), srv)
	after, _ := os.ReadFile(approvals.TrustPath(data))
	if r.code != 0 || !bytes.Equal(before, after) || r.cockpitLoads != 0 || !strings.Contains(r.stdout, "Phone approval is already on (rules: git-force-push) and 1 phone is enrolled; nothing was changed.") {
		t.Errorf("on with both in place: exit %d, changed %t, cockpit loaded %d\n%s\n%s", r.code, !bytes.Equal(before, after), r.cockpitLoads, r.stdout, r.stderr)
	}
	// Other rules than those listed are not taken silently: nothing changes, and trust is named.
	r = runOn(t, data, personTyping(says("yes")), srv, "--rule", "git-no-verify")
	after, _ = os.ReadFile(approvals.TrustPath(data))
	if r.code != 2 || !bytes.Equal(before, after) || !strings.Contains(r.stderr, "run opskit approvals trust") {
		t.Errorf("on with other rules: exit %d, changed %t\n%s", r.code, !bytes.Equal(before, after), r.stderr)
	}
}

// Phone approval on with rules, no phone: on asks no question, shows no trust confirmation, and enrols.
func TestApprovalsOnTrustInPlaceEnrols(t *testing.T) {
	data := t.TempDir()
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}
	r := runOn(t, data, personTyping(func() string { return srv.code() }, says("yes")), srv, "--no-qr")
	tr, _ := approvals.LoadTrust(data)
	if r.code != 0 || len(tr.UsableCredentials()) != 1 || strings.Contains(r.stderr, "Which rules") || strings.Contains(r.stderr, "will grant") ||
		!strings.Contains(r.stderr, "Step 1 of 2: phone approval is already switched on (rules: git-force-push).") {
		t.Fatalf("exit %d, %d phones\n%s\n%s", r.code, len(tr.UsableCredentials()), r.stdout, r.stderr)
	}
}

// The person refuses the enrolment (anything but yes, or a wrong code): on exits non-zero, the trust it wrote stays,
// and it says what is in place: switched on, no phone, so nothing can be approved yet.
func TestApprovalsOnEnrolRefused(t *testing.T) {
	for name, last := range map[string]func(*pageServer) []func() string{
		"not yes": func(srv *pageServer) []func() string {
			return []func() string{func() string { return srv.code() }, says("no")}
		},
		"wrong code": func(*pageServer) []func() string { return []func() string{says("ZZZZZZZZ"), says("yes")} },
	} {
		data := t.TempDir()
		srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}
		r := runOn(t, data, personTyping(append([]func() string{says("git-force-push"), says("yes")}, last(srv)...)...), srv)
		tr, err := approvals.LoadTrust(data)
		if r.code != 1 || err != nil || !tr.Present || !tr.Enabled || len(tr.UsableCredentials()) != 0 {
			t.Fatalf("%s: exit %d, trust %+v %v", name, r.code, tr, err)
		}
		for _, want := range []string{
			"opskit approvals enroll: ",
			"opskit approvals on stopped. In place now:\n  phone approval: switched on (rules: git-force-push)\n  enrolled phones: none\n",
			"no phone is enrolled, so a phone can approve nothing yet (present-inert). Run opskit approvals on again to enroll one",
			"Phone approval: present-inert (",
		} {
			if !strings.Contains(r.stderr, want) {
				t.Errorf("%s: stderr does not hold %q:\n%s", name, want, r.stderr)
			}
		}
	}
}

// A machine that cannot enrol (no Cockpit, or one without phone approval) stops before trust is written.
func TestApprovalsOnNoCockpit(t *testing.T) {
	data := t.TempDir()
	var stdout, stderr bytes.Buffer
	load := func(context.Context, string) (enrolCockpit, error) { return enrolCockpit{}, errNoCockpit }
	code := runApprovalsOn(nil, data, personTyping(says("git-force-push"), says("yes")), time.Now, time.Millisecond, load, linkCode{}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "opskit approvals on: no Cockpit is configured on this machine (run opskit cockpit connect first); nothing was changed") || strings.Contains(stderr.String(), "Which rules") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	noTrustFile(t, "no cockpit", data)
}

// off is trust --off: the same trust file byte for byte, and the enrolled phone stays. It passes the same gate.
func TestApprovalsOffIsTrustOff(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }
	viaTrust, viaOff := t.TempDir(), t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	pinTestPhone(t, viaTrust, k, now())
	pinTestPhone(t, viaOff, k, now())
	a, _ := os.ReadFile(approvals.TrustPath(viaTrust))
	b, _ := os.ReadFile(approvals.TrustPath(viaOff))
	if !bytes.Equal(a, b) {
		t.Fatalf("the two trust files differ before the test:\n%s\n%s", a, b)
	}
	for name, gate := range map[string]humanGate{
		"no terminal":  {isTTY: func() bool { return false }, answers: strings.NewReader("yes\n")},
		"agent parent": {isTTY: func() bool { return true }, ancestry: agentAncestry, answers: strings.NewReader("yes\n")},
		"not yes":      personTyping(says("no")),
	} {
		var stdout, stderr bytes.Buffer
		if code := runApprovalsWithDeps([]string{"off"}, viaOff, gate, now, time.Millisecond, &stdout, &stderr); code != 1 {
			t.Errorf("%s: exit %d", name, code)
		}
		if after, _ := os.ReadFile(approvals.TrustPath(viaOff)); !bytes.Equal(after, b) {
			t.Errorf("%s: the trust file changed", name)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := runApprovalsWithDeps([]string{"off", "--rule", "x"}, viaOff, personTyping(says("yes")), now, time.Millisecond, &stdout, &stderr); code != 2 {
		t.Errorf("off with a flag: exit %d", code)
	}
	stderr.Reset()
	if code := runApprovalsWithDeps([]string{"trust", "--off"}, viaTrust, personTyping(says("yes")), now, time.Millisecond, &stdout, &stderr); code != 0 {
		t.Fatalf("trust --off: %d %s", code, stderr.String())
	}
	// trust --off says what it does in the same words, under its own name.
	if !strings.Contains(stderr.String(), "opskit approvals trust will:\n  switch phone approval off") || !strings.Contains(stderr.String(), "Type yes to switch it off: ") || strings.Contains(stderr.String(), "grant") {
		t.Errorf("trust --off output:\n%s", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runApprovalsWithDeps([]string{"off"}, viaOff, personTyping(says("yes")), now, time.Millisecond, &stdout, &stderr); code != 0 {
		t.Fatalf("off: %d %s", code, stderr.String())
	}
	a, _ = os.ReadFile(approvals.TrustPath(viaTrust))
	b, _ = os.ReadFile(approvals.TrustPath(viaOff))
	if !bytes.Equal(a, b) {
		t.Fatalf("off and trust --off wrote different trust files:\n%s\n%s", a, b)
	}
	tr, err := approvals.LoadTrust(viaOff)
	if err != nil || tr.Enabled || len(tr.UsableCredentials()) != 1 {
		t.Fatalf("after off: %+v %v", tr, err)
	}
	if !strings.Contains(stderr.String(), "opskit approvals off will:\n  switch phone approval off for this machine (") ||
		!strings.Contains(stderr.String(), "Type yes to switch it off: ") || strings.Contains(stderr.String(), "grant") ||
		stdout.String() != "phone approval is off\nThe enrolled phones stay (1), so opskit approvals on switches it back on without a new enrollment. To remove a phone, run opskit approvals revoke <phone>.\n" {
		t.Errorf("off output:\n%s\n%s", stdout.String(), stderr.String())
	}
}

// Two prompts on one terminal: the first answer is read alone, so the second is still there to be read.
func TestHumanGateReadsOneAnswerAtATime(t *testing.T) {
	g := humanGate{answers: strings.NewReader("yes\nsecond\n")}
	var stderr bytes.Buffer
	if !g.typedYes("first? ", &stderr) {
		t.Fatal("the first answer was not yes")
	}
	if got := g.typed("second? ", &stderr); got != "second" {
		t.Fatalf("the second answer was %q", got)
	}
}

// Each word of the answer is a rule's number in the list shown (1 to 5, in the order shown) or its exact name, in
// any mix; a rule chosen twice is shown once, and the confirmation shows the rules by name.
func TestApprovalsOnRuleNumbers(t *testing.T) {
	for _, c := range []struct {
		answer, shown string
	}{
		{"1", "destructive-fs"},
		{"3", "git-force-push"},
		{"5", "git-protected-push"},
		{"2 4", "git-destructive-worktree, git-no-verify"},
		{"1, git-no-verify 5", "destructive-fs, git-no-verify, git-protected-push"},
		{"3 git-force-push 3", "git-force-push"},
		{"git-no-verify,4", "git-no-verify"},
	} {
		data := t.TempDir()
		r := runOn(t, data, personTyping(says(c.answer), says("no")), &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)})
		if !strings.Contains(r.stderr, "  1  destructive-fs ") || !strings.Contains(r.stderr, "  5  git-protected-push ") || !strings.Contains(r.stderr, "Type the numbers or names you choose") {
			t.Errorf("answer %q: the question does not number the rules:\n%s", c.answer, r.stderr)
		}
		if r.code != 1 || !strings.Contains(r.stderr, "rules a phone may approve, each for one exact command at a time: "+c.shown+"\n") {
			t.Errorf("answer %q: exit %d, want the confirmation to show %q:\n%s", c.answer, r.code, c.shown, r.stderr)
		}
		noTrustFile(t, "answer "+c.answer, data)
	}
	// Numbers chosen and confirmed are the rules written.
	data := t.TempDir()
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}
	r := runOn(t, data, personTyping(says("4 3"), says("yes"), func() string { return srv.code() }, says("yes")), srv)
	tr, err := approvals.LoadTrust(data)
	if r.code != 0 || err != nil || !slices.Equal(tr.Rules, []string{"git-force-push", "git-no-verify"}) {
		t.Fatalf("numbers 4 3: exit %d, rules %v, %v\n%s", r.code, tr.Rules, err, r.stderr)
	}
}

// The only enrolled phone is revoked: on counts it as no phone, so it enrols one, and never calls the revoked one
// enrolled.
func TestApprovalsOnRevokedPhoneIsNoPhone(t *testing.T) {
	now := time.Now().UTC()
	data := t.TempDir()
	pinTestPhone(t, data, pk.New(cockpitapi.ApprovalAlgES256), now)
	if _, err := approvals.Revoke(data, "", true, now); err != nil {
		t.Fatal(err)
	}
	cur, _ := approvals.LoadTrust(data)
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: false, Rules: cur.Rules}, cur.SHA256, now); err != nil {
		t.Fatal(err)
	}
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}
	r := runOn(t, data, personTyping(says("3"), says("yes"), func() string { return srv.code() }, says("yes")), srv)
	tr, _ := approvals.LoadTrust(data)
	if r.code != 0 || r.cockpitLoads != 1 || len(tr.UsableCredentials()) != 1 || tr.UsableCredentials()[0].ID != pk.B64(srv.key.ID) {
		t.Fatalf("exit %d, cockpit loaded %d, %d usable phones\n%s", r.code, r.cockpitLoads, len(tr.UsableCredentials()), r.stderr)
	}
	if strings.Contains(r.stderr, "already enrolled") || strings.Contains(r.stderr, "These phones are enrolled") || !strings.Contains(r.stderr, "Step 2 of 2: enroll the phone that will approve.") {
		t.Errorf("a revoked phone was treated as enrolled:\n%s", r.stderr)
	}
}

// Trust off with phones kept: before the question and the confirmation whose yes lets them approve, on lists every
// usable phone as status shows it, says they will be able to approve and how one is removed; a revoked phone is not
// listed.
func TestApprovalsOnListsEnrolledPhonesBeforeTheYes(t *testing.T) {
	now := time.Now().UTC()
	data := t.TempDir()
	pinTestPhone(t, data, pk.New(cockpitapi.ApprovalAlgES256), now)
	second := pinKey(t, data, pk.New(cockpitapi.ApprovalAlgEdDSA), "tablet", now)
	gone := pinKey(t, data, pk.New(cockpitapi.ApprovalAlgES256), "old phone", now)
	if _, err := approvals.Revoke(data, gone, false, now); err != nil {
		t.Fatal(err)
	}
	cur, _ := approvals.LoadTrust(data)
	if _, err := approvals.WriteTrust(data, approvals.TrustEdit{Enabled: false, Rules: cur.Rules}, cur.SHA256, now); err != nil {
		t.Fatal(err)
	}
	cur, _ = approvals.LoadTrust(data)
	usable := cur.UsableCredentials()
	if len(usable) != 2 {
		t.Fatalf("%d usable phones", len(usable))
	}
	for _, args := range [][]string{nil, {"--rule", "git-force-push"}} {
		r := runOn(t, data, personTyping(says("3"), says("no")), &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}, args...)
		list := strings.Index(r.stderr, "These phones are enrolled on this machine. Each one will be able to approve as soon as phone approval is on; opskit approvals revoke <phone> removes one:\n")
		grant := strings.Index(r.stderr, "opskit approvals trust will grant:")
		question := strings.Index(r.stderr, "Which rules may a phone approve?")
		if r.code != 1 || list < 0 || grant < 0 || list > grant || (args == nil && (question < 0 || list > question)) {
			t.Fatalf("%q: exit %d; the list (at %d) must come before the question (at %d) and the confirmation (at %d):\n%s", args, r.code, list, question, grant, r.stderr)
		}
		for _, c := range usable {
			if line := passkeyLine(c, "active") + "\n"; !strings.Contains(r.stderr[list:grant], line) {
				t.Errorf("%q: the list does not show %q:\n%s", args, line, r.stderr)
			}
		}
		if !strings.Contains(r.stderr[list:grant], second) || strings.Contains(r.stderr, gone) || strings.Contains(r.stderr, "old phone") {
			t.Errorf("%q: the list must name every usable phone and not the revoked one:\n%s", args, r.stderr)
		}
	}
}

// A trust file that exists but is not valid: on and off change nothing and say so.
func TestApprovalsOnOffInvalidTrustFile(t *testing.T) {
	for name, body := range map[string]string{
		"not json":           "{not json",
		"a never-list rule":  `{"version":1,"enabled":false,"rules":["pipe-to-shell"]}`,
		"an unknown version": `{"version":"one","enabled":true}`,
	} {
		data := t.TempDir()
		if err := os.WriteFile(approvals.TrustPath(data), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.LoadTrust(data); err == nil {
			t.Fatalf("%s: the trust file loads; the test needs one that does not", name)
		}
		r := runOn(t, data, personTyping(says("3"), says("yes"), says("yes")), &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)})
		if r.code != 1 || !strings.Contains(r.stderr, "nothing was changed (fix or remove it first)") || strings.Contains(r.stderr, "Which rules") || r.cockpitLoads != 0 {
			t.Errorf("%s: on: exit %d, cockpit loaded %d\n%s", name, r.code, r.cockpitLoads, r.stderr)
		}
		var stdout, stderr bytes.Buffer
		if code := runApprovalsWithDeps([]string{"off"}, data, personTyping(says("yes")), time.Now, time.Millisecond, &stdout, &stderr); code != 1 ||
			!strings.Contains(stderr.String(), "opskit approvals off: ") || !strings.Contains(stderr.String(), "it was not changed (fix or remove it first") {
			t.Errorf("%s: off: exit %d\n%s", name, code, stderr.String())
		}
		if after, _ := os.ReadFile(approvals.TrustPath(data)); string(after) != body {
			t.Errorf("%s: the trust file changed: %s", name, after)
		}
	}
}
