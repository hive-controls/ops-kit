package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/shells"
)

const cliCockpitURL = "https://cockpit.example.test"

// pageServer is a Cockpit in memory: it stores the intent, and the first read returns it completed by the person's
// passkey, as the enrolment page would.
type pageServer struct {
	mu     sync.Mutex
	intent cockpitapi.EnrolmentIntent
	key    pk.Key
}

func (p *pageServer) CreateEnrolment(_ context.Context, in cockpitapi.EnrolmentIntent) (cockpitapi.Enrolment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.intent = in
	return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentOpen}, nil
}

func (p *pageServer) GetEnrolment(context.Context, string) (cockpitapi.Enrolment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reg, _ := base64.RawURLEncoding.DecodeString(p.intent.RegChallenge)
	pop, _ := base64.RawURLEncoding.DecodeString(p.intent.PopChallenge)
	c := p.key.Complete(reg, pop, cliCockpitURL, "cockpit.example.test", pk.FlagUP|pk.FlagUV)
	return cockpitapi.Enrolment{EnrolmentIntent: p.intent, State: cockpitapi.EnrolmentCompleted, Completion: &c}, nil
}

func (p *pageServer) code() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	reg, _ := base64.RawURLEncoding.DecodeString(p.intent.RegChallenge)
	var ch [32]byte
	copy(ch[:], reg)
	return approvals.EnrolmentCode(ch, p.key.SPKI)
}

// typedLater types what lines returns, worked out at the first read (once the enrolment exists).
type typedLater struct {
	lines func() string
	r     io.Reader
}

func (l *typedLater) Read(b []byte) (int, error) {
	if l.r == nil {
		l.r = strings.NewReader(l.lines())
	}
	return l.r.Read(b)
}

func fixedCockpit(srv approvals.EnrolmentServer, calls *int) enrolCockpitFunc {
	return func(context.Context, string) (enrolCockpit, error) {
		*calls++
		return enrolCockpit{server: srv, machineID: "machine-test", machineLabel: "build box", url: cliCockpitURL}, nil
	}
}

// enroll is only for a person at the terminal: with no terminal, or under an agent, it is refused before the
// Cockpit is even loaded, and no trust file is written.
func TestApprovalsEnrollHumanGate(t *testing.T) {
	now := func() time.Time { return time.Now().UTC() }
	for _, c := range []struct {
		name string
		gate humanGate
		want string
	}{
		{"no terminal", humanGate{isTTY: func() bool { return false }, answers: strings.NewReader("yes\n")}, "not a terminal"},
		{"agent parent", humanGate{isTTY: func() bool { return true }, ancestry: agentAncestry, answers: strings.NewReader("yes\n")}, "under the agent program"},
		{"ancestry unknown", humanGate{isTTY: func() bool { return true }, ancestry: func() ([]proctree.Ancestor, error) { return nil, errors.New("no access") }, answers: strings.NewReader("yes\n")}, "could not be checked"},
	} {
		data := t.TempDir()
		calls := 0
		var stdout, stderr bytes.Buffer
		code := runApprovalsEnroll(nil, data, c.gate, now, time.Millisecond, fixedCockpit(&pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}, &calls), linkCode{}, &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), c.want) || calls != 0 {
			t.Errorf("%s: exit %d, cockpit loaded %d times, stderr %q", c.name, code, calls, stderr.String())
		}
		if _, err := os.Stat(approvals.TrustPath(data)); !os.IsNotExist(err) {
			t.Errorf("%s: a trust file was written", c.name)
		}
	}
}

// A Cockpit that does not offer phone approval gives one plain line and exit 1; so does no Cockpit.
func TestApprovalsEnrollNotServed(t *testing.T) {
	gate := humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: strings.NewReader("")}
	now := func() time.Time { return time.Now().UTC() }
	for _, c := range []struct {
		err  error
		want string
	}{
		{&cockpit.NotServedError{Capability: cockpitapi.CapabilityApprovals, Reason: `this Cockpit does not advertise capability "approvals"`}, "opskit approvals enroll: this Cockpit does not offer phone approval (this Cockpit does not advertise capability \"approvals\")\n"},
		{errNoCockpit, "opskit approvals enroll: no Cockpit is configured on this machine (run opskit cockpit connect first)\n"},
	} {
		data := t.TempDir()
		var stdout, stderr bytes.Buffer
		load := func(context.Context, string) (enrolCockpit, error) { return enrolCockpit{}, c.err }
		if code := runApprovalsEnroll(nil, data, gate, now, time.Millisecond, load, linkCode{}, &stdout, &stderr); code != 1 || stderr.String() != c.want {
			t.Errorf("exit %d, stderr %q, want %q", code, stderr.String(), c.want)
		}
		if _, err := os.Stat(approvals.TrustPath(data)); !os.IsNotExist(err) {
			t.Error("a trust file was written")
		}
	}
}

// A person enrols a passkey at the terminal; status lists it; revoke marks it revoked; status says so. Without a
// report from the daemon the machine is not armed, and the shipped hook writes no request.
func TestApprovalsEnrollStatusRevoke(t *testing.T) {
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
	now := func() time.Time { return time.Now().UTC() }
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgEdDSA)}
	gate := humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: &typedLater{lines: func() string { return srv.code() + "\nyes\n" }}}
	calls := 0
	var stdout, stderr bytes.Buffer
	if code := runApprovalsEnroll([]string{"--label", "work phone"}, data, gate, now, time.Millisecond, fixedCockpit(srv, &calls), linkCode{}, &stdout, &stderr); code != 0 {
		t.Fatalf("enroll: %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
	short := approvals.Credential{ID: pk.B64(srv.key.ID)}.ShortID()
	if !strings.Contains(stdout.String(), `pinned passkey "work phone" (`+short+`, EdDSA); phone approval is present-inert (phone approval is off on this machine)`) {
		t.Fatalf("enroll output: %s", stdout.String())
	}
	if strings.Contains(stderr.String(), srv.code()) || !strings.Contains(stderr.String(), approvals.KeyFingerprint(srv.key.SPKI)) {
		t.Fatalf("the terminal must show the fingerprint and never the page's code: %s", stderr.String())
	}

	status := func() string {
		var out, errb bytes.Buffer
		if code := runApprovalsWithDeps([]string{"status"}, data, humanGate{}, now, time.Millisecond, &out, &errb); code != 0 {
			t.Fatalf("status: %d %s", code, errb.String())
		}
		return out.String()
	}
	if s := status(); !strings.Contains(s, "Phones:\n  "+short+"  work phone  EdDSA  enrolled ") || !strings.Contains(s, "  active\n") {
		t.Fatalf("status after enroll:\n%s", s)
	}

	// Phone approval switched on with a rule and a real enrolled passkey: not armed until the daemon reaches the
	// Cockpit, and the hook writes no request meanwhile.
	gate.answers = strings.NewReader("yes\n")
	stderr.Reset()
	if code := runApprovalsWithDeps([]string{"trust", "--rule", "git-force-push"}, data, gate, now, time.Millisecond, &stdout, &stderr); code != 0 {
		t.Fatalf("trust: %s", stderr.String())
	}
	// What the person said yes to names where phone approval can be offered (review S2).
	if !strings.Contains(stderr.String(), "where: "+shells.PhoneApprovalShellLine(runtime.GOOS)) {
		t.Fatalf("the consent text does not say where it can be offered:\n%s", stderr.String())
	}
	// On a host where no harness's shell is measured, that is the reason (review M1).
	noReport := "the daemon has not reached the Cockpit for phone approval yet"
	if runtime.GOOS != "windows" {
		noReport = shells.PhoneApprovalShellLine(runtime.GOOS)
	}
	var hookOut, hookErr bytes.Buffer
	payload := `{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"Bash","tool_input":{"command":"git push --force origin feature"},"cwd":` + mustJSONString(t, repo) + `}`
	runWithStdin([]string{"hook", "claude", "PreToolUse"}, strings.NewReader(payload), &hookOut, &hookErr)
	if !strings.Contains(hookOut.String(), `"deny"`) || !strings.Contains(hookOut.String(), "phone approval: not offered ("+noReport+")") {
		t.Fatalf("hook: %s", hookOut.String())
	}
	if _, err := os.Stat(approvals.InboxDir(data)); !os.IsNotExist(err) {
		t.Fatalf("the hook made an inbox (%v)", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(home, "*", "override-remote.*")); len(matches) != 0 {
		t.Fatalf("an override-remote file exists: %v", matches)
	}
	if s := status(); !strings.Contains(s, "Phone approval: present-inert ("+noReport+")") || !strings.Contains(s, "Enrolled phones: 1") {
		t.Fatalf("status:\n%s", s)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runApprovalsWithDeps([]string{"revoke", short}, data, humanGate{}, now, time.Millisecond, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `revoked passkey "work phone" (`+short+`)`) {
		t.Fatalf("revoke: %d %s %s", code, stdout.String(), stderr.String())
	}
	if s := status(); !strings.Contains(s, "  revoked ") || !strings.Contains(s, "Enrolled phones: 0") || !strings.Contains(s, "no phone is enrolled on this machine") {
		t.Fatalf("status after revoke:\n%s", s)
	}
	stdout.Reset()
	if code := runApprovalsWithDeps([]string{"revoke", short}, data, humanGate{}, now, time.Millisecond, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "already revoked") {
		t.Fatalf("revoke again: %d %s", code, stdout.String())
	}
	stderr.Reset()
	if code := runApprovalsWithDeps([]string{"revoke", "ffffffff"}, data, humanGate{}, now, time.Millisecond, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "no enrolled passkey matches") {
		t.Fatalf("revoke unknown: %d %s", code, stderr.String())
	}
	for _, args := range [][]string{{"revoke"}, {"revoke", short, "--all"}, {"revoke", "a", "b"}} {
		if code := runApprovalsWithDeps(args, data, humanGate{}, now, time.Millisecond, &stdout, &stderr); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}

	// An entry whose key this opskit cannot read (review M3) approves nothing, and status says so in all three
	// places: the state's reason, the count and the entry.
	if err := os.WriteFile(approvals.TrustPath(data), []byte(`{"version":1,"enabled":true,"rules":["git-force-push"],"credentials":[{"id":"cGhvbmUtMQ","alg":-7,"label":"phone"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := status(); !strings.Contains(s, "Phone approval: present-inert (no enrolled phone has a key this opskit can check)") ||
		!strings.Contains(s, "Enrolled phones: 0\n") || !strings.Contains(s, "  phone  ES256  enrolled   key cannot be read; approves nothing") || strings.Contains(s, "active") {
		t.Fatalf("status with a key that cannot be read:\n%s", s)
	}
}
