package cockpit_test

// The hardening of phone approval before its switch (the review of S6a), end to end through the same fixture as
// approvals_daemon_e2e_selftest_test.go: the real hook, the real daemon pass and the conformance fake.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/filelock"
)

func randomID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func (f *phoneFixture) auditSize() int64 {
	f.t.Helper()
	info, err := os.Stat(approvals.AuditPath(f.data))
	if err != nil {
		f.t.Fatal(err)
	}
	return info.Size()
}

// M4 and ruling 3: one pull of a full 4 MiB reply of decided requests this machine does not act on costs one audit
// line and leaves the machine's own pending request as it was; with the machine's own approved entry at the end of
// that reply it is still acted on (the junk cannot crowd it out).
func TestPhoneApprovalJunkReplyCostsOneLine(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.offered()
	f.pass()
	good := f.assertion(id)
	entry := cockpitapi.Approval{ApprovalUpload: cockpitapi.ApprovalUpload{RequestID: randomID(t), MachineID: "fake-machine-2"}, State: cockpitapi.ApprovalStateApproved, Assertion: &good, Uploader: cockpitapi.ApprovalUploaderMachine}
	one, _ := json.Marshal(entry)
	n := (4<<20 - 64<<10) / (len(one) + 1)
	junk := make([]cockpitapi.Approval, n)
	for i := range junk {
		junk[i] = entry
		junk[i].RequestID = randomID(t)
	}
	if b, _ := json.Marshal(cockpitapi.ApprovalListResponse{Approvals: junk}); len(b) > 4<<20 || len(b) < 4<<20-128<<10 {
		t.Fatalf("the junk reply is %d bytes, want just under 4 MiB", len(b))
	}
	f.tr.mu.Lock()
	f.tr.forge = func(in []cockpitapi.Approval) []cockpitapi.Approval {
		return append(append([]cockpitapi.Approval{}, junk...), in...)
	}
	f.tr.mu.Unlock()

	before, events := f.auditSize(), len(f.audit())
	start := time.Now()
	f.pass()
	took := time.Since(start)
	wrote := f.auditSize() - before
	t.Logf("one pass with a %d-entry junk reply: %s, %d audit bytes written", n, took, wrote)
	after := f.audit()
	if len(after) != events+1 || after[len(after)-1].Event != "ignored" || !strings.HasPrefix(after[len(after)-1].Reason, fmt.Sprintf("%d decided request(s)", n)) {
		t.Fatalf("the audit after the junk pull: %d new events, last %+v", len(after)-events, after[len(after)-1])
	}
	// The cost is counted in what the pass wrote (one line); the time is logged, never asserted.
	if wrote > 512 {
		t.Fatalf("the junk pull wrote %d audit bytes, want one line", wrote)
	}
	f.wantState(id, approvals.StatePending)

	// The machine's own answer, last in the same reply, is still taken.
	f.approveWith(id, good)
	f.pass()
	f.wantState(id, approvals.StateApplied)
}

// S5 and ruling 6: a panic inside a step of the pass does not take the daemon down. The pass stops where it is and
// writes nothing more, the machine is present-inert naming the step, later passes do nothing, and a new handshake
// lets the next pass go on from where the records are.
func TestPhoneApprovalPanicInAPassStopsOnlyThePass(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.offered()
	f.pass()
	f.approve(id)
	f.beforeCounter = func() { panic("a fault in this opskit (test)") }
	f.pass() // no recover here: a panic that escapes the pass fails the test
	f.wantState(id, approvals.StateApproved)
	tr, _ := approvals.LoadTrust(f.data)
	st, why := approvals.StateOfMachine(f.data, tr, nil, "windows", f.clock.now())
	if st != approvals.StatePresentInert || !strings.Contains(why, "stopped in the pull") || strings.Contains(why, "test)") {
		t.Fatalf("after the panic: %s (%s)", st, why)
	}
	f.beforeCounter = nil
	f.pass()
	f.wantState(id, approvals.StateApproved)
	if exists(f.tokenPath(id)) {
		t.Fatal("a pass after the panic wrote a token before a new handshake")
	}
	f.handshake(time.Now().Add(2 * time.Second))
	f.pass()
	f.wantState(id, approvals.StateApplied)
	if a := f.hook(); a.Decision != "allow" {
		t.Fatalf("the retry: %+v", a)
	}
}

// M1 and ruling 1: an inbox folder that is a link (a junction on Windows, a symbolic link elsewhere) to a folder
// holding request files: the pass takes nothing in through it and removes nothing in it, and the machine is
// present-inert naming the folder by its name only.
func TestPhoneApprovalLinkedInboxDoesNothing(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.offered()
	inbox := approvals.InboxDir(f.data)
	b, err := os.ReadFile(filepath.Join(inbox, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	old := filepath.Join(target, strings.Repeat("0", 32)+".json")
	for _, p := range []string{filepath.Join(target, id+".json"), old} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-48 * time.Hour)
		_ = os.Chtimes(p, past, past)
	}
	if err := os.RemoveAll(inbox); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", inbox, target).CombinedOutput(); err != nil {
			t.Fatalf("cannot make a junction: %v %s", err, out)
		}
	} else if err := os.Symlink(target, inbox); err != nil {
		t.Fatal(err)
	}
	f.pass()
	for _, p := range []string{filepath.Join(target, id+".json"), old} {
		if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, b) {
			t.Fatalf("a file behind the link was touched: %v", err)
		}
	}
	if _, err := approvals.LoadRequest(f.data, id); err == nil {
		t.Fatal("a request was taken in through the link")
	}
	tr, _ := approvals.LoadTrust(f.data)
	st, why := approvals.StateOfMachine(f.data, tr, nil, "windows", f.clock.now())
	if st != approvals.StatePresentInert || !strings.Contains(why, "approvals/inbox") || strings.Contains(why, target) || strings.Contains(why, f.data) {
		t.Fatalf("the state with a linked inbox: %s (%s)", st, why)
	}
	if a := f.hookAt("git push --force origin other", e2eSession, f.repo); !strings.Contains(a.Reason, "phone approval: not offered (") {
		t.Fatalf("offered with a linked inbox: %+v", a)
	}
}

// S6 and ruling 7: at the retry the hook reads only the token of the applied request for this exact call. Eight
// other token files (copies of the real token under other names, sorted first) cost nothing and starve nothing.
func TestPhoneApprovalJunkTokensStarveNothing(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.approvedAndApplied()
	real, err := os.ReadFile(f.tokenPath(id))
	if err != nil {
		t.Fatal(err)
	}
	var junk []string
	for i := range 8 {
		p := approvals.RemoteTokenPath(f.over, strings.Repeat("0", 31)+string(rune('0'+i)))
		if err := os.WriteFile(p, real, 0o600); err != nil {
			t.Fatal(err)
		}
		junk = append(junk, p)
	}
	start := time.Now()
	a := f.hook()
	t.Logf("the retry beside eight junk token files: %s", time.Since(start))
	if a.Decision != "allow" {
		t.Fatalf("the retry beside eight junk token files: %+v", a)
	}
	f.wantState(id, approvals.StateConsumed)
	for _, p := range junk {
		if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, real) {
			t.Fatalf("a junk token file was touched: %v", err)
		}
	}
}

// M5 and ruling 4: twelve test requests beside a real pending one make nothing (one request at a time, each with
// its reason), and the Cockpit receives only the real one.
func TestPhoneApprovalTestRequestsKeepTheLimits(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.offered()
	tr, err := approvals.LoadTrust(f.data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		o := approvals.OfferTest(f.data, fkMachineID, tr, f.clock.now())
		if o.Offered || !strings.Contains(o.Reason, "request "+id+" is already waiting") {
			t.Fatalf("test %d: %+v", i, o)
		}
	}
	f.pass()
	f.af.mu.Lock()
	n := len(f.af.reqs)
	f.af.mu.Unlock()
	if n != 1 || f.serverState(id) != cockpitapi.ApprovalStatePending {
		t.Fatalf("the Cockpit holds %d requests", n)
	}
}

// M3 and ruling 2: a refusal on the phone is kept in the limits file, not read back from the audit log. With the
// log emptied (lost, rotated or flooded), the command still cools down in every session.
func TestPhoneApprovalCooldownOutlivesTheAuditLog(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.offered()
	f.pass()
	f.deny(id)
	f.pass()
	f.wantState(id, approvals.StateDenied)
	if err := os.WriteFile(approvals.AuditPath(f.data), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sess := range []string{e2eSession, "conversation-e2e-other"} {
		if a := f.hookAt(e2eCommand, sess, f.repo); !strings.Contains(a.Reason, "phone approval: not offered (this command was refused at") {
			t.Fatalf("session %s with the audit log emptied: %+v", sess, a)
		}
	}
}

// Ruling 9: the reasons of "dropped" audit events stay in the audit log; nothing of them is in any request the
// machine sends the Cockpit (uploads, status reports, pulls) or in the daemon's report.
func TestPhoneApprovalDroppedReasonsStayLocal(t *testing.T) {
	f := newPhoneFixture(t)
	f.tr.record.Store(true)
	f.pass()
	// A request dropped at the intake (its repository is not one this machine knows) and one refused at the hook.
	dropped := f.offered()
	p := filepath.Join(approvals.InboxDir(f.data), dropped+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(f.repo), "other")
	_ = os.MkdirAll(filepath.Join(other, ".git"), 0o700)
	m["repo_root"], m["cwd"] = other, other
	b, _ = json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	f.pass()
	_ = f.hookAt("git push --force origin $DROPPED_MARKER", e2eSession, f.repo)
	f.approvedAndApplied()
	if a := f.hook(); a.Decision != "allow" {
		t.Fatalf("the retry: %+v", a)
	}
	f.pass()
	var reasons []string
	for _, ev := range f.audit() {
		if ev.Event == "dropped" && ev.Reason != "" {
			reasons = append(reasons, ev.Reason)
		}
	}
	if len(reasons) < 2 {
		t.Fatalf("dropped reasons: %v", reasons)
	}
	f.tr.mu.Lock()
	sent := f.tr.sent
	f.tr.mu.Unlock()
	if len(sent) == 0 {
		t.Fatal("nothing was sent")
	}
	report, _ := os.ReadFile(approvals.MachineStatePath(f.data))
	for _, r := range reasons {
		for _, body := range append(sent, report) {
			if bytes.Contains(body, []byte(r)) {
				t.Fatalf("a dropped reason %q left the audit log: %s", r, body)
			}
		}
	}
	for _, body := range append(sent, report) {
		if bytes.Contains(body, []byte("DROPPED_MARKER")) || bytes.Contains(body, []byte(dropped)) {
			t.Fatalf("a dropped request left the machine: %s", body)
		}
	}
}

// Break B5 of the review: the passkey's counter moved between the check of the answer and the counter write-back
// (another answer was taken in between): the answer fails V9, and no token is written.
func TestPhoneApprovalCounterMovedBeforeTheWriteBack(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.offered()
	f.pass()
	f.approve(id)
	f.beforeCounter = func() {
		b, err := os.ReadFile(approvals.TrustPath(f.data))
		if err != nil {
			t.Error(err)
			return
		}
		var raw map[string]any
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Error(err)
			return
		}
		creds, _ := raw["credentials"].([]any)
		c, _ := creds[0].(map[string]any)
		c["sign_count"] = f.count + 7
		b, _ = json.Marshal(raw)
		if err := os.WriteFile(approvals.TrustPath(f.data), b, 0o600); err != nil {
			t.Error(err)
		}
	}
	f.pass()
	if r := f.wantState(id, approvals.StateRejected); r.Check != approvals.CheckV9 {
		t.Fatalf("rejected by %s, want V9", r.Check)
	}
	if exists(f.tokenPath(id)) {
		t.Fatal("a token was written")
	}
}

// Break B6 of the review: the repository's policy changes between the approval and the retry, so the identical
// command now has a finding the person never approved (a push to a branch the repository now protects). The retry
// is refused and nothing is spent.
func TestPhoneApprovalPolicyChangedBeforeTheRetry(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.approvedAndApplied()
	if err := os.WriteFile(filepath.Join(f.repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npolicy:\n  protected_branches: [\"feature\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := f.hook()
	if a.Decision != "deny" || !strings.Contains(a.Reason, "git-protected-push") {
		t.Fatalf("the retry after the policy change: %+v", a)
	}
	f.wantState(id, approvals.StateApplied)
}

// Break B7 of the review: a rule taken off the trust file after the token was written. The retry is refused (V2 at
// the retry) and nothing is spent.
func TestPhoneApprovalRuleRemovedBeforeTheRetry(t *testing.T) {
	f := newPhoneFixture(t)
	f.pass()
	id := f.approvedAndApplied()
	cur, err := approvals.LoadTrust(f.data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.WriteTrust(f.data, approvals.TrustEdit{Enabled: true, Rules: []string{"git-no-verify"}}, cur.SHA256, time.Now()); err != nil {
		t.Fatal(err)
	}
	if a := f.hook(); a.Decision != "deny" {
		t.Fatalf("the retry after the rule was removed: %+v", a)
	}
	f.wantState(id, approvals.StateApplied)
}

// M6 and ruling 5: with the records lock held by another holder, the hook's whole run (the retry of an approved
// command, and a new command that would be offered) waits for the lock at most 250 ms in all, once, far below the
// shortest hook timeout (1 s), is refused, and the approval stays to be used once the lock is free. The wait is the
// only place the hook's run blocks on another process, so it is what the promise bounds: the waiting is added up on
// the lock's own clock (approvals.SetRecordsLockClock), which the code decides, not timed on the wall clock, which
// a loaded machine decides (a retry refused after 569 ms under -race on a CI runner, of which 250 ms were the
// lock's wait, failed the wall-clock version of this test). A wait with no bound is stopped, not waited out: at
// giveUp, longer than any wait for the records lock in the code (2 s), the test lets the lock go, so the wait ends
// and the test fails naming it. A wait of the code's that is only too long ends first and fails as too long.
func TestPhoneApprovalHookWithTheLockHeld(t *testing.T) {
	const budget, giveUp = 250 * time.Millisecond, 3 * time.Second
	f := newPhoneFixture(t)
	f.pass()
	id := f.approvedAndApplied()
	held, err := filelock.TryLock(filepath.Join(approvals.Dir(f.data), "records.lock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Release() })
	// The lock's clock moves only by the pauses the lock asks for; waited adds them up.
	var waited time.Duration
	stopped := false
	at := time.Now()
	t.Cleanup(approvals.SetRecordsLockClock(func() time.Time { return at }, func(d time.Duration) {
		waited += d
		at = at.Add(d)
		if waited >= giveUp && !stopped {
			stopped = true
			_ = held.Release()
		}
	}))
	for _, c := range []struct{ name, command string }{{"the retry", e2eCommand}, {"a new command", "git push --force origin other"}} {
		waited = 0
		a := f.hookAt(c.command, e2eSession, f.repo)
		t.Logf("%s with the records lock held: %s after waiting %s for it", c.name, a.Decision, waited)
		if stopped {
			t.Fatalf("%s with the records lock held was still waiting for it after %s, longer than any wait for it in the code, when the test let it go (%+v)", c.name, waited, a)
		}
		if waited < approvals.HookLockWait || waited > budget {
			t.Fatalf("%s with the records lock held waited %s for it, want at least the hook's wait %s and at most %s in all", c.name, waited, approvals.HookLockWait, budget)
		}
		if a.Decision != "deny" {
			t.Fatalf("%s with the records lock held: %+v", c.name, a)
		}
	}
	f.wantState(id, approvals.StateApplied)
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	waited = 0
	a := f.hook()
	t.Logf("the retry with the records lock free: %s after waiting %s for it", a.Decision, waited)
	if a.Decision != "allow" || waited != 0 {
		t.Fatalf("the retry with the lock free: %+v after waiting %s", a, waited)
	}
}
