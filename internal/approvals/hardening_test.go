package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/filelock"
)

// Tests of the machine side's hardening before the switch (review M1 to M6, S6). Each was seen to fail with its
// fix undone.

func writeLimitsForTest(t *testing.T, dir string, l Limits, now time.Time) {
	t.Helper()
	if err := withRecords(dir, recordsLockWait, func() error {
		_, sha, _, err := readRegular(LimitsPath(dir), maxLimitsBytes)
		if err != nil {
			return err
		}
		return writeLimitsLocked(dir, l, sha, now)
	}); err != nil {
		t.Fatal(err)
	}
}

func loadLimitsForTest(t *testing.T, dir string) Limits {
	t.Helper()
	// Read as of a day later: no entry these tests write is dated after that.
	l, _, err := loadLimits(dir, testNow.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// M3: a refusal and a request are kept in the limits file, so 5,000 refused calls (each an audit line, far past
// the 256 KiB the old code read back) neither bring the refused command back inside its cooldown nor drop the
// request made before them from the hourly count.
func TestLimitsSurviveAFloodOfRefusedCalls(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: 5,000 refused calls keep the cooldown and the hourly count")
	}
	dir := armedDir(t)
	in := armedInput()
	out := Offer(dir, in)
	if !out.Offered {
		t.Fatal(out.Reason)
	}
	if _, changed, err := DenyLocal(dir, out.Request.RequestID, testNow); err != nil || !changed {
		t.Fatalf("deny: %v %v", changed, err)
	}
	flood := armedInput()
	flood.Command = "git push --force origin $FLOOD" // not plain text: refused before any limit, one audit line each
	for i := range 5000 {
		flood.Now = testNow.Add(time.Duration(i) * time.Millisecond)
		if o := Offer(dir, flood); o.Offered {
			t.Fatal("a refused call was offered")
		}
	}
	if info, err := os.Stat(AuditPath(dir)); err != nil || info.Size() < 256<<10 {
		t.Fatalf("the flood did not fill the audit log past the old 256 KiB tail: %v %v", info, err)
	}
	in.Now = testNow.Add(14 * time.Minute)
	if o := Offer(dir, in); o.Offered || !strings.Contains(o.Reason, "refused at") {
		t.Fatalf("the refused command after the flood, inside its cooldown: %+v", o)
	}

	// The hourly limit: the request made before the flood still counts. Nine more after it make ten in the hour.
	for i := range DefaultMaxPerHour - 1 {
		o := armedInput()
		o.Command, o.Now = "git push --force origin branch-"+string(rune('a'+i)), testNow.Add(15*time.Minute)
		got := Offer(dir, o)
		if !got.Offered {
			t.Fatalf("request %d after the flood: %+v", i, got)
		}
		// Each is ended so the next is not "one at a time".
		if _, _, err := DenyLocal(dir, got.Request.RequestID, o.Now); err != nil {
			t.Fatal(err)
		}
	}
	in.Now = testNow.Add(16 * time.Minute)
	if o := Offer(dir, in); o.Offered || !strings.Contains(o.Reason, "10 requests an hour") {
		t.Fatalf("the hourly limit with one request from before the flood: %+v", o)
	}
	in.Now = testNow.Add(time.Hour + time.Second)
	if o := Offer(dir, in); !o.Offered {
		t.Fatalf("once the request from before the flood is an hour old: %+v", o)
	}
	if l := loadLimitsForTest(t, dir); len(l.Requested) > MaxPerHourCeiling {
		t.Fatalf("the limits file holds %d requests", len(l.Requested))
	}
}

// The limits file stays bounded: entries past their window go at each write, at most MaxCooldownKeys cooldowns are
// kept, and a refusal that comes while the list is full is never forgotten: nothing is offered until it ends.
func TestLimitsAreBoundedAndNeverForget(t *testing.T) {
	dir := armedDir(t)
	var l Limits
	for i := range MaxCooldownKeys {
		l.addCooldown(strings.Repeat("0", 62)+string("0123456789abcdef"[i/16])+string("0123456789abcdef"[i%16]), testNow.Add(RefusalCooldown), testNow)
	}
	key := CooldownDigest(armedInput().commandInput())
	l.addCooldown(key, testNow.Add(RefusalCooldown), testNow)
	if len(l.Cooldowns) != MaxCooldownKeys || l.FullUntil == "" {
		t.Fatalf("a full list: %d cooldowns, full until %q", len(l.Cooldowns), l.FullUntil)
	}
	writeLimitsForTest(t, dir, l, testNow)
	in := armedInput()
	in.Now = testNow.Add(10 * time.Minute)
	if o := Offer(dir, in); o.Offered || !strings.Contains(o.Reason, "nothing is offered before") {
		t.Fatalf("the refusal the full list could not hold: %+v", o)
	}
	in.Now = testNow.Add(RefusalCooldown + time.Second)
	if o := Offer(dir, in); !o.Offered {
		t.Fatalf("after every cooldown ended: %+v", o)
	}
	if l := loadLimitsForTest(t, dir); len(l.Cooldowns) != 0 || l.FullUntil != "" || len(l.Requested) != 1 {
		t.Fatalf("the write did not drop what was past its window: %+v", l)
	}
	if info, err := os.Stat(LimitsPath(dir)); err != nil || info.Size() > maxLimitsBytes {
		t.Fatalf("limits file size: %v %v", info, err)
	}
	// A full file at its bounds still fits its own size cap.
	for range MaxPerHourCeiling {
		id, _, _ := randomHex(16)
		l.Requested = append(l.Requested, RequestedAt{RequestID: id, At: testNow.Format(time.RFC3339)})
	}
	l.Requested = l.Requested[:MaxPerHourCeiling]
	if b, err := json.MarshalIndent(l, "", "  "); err != nil || len(b) > maxLimitsBytes {
		t.Fatalf("a full limits file is %d bytes, over its cap: %v", len(b), err)
	}
}

// Switching phone approval on keeps a usable limits file and replaces a broken one: that is how a person clears it.
func TestSwitchingOnClearsOnlyABrokenLimitsFile(t *testing.T) {
	dir := armedDir(t)
	o := Offer(dir, armedInput())
	if !o.Offered {
		t.Fatal(o.Reason)
	}
	before, _ := os.ReadFile(LimitsPath(dir))
	if fresh, err := EnsureLimits(dir, testNow); err != nil || fresh {
		t.Fatalf("a usable limits file: fresh %v, %v", fresh, err)
	}
	if after, _ := os.ReadFile(LimitsPath(dir)); !bytes.Equal(before, after) {
		t.Fatal("switching on again reset usable limits")
	}
	if err := os.WriteFile(LimitsPath(dir), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if why := LimitsProblem(dir, testNow); why == "" {
		t.Fatal("a broken limits file was taken as usable")
	}
	if fresh, err := EnsureLimits(dir, testNow); err != nil || !fresh {
		t.Fatalf("a broken limits file: fresh %v, %v", fresh, err)
	}
	if why := LimitsProblem(dir, testNow); why != "" {
		t.Fatal(why)
	}
}

// M5: a test request is a request. Twelve runs of `opskit approvals test` beside a real pending request: none is
// made (one request at a time), each says why, and the records hold the real one only.
func TestTestRequestsKeepTheLimits(t *testing.T) {
	dir := armedDir(t)
	real := Offer(dir, armedInput())
	if !real.Offered {
		t.Fatal(real.Reason)
	}
	tr := armedInput().Trust
	tr.Credentials = nil
	for i := range 12 {
		o := OfferTest(dir, "m-1", tr, testNow.Add(time.Duration(i)*time.Second))
		if o.Offered || !strings.Contains(o.Reason, "request "+real.Request.RequestID+" is already waiting; one request at a time") {
			t.Fatalf("test %d beside a real pending request: %+v", i, o)
		}
	}
	recs, err := ListRecords(dir)
	if err != nil || len(recs) != 1 || recs[0].RequestID != real.Request.RequestID {
		t.Fatalf("records after twelve tests: %+v %v", recs, err)
	}
	if l := loadLimitsForTest(t, dir); len(l.Requested) != 1 {
		t.Fatalf("the limits count %d requests", len(l.Requested))
	}
}

// M2 and ruling 1: a hard link planted at every fixed name this code writes (the daemon's report, the limits file,
// a record, an inbox file, the remote token, the audit log) never carries a write to the file it links to.
func TestHardLinksAtFixedNamesAreNotWrittenThrough(t *testing.T) {
	dir, over := armedDir(t), t.TempDir()
	victimDir := t.TempDir()
	victim := func(name string) string {
		p := filepath.Join(victimDir, name)
		if err := os.WriteFile(p, []byte("victim "+name), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(target, at string) {
		t.Helper()
		_ = os.Remove(at)
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(target, at); err != nil {
			t.Fatalf("cannot make a hard link here: %v", err)
		}
	}
	unchanged := func(p, name string) {
		t.Helper()
		if b, err := os.ReadFile(p); err != nil || string(b) != "victim "+name {
			t.Errorf("%s: the victim's bytes changed: %q %v", name, b, err)
		}
	}

	// The daemon's report, at its name and at the fixed temporary name the old code used.
	for _, name := range []string{MachineStateFileName, MachineStateFileName + ".tmp"} {
		v := victim(name)
		link(v, filepath.Join(Dir(dir), name))
		if err := UpdateMachineState(dir, testNow, func(ms *MachineState) { ms.PulledAt = "x" }); err != nil {
			t.Fatal(err)
		}
		unchanged(v, name)
	}
	// The limits file: a hard link at its name is a file whose bytes this code cannot vouch for, so it is refused
	// for CAS, and a person's EnsureLimits replaces the name.
	v := victim(LimitsFileName)
	link(v, LimitsPath(dir))
	_ = Offer(dir, armedInput())
	if _, err := EnsureLimits(dir, testNow); err != nil {
		t.Fatal(err)
	}
	unchanged(v, LimitsFileName)
	// A record and an inbox file.
	o := Offer(dir, armedInput())
	if !o.Offered {
		t.Fatal(o.Reason)
	}
	id := o.Request.RequestID
	v = victim("inbox")
	ib, _ := os.ReadFile(filepath.Join(InboxDir(dir), id+".json"))
	if err := os.WriteFile(v, ib, 0o600); err != nil {
		t.Fatal(err)
	}
	link(v, filepath.Join(InboxDir(dir), id+".json"))
	if _, _, err := DenyLocal(dir, id, testNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(v); !bytes.Equal(got, ib) {
		t.Error("inbox: the victim's bytes changed")
	}
	v = victim("record")
	rec, err := LoadRequest(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(RequestsDir(dir), id+".json"))
	if err := os.WriteFile(v, b, 0o600); err != nil {
		t.Fatal(err)
	}
	link(v, filepath.Join(RequestsDir(dir), id+".json"))
	_, _ = Transition(dir, id, rec.State, rec.State, testNow, func(r *Request) error { r.Reported = []string{"denied"}; return nil })
	if got, _ := os.ReadFile(v); !bytes.Equal(got, b) {
		t.Error("record: the victim's bytes changed")
	}
	// The remote token.
	v = victim("token")
	link(v, RemoteTokenPath(over, id))
	applied := rec
	applied.State, applied.TokenExpiresAt = StateApplied, testNow.Add(time.Minute).Format(time.RFC3339)
	if err := WriteRemoteToken(over, applied.Request, testNow.Add(time.Minute), testNow); err == nil {
		// Written by a rename over the name, never into the linked file.
		if _, err := os.Stat(RemoteTokenPath(over, id)); err != nil {
			t.Fatal(err)
		}
	}
	unchanged(v, "token")
	// The audit log, the one file appended to: not appended to while it has a second name.
	v = victim(AuditFileName)
	link(v, AuditPath(dir))
	if err := appendAudit(dir, AuditEvent{At: testNow.Format(time.RFC3339), Event: "dropped"}); !errors.Is(err, errMoreNames) {
		t.Errorf("appending to a hard-linked audit log: %v", err)
	}
	unchanged(v, AuditFileName)
}

// M1 and ruling 1: a junction (Windows) or a symbolic link (elsewhere) at the inbox folder, pointing at a folder
// with an old file in it: the prune touches nothing there, Intake reads nothing there, and the folder check names
// the inbox.
func TestALinkedInboxIsNeverPruned(t *testing.T) {
	dir := armedDir(t)
	target := t.TempDir()
	old := filepath.Join(target, "0123456789abcdef0123456789abcdef.json")
	other := filepath.Join(target, "notes.txt")
	for _, p := range []string{old, other} {
		if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		past := testNow.Add(-24 * time.Hour)
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureDir(dir, Dir(dir)); err != nil {
		t.Fatal(err)
	}
	linkFolder(t, target, InboxDir(dir))
	if n, err := Prune(dir, t.TempDir(), testNow); err == nil || n != 0 {
		t.Fatalf("prune through a linked inbox: %d %v", n, err)
	}
	for _, p := range []string{old, other} {
		if b, err := os.ReadFile(p); err != nil || string(b) != "keep" {
			t.Fatalf("a file in the link's target was touched: %v", err)
		}
	}
	if why := FolderProblem(dir, ""); !strings.Contains(why, inboxFolderName) || strings.Contains(why, target) {
		t.Fatalf("the folder check: %q", why)
	}
	if _, err := Intake(IntakeOptions{DataDir: dir, Now: testNow}); err == nil {
		t.Fatal("the intake read a linked inbox")
	}
	if o := Offer(dir, armedInput()); o.Offered {
		t.Fatal("offered into a linked inbox")
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatal(err)
	}
}

// linkFolder makes at a link to the folder target: a junction on Windows (no privilege needed), a symbolic link
// elsewhere.
func linkFolder(t *testing.T, target, at string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", at, target).CombinedOutput(); err != nil {
			t.Fatalf("cannot make a junction: %v %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

// M6: on the hook's path the records lock is waited for at most HookLockWait, once. With the lock held by another
// holder, the spend of an approval and an offer are each refused after waiting HookLockWait for it, and the record
// stays applied; once the lock is free the next retry spends it without waiting. (A hook call reaches one of the
// two, never both: a spend that fails denies at once, with no offer after it.) The waiting is added up on the
// lock's own clock (recordsLockClock), so the test reads what the code decides. It does not time the path on the
// wall clock, which a slow runner decides: an offer refused after 883 ms under -race on a CI runner, of which 250 ms
// were the lock's wait, failed the wall-clock version of this test.
func TestHookLockWaitIsShort(t *testing.T) {
	if HookLockWait > 250*time.Millisecond {
		t.Fatalf("the hook waits %s for the records lock, more than 250 ms", HookLockWait)
	}
	dir := armedDir(t)
	rec := recordFixture(t, dir)
	exp := testNow.Add(time.Minute).Format(time.RFC3339)
	for _, step := range []struct{ from, to string }{{StatePending, StateApproved}, {StateApproved, StateApplied}} {
		if _, err := Transition(dir, rec.RequestID, step.from, step.to, testNow, func(r *Request) error { r.TokenExpiresAt = exp; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	held, err := filelock.TryLock(filepath.Join(Dir(dir), recordsLockName))
	if err != nil {
		t.Fatal(err)
	}
	released := false
	t.Cleanup(func() {
		if !released {
			_ = held.Release()
		}
	})
	// The lock's clock moves only by the pauses the lock asks for; waited adds them up.
	var waited time.Duration
	at := testNow
	recordsLockClock.now = func() time.Time { return at }
	recordsLockClock.sleep = func(d time.Duration) { waited += d; at = at.Add(d) }
	t.Cleanup(func() { recordsLockClock.now, recordsLockClock.sleep = time.Now, time.Sleep })
	refusedAfter := func(what string, refused func() (bool, string)) {
		t.Helper()
		waited = 0
		if ok, got := refused(); !ok {
			t.Fatalf("%s with the lock held: %s, want a refusal", what, got)
		}
		if waited < HookLockWait || waited >= HookLockWait+recordsLockPoll {
			t.Fatalf("%s with the lock held waited %s for it, want %s, once", what, waited, HookLockWait)
		}
		t.Logf("%s with the records lock held: refused after waiting %s for it", what, waited)
	}
	c := RemoteChecker{DataDir: dir}
	refusedAfter("the spend", func() (bool, string) {
		err := c.Spend(rec.RequestID, testNow)
		return err != nil, fmt.Sprint(err)
	})
	refusedAfter("an offer", func() (bool, string) {
		o := Offer(dir, armedInput())
		return !o.Offered && strings.Contains(o.Reason, ErrRecordsBusy.Error()), fmt.Sprintf("%+v", o)
	})
	if r, _ := LoadRequest(dir, rec.RequestID); r.State != StateApplied {
		t.Fatalf("the record after a refused spend: %s", r.State)
	}
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	released = true
	waited = 0
	if err := c.Spend(rec.RequestID, testNow); err != nil || waited != 0 {
		t.Fatalf("the spend with the lock free: %v, after waiting %s", err, waited)
	}
}

// S2 and ruling 9: what the records functions return to the daemon's log names files by name only.
func TestRecordsErrorsNameNoPath(t *testing.T) {
	dir := armedDir(t)
	if err := ensureDir(dir, RequestsDir(dir)); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(RequestsDir(dir), "0123456789abcdef0123456789abcdef.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"list requests": func() error { _, err := ListRequests(dir); return err }(),
		"list records":  func() error { _, err := ListRecords(dir); return err }(),
	} {
		if err == nil || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), filepath.ToSlash(dir)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(RequestsDir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(RequestsDir(dir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"list requests": func() error { _, err := ListRequests(dir); return err }(),
		"prune":         func() error { _, err := Prune(dir, t.TempDir(), testNow); return err }(),
	} {
		if err == nil || strings.Contains(err.Error(), dir) {
			t.Errorf("%s with a file at the records folder: %v", name, err)
		}
	}
}
