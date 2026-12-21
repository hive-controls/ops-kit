package approvals

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
)

// Tests of the second hardening (the review of PR #42: K1, K7, K11, S-3, S-4). Each was seen to fail with its fix
// undone or the review's break made.

// appliedFixture is a record moved pending, approved, applied, its token due in a minute.
func appliedFixture(t *testing.T, dir string, r Request) Record {
	t.Helper()
	exp := testNow.Add(time.Minute).Format(time.RFC3339)
	if _, err := Transition(dir, r.RequestID, "", StatePending, testNow, func(x *Request) error { *x = r; return nil }); err != nil {
		t.Fatal(err)
	}
	var rec Record
	for _, step := range []struct{ from, to string }{{StatePending, StateApproved}, {StateApproved, StateApplied}} {
		var err error
		if rec, err = Transition(dir, r.RequestID, step.from, step.to, testNow, func(x *Request) error { x.TokenExpiresAt = exp; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	return rec
}

// K1: an overrides folder that is a link (a junction on Windows, a symbolic link elsewhere) to a folder holding a
// token-shaped file: no token is written there, none is removed there, the hook's lookup names no request, and the
// folder check names the folder by name only.
func TestALinkedOverridesFolderIsNeverUsed(t *testing.T) {
	dir := armedDir(t)
	rec := appliedFixture(t, dir, newRequestFor(t, armedInput()))
	c := RemoteChecker{DataDir: dir, MachineID: rec.MachineID, Call: rec.call()}

	// The control: a plain overrides folder.
	plain := filepath.Join(t.TempDir(), ".opskit")
	c.OverridesDir = plain
	if id, ok := c.Lookup(testNow); !ok || id != rec.RequestID {
		t.Fatalf("lookup with a plain overrides folder: %q %v", id, ok)
	}

	target := t.TempDir()
	victim := filepath.Join(target, filepath.Base(RemoteTokenPath(target, rec.RequestID)))
	if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	over := filepath.Join(t.TempDir(), ".opskit")
	linkFolder(t, target, over)

	if err := WriteRemoteToken(over, rec.Request, testNow.Add(time.Minute), testNow); err == nil || !strings.Contains(err.Error(), overridesFolderName) {
		t.Errorf("a token written into a linked overrides folder: %v", err)
	}
	RemoveRemoteToken(over, rec.RequestID)
	if b, err := os.ReadFile(victim); err != nil || string(b) != "victim" {
		t.Errorf("the file behind the link was touched: %q %v", b, err)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 1 {
		t.Errorf("the folder behind the link holds %d files", len(entries))
	}
	c.OverridesDir = over
	if id, ok := c.Lookup(testNow); ok {
		t.Errorf("lookup through a linked overrides folder named %s", id)
	}
	if why := FolderProblem(dir, over); !strings.Contains(why, overridesFolderName) || strings.Contains(why, target) || strings.Contains(why, over) {
		t.Errorf("the folder check: %q", why)
	}
	if st, why := StateOfMachineWith(dir, over, armedInput().Trust, nil, testNow, func(Trust, error) (State, string) { return StateArmed, "" }); st != StatePresentInert || !strings.Contains(why, overridesFolderName) {
		t.Errorf("the hook's state with a linked overrides folder: %s (%s)", st, why)
	}
}

// K7: a test request counts in the hourly limit. Ten test requests in an hour, each run out before the next, then
// the eleventh is refused for the hour; once the first is an hour old, a test request is made again.
func TestTestRequestsCountInTheHour(t *testing.T) {
	dir := armedDir(t)
	tr := pinned(t, dir, credentialFor(pk.New(cockpitapi.ApprovalAlgES256), "phone"))
	tr.RequestTTL, tr.MaxPerHour = DefaultRequestTTL, DefaultMaxPerHour
	step := tr.RequestTTL + time.Second // each runs out (expires) before the next
	for i := range DefaultMaxPerHour {
		o := OfferTest(dir, "m-1", tr, testNow.Add(time.Duration(i)*step))
		if !o.Offered || o.Reused {
			t.Fatalf("test request %d: %+v", i, o)
		}
	}
	eleventh := testNow.Add(time.Duration(DefaultMaxPerHour) * step)
	if eleventh.Sub(testNow) >= time.Hour {
		t.Fatalf("the eleventh is %s after the first, not within the hour", eleventh.Sub(testNow))
	}
	if o := OfferTest(dir, "m-1", tr, eleventh); o.Offered || !strings.Contains(o.Reason, "10 requests an hour") {
		t.Fatalf("the eleventh test request within the hour: %+v", o)
	}
	if o := OfferTest(dir, "m-1", tr, testNow.Add(time.Hour+time.Second)); !o.Offered {
		t.Fatalf("an hour after the first: %+v", o)
	}
}

// K11: an error of the one writer names the file, never its folder: the daemon logs it ("the token of request …
// cannot be written: …").
func TestWriteErrorsNameNoPath(t *testing.T) {
	base := t.TempDir()
	notAFolder := filepath.Join(base, "not-a-folder")
	if err := os.WriteFile(notAFolder, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cas := range []bool{false, true} {
		err := writeFile(filepath.Join(notAFolder, LimitsFileName), []byte("{}"), cas, "")
		if err == nil {
			t.Fatal("a write under a file succeeded")
		}
		for _, p := range []string{base, filepath.ToSlash(base), notAFolder} {
			if strings.Contains(err.Error(), p) {
				t.Fatalf("cas %v: the write error names a path: %v", cas, err)
			}
		}
		if !strings.Contains(err.Error(), LimitsFileName) {
			t.Fatalf("cas %v: the write error does not name the file: %v", cas, err)
		}
	}
}

// S-3: two applied records for one call (a copy written into the records folder; the code never makes two) name
// none: the call is refused, nothing is spent, and the audit log says why. With one, it is named.
func TestLookupRefusesTwoAppliedRecordsForOneCall(t *testing.T) {
	dir := armedDir(t)
	real := appliedFixture(t, dir, newRequestFor(t, armedInput()))
	c := RemoteChecker{DataDir: dir, MachineID: real.MachineID, Call: real.call()}
	if id, ok := c.Lookup(testNow); !ok || id != real.RequestID {
		t.Fatalf("one applied record: %q %v", id, ok)
	}
	copied := real.Request
	copied.RequestID = strings.Repeat("0", 32) // sorts first
	appliedFixture(t, dir, copied)
	if id, ok := c.Lookup(testNow); ok {
		t.Fatalf("two applied records for one call named %s", id)
	}
	if r, _ := LoadRequest(dir, real.RequestID); r.State != StateApplied {
		t.Fatalf("the real record after the refusal: %s", r.State)
	}
	found := false
	for _, ev := range readAuditForTest(t, dir) {
		if ev.Event == "rejected" && strings.Contains(ev.Reason, "2 applied requests match this call") && strings.Contains(ev.Reason, real.RequestID) {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit line says why the call was refused")
	}
}

func readAuditForTest(t *testing.T, dir string) []AuditEvent {
	t.Helper()
	b, err := os.ReadFile(AuditPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []AuditEvent
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var ev AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// S-4: an entry of the limits file dated later than this opskit could have written it by now makes the file
// unusable (nothing is offered), on both sides of LimitsClockSkew: a request time, a cooldown's end and full_until.
func TestLimitsEntriesFromTheFutureAreUnusable(t *testing.T) {
	key := CooldownDigest(armedInput().commandInput())
	id := strings.Repeat("ab", 16)
	at := func(d time.Duration) string { return testNow.Add(d).UTC().Format(time.RFC3339) }
	cases := []struct {
		name   string
		limits Limits
		usable bool
	}{
		{"a request at the skew", Limits{Requested: []RequestedAt{{RequestID: id, At: at(LimitsClockSkew)}}}, true},
		{"a request past the skew", Limits{Requested: []RequestedAt{{RequestID: id, At: at(LimitsClockSkew + time.Second)}}}, false},
		{"a cooldown at the skew", Limits{Cooldowns: []Cooldown{{Key: key, Until: at(RefusalCooldown + LimitsClockSkew)}}}, true},
		{"a cooldown past the skew", Limits{Cooldowns: []Cooldown{{Key: key, Until: at(RefusalCooldown + LimitsClockSkew + time.Second)}}}, false},
		{"full_until at the skew", Limits{FullUntil: at(RefusalCooldown + LimitsClockSkew)}, true},
		{"full_until past the skew", Limits{FullUntil: at(RefusalCooldown + LimitsClockSkew + time.Second)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := armedDir(t)
			l := c.limits
			l.Version = LimitsVersion
			if l.Requested == nil {
				l.Requested = []RequestedAt{}
			}
			if l.Cooldowns == nil {
				l.Cooldowns = []Cooldown{}
			}
			b, _ := json.Marshal(l)
			if err := os.WriteFile(LimitsPath(dir), b, 0o600); err != nil {
				t.Fatal(err)
			}
			why := LimitsProblem(dir, testNow)
			if (why == "") != c.usable {
				t.Fatalf("usable %v, want %v (%q)", why == "", c.usable, why)
			}
			if c.usable {
				return
			}
			in := armedInput()
			in.Command = "git push --force origin other"
			if o := Offer(dir, in); o.Offered {
				t.Fatalf("offered with a limits file from the future: %+v", o)
			}
			if st, why := StateOfMachine(dir, in.Trust, nil, testNow, func(Trust, error) (State, string) { return StateArmed, "" }); st != StatePresentInert || !strings.Contains(why, LimitsClear) {
				t.Fatalf("the state: %s (%s)", st, why)
			}
		})
	}
}
