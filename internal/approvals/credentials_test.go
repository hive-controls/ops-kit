package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// The challenge and the command digest join lists with NUL, so two different inputs could give the same bytes.
// The reviewer's two pairs: each first form is accepted, each second form (the joined one) is refused, so no
// accepted input shares its challenge or digest with another.
func TestChallengeInputsThatWouldCollideAreRefused(t *testing.T) {
	d1 := policy.ActionDigest("git-force-push", "git:push:force", "/work/repo")
	d2 := policy.ActionDigest("git-protected-push", "git:push:main", "/work/repo")
	two := []Covered{{RuleID: "git-force-push", ActionDigest: d1}, {RuleID: "git-protected-push", ActionDigest: d2}}
	joined := []Covered{{RuleID: "git-force-push\x00git-protected-push", ActionDigest: d1 + "\x00" + d2}}
	in := ChallengeInput{RequestID: strings.Repeat("0", 32), MachineID: testMachineID, CommandDigest: strings.Repeat("c", 64), ExpiresAt: vNow, Nonce: make([]byte, 16)}
	a, b := in, in
	a.Covers, b.Covers = two, joined
	if Challenge(a) != Challenge(b) {
		t.Fatal("the pair no longer collides in Challenge; this test no longer shows what it should")
	}
	r := testRequest(t)
	r.Covers = two
	if _, err := RequestChallenge(r, testMachineID); err != nil {
		t.Fatalf("two real covers: %v", err)
	}
	for name, covers := range map[string][]Covered{
		"joined rule ids":          joined,
		"rule id not kebab case":   {{RuleID: "Git_Force_Push", ActionDigest: d1}},
		"rule id with a NUL":       {{RuleID: "git-force-push\x00", ActionDigest: d1}},
		"action digest upper case": {{RuleID: "git-force-push", ActionDigest: strings.ToUpper(d1)}},
		"action digest too short":  {{RuleID: "git-force-push", ActionDigest: d1[:62]}},
	} {
		r.Covers = covers
		if _, err := RequestChallenge(r, testMachineID); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	paths := func(ps ...string) CommandInput { c := vectorCommand; c.Paths = ps; return c }
	if _, err := CommandDigest(paths("a", "b")); err != nil {
		t.Fatalf("two paths: %v", err)
	}
	for name, c := range map[string]CommandInput{
		"joined paths":   paths("a\x00b"),
		"NUL in command": {Tool: "Bash", Command: "git push\x00"},
		"NUL in cwd":     {Tool: "Bash", Cwd: "/work\x00"},
		"NUL in session": {Tool: "Bash", SessionID: "s\x00"},
		"NUL in tool":    {Tool: "Ba\x00sh"},
		"NUL in harness": {Harness: "claude\x00"},
		"NUL in root":    {RepoRoot: "/r\x00"},
	} {
		if _, err := CommandDigest(c); !errors.Is(err, ErrNULInInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r = testRequest(t)
	r.Paths = []string{"a\x00b"}
	if _, err := RequestChallenge(r, testMachineID); !errors.Is(err, ErrNULInInput) {
		t.Errorf("a record with a NUL path: %v", err)
	}
	if _, err := RequestChallenge(testRequest(t), testMachineID+"\x00"); !errors.Is(err, ErrNULInInput) {
		t.Errorf("a machine id with a NUL: %v", err)
	}
}

// A credential id in more than one entry (only a hand-written trust file has that) approves nothing: when any copy
// is revoked the check says revoked (revocation wins, whatever the order), and otherwise that the id is duplicated.
// A revoke of that id marks every copy.
func TestDuplicateCredentialIDApprovesNothing(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	active := credentialFor(k, "phone")
	revoked := active
	revoked.RevokedAt = vNow.Format(time.RFC3339)
	file := func(cs ...Credential) string {
		b, _ := json.Marshal(cs)
		return `{"version":1,"enabled":true,"credentials":` + string(b) + `}`
	}
	r := testRequest(t)
	a := k.Get(challengeOf(t, r), testOrigin, testRPID, uvFlags, 0)
	for name, c := range map[string]struct {
		file string
		want string
	}{
		"active, then revoked": {file(active, revoked), "revoked"},
		"revoked, then active": {file(revoked, active), "revoked"},
		"active twice":         {file(active, active), "more than once"},
	} {
		dataDir := t.TempDir()
		writeTrustFile(t, dataDir, c.file)
		tr, err := LoadTrust(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		_, fails := checkApproval(ApprovalCheck{Record: r, MachineID: testMachineID, Trust: tr, Assertion: a, Now: vNow})
		if len(fails) != 1 || fails[0].Check != CheckV3 || !strings.Contains(fails[0].Reason, c.want) {
			t.Errorf("%s: %v, want V3 %q", name, fails, c.want)
		}
		for _, e := range tr.CredentialEntries() {
			if !e.Duplicate {
				t.Errorf("%s: an entry is not marked duplicate", name)
			}
		}
	}
	dataDir := t.TempDir()
	writeTrustFile(t, dataDir, file(active, active))
	got, err := Revoke(dataDir, active.ShortID(), false, vNow)
	if err != nil || len(got) != 2 {
		t.Fatalf("revoke a duplicated id: %v %v", got, err)
	}
	tr, _ := LoadTrust(dataDir)
	for _, e := range tr.CredentialEntries() {
		if !e.Credential.Revoked() {
			t.Fatal("a copy stayed active")
		}
	}
}

// Every rule id phone approval can cover has the shape the challenge needs.
func TestPhoneRulesAreSafeKebabCase(t *testing.T) {
	for _, r := range PhoneRules() {
		if !safeRuleID.MatchString(r) {
			t.Errorf("rule %q", r)
		}
	}
}

// The credential writer keeps what it does not know: other top-level keys, other keys of an entry, and entries it
// cannot read. Revoking marks; it never removes an entry.
func TestCredentialWritesKeepUnknownKeysAndEntries(t *testing.T) {
	dataDir := t.TempDir()
	k1, k2 := pk.New(cockpitapi.ApprovalAlgES256), pk.New(cockpitapi.ApprovalAlgEdDSA)
	c1 := credentialFor(k1, "one")
	e1, _ := json.Marshal(c1)
	var m map[string]any
	_ = json.Unmarshal(e1, &m)
	m["x_entry_later"] = "kept"
	e1, _ = json.Marshal(m)
	writeTrustFile(t, dataDir, `{"version":1,"x_top":[1,2],"credentials":[`+string(e1)+`,{"id":7}]}`)
	cur, err := LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PinCredential(dataDir, credentialFor(k2, "two"), cur.SHA256, vNow); err != nil {
		t.Fatal(err)
	}
	revoked, err := Revoke(dataDir, "", true, vNow.Add(time.Minute))
	if err != nil || len(revoked) != 2 {
		t.Fatalf("revoke --all: %v %v", revoked, err)
	}
	tr, err := LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tr.Raw["x_top"]; !ok || len(tr.Credentials) != 3 || tr.ActiveCredentials() != 1 {
		// The entry {"id":7} is not one this opskit reads; S1's count still sees it as active, and it approves nothing.
		t.Fatalf("after revoke --all: %d entries, %d active, raw %v", len(tr.Credentials), tr.ActiveCredentials(), tr.Raw)
	}
	compact := func(b []byte) string {
		var out bytes.Buffer
		_ = json.Compact(&out, b)
		return out.String()
	}
	if !strings.Contains(compact(tr.Credentials[0]), `"x_entry_later":"kept"`) || compact(tr.Credentials[1]) != `{"id":7}` {
		t.Fatalf("entries: %s", tr.Credentials)
	}
	entries := tr.CredentialEntries()
	if entries[1].Err == nil || !entries[0].Credential.Revoked() || !entries[2].Credential.Revoked() {
		t.Fatalf("entries: %+v", entries)
	}
}

func TestRevokeSelectors(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	pinned(t, dataDir, credentialFor(k, "phone"))
	if _, err := Revoke(dataDir, "00000000", false, vNow); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("unknown short id: %v", err)
	}
	if got, err := Revoke(dataDir, pk.B64(k.ID), false, vNow); err != nil || len(got) != 1 {
		t.Fatalf("by full id: %v %v", got, err)
	}
}

// A trust file that changed since it was read is not overwritten.
func TestPinCredentialCompareAndSwap(t *testing.T) {
	dataDir := t.TempDir()
	writeTrustFile(t, dataDir, `{"version":1}`)
	old, _ := LoadTrust(dataDir)
	writeTrustFile(t, dataDir, `{"version":1,"enabled":true}`)
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	if _, err := PinCredential(dataDir, credentialFor(k, "phone"), old.SHA256, vNow); !errors.Is(err, atomicfile.ErrConcurrentModification) || strings.Contains(err.Error(), dataDir) {
		t.Fatalf("stale read (refused, naming the file by name only): %v", err)
	}
	if string(trustBytes(t, dataDir)) != `{"version":1,"enabled":true}` {
		t.Fatal("overwritten")
	}
}

// The writer itself refuses a credential id that is already pinned, revoked or not, and changes nothing.
func TestPinCredentialRefusesADuplicate(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	tr := pinned(t, dataDir, credentialFor(k, "one"))
	before := trustBytes(t, dataDir)
	if _, err := PinCredential(dataDir, credentialFor(k, "again"), tr.SHA256, vNow); err == nil || !strings.Contains(err.Error(), "nothing was pinned") {
		t.Fatalf("duplicate: %v", err)
	}
	if !bytes.Equal(before, trustBytes(t, dataDir)) {
		t.Fatal("the trust file changed")
	}
}
