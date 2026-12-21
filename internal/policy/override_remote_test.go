package policy_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

const remoteID = "0123456789abcdef0123456789abcdef"

// fakeRemote is a RemoteTokens that allows the one token whose bytes are good.
type fakeRemote struct {
	good          []byte
	checks, spent atomic.Int32
	spendErr      error
}

func (f *fakeRemote) Check(raw []byte, _ []policy.Finding, _ time.Time) (string, error) {
	f.checks.Add(1)
	if string(raw) != string(f.good) {
		return "", errors.New("not the token")
	}
	return remoteID, nil
}

func (f *fakeRemote) Spend(string, time.Time) error {
	f.spent.Add(1)
	return f.spendErr
}

func remoteRequest(t *testing.T, dir string, remote policy.RemoteTokens) policy.Request {
	t.Helper()
	repo := t.TempDir()
	return policy.Request{ToolName: "Bash", Command: "git push --force origin feature", Cwd: repo, RepoRoot: repo, OverridesDir: dir, Remote: remote}
}

// An opskit without phone approval, and this one with no Request.Remote, never takes a phone-approval token for a
// terminal one, even one that holds a terminal token's every field: only files named override.* are read.
func TestRemoteTokenNameIsNotATerminalToken(t *testing.T) {
	dir := t.TempDir()
	req := remoteRequest(t, dir, nil)
	f := policy.Decide(req).Findings()[0]
	tok := policy.OverrideToken{ID: "x", RuleID: f.RuleID, ActionDigest: f.ActionDigest, ActionKey: f.ActionKey, Reason: "r",
		CreatedAt: time.Now().UTC().Format(time.RFC3339), ExpiresAt: time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)}
	b, _ := json.Marshal(tok)
	if err := os.WriteFile(filepath.Join(dir, policy.RemoteTokenPrefix+remoteID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := policy.Evaluate(req); res.Decision != policy.DecisionDeny {
		t.Fatalf("a phone-approval file was read as a terminal token: %+v", res)
	}
	// The same bytes under a terminal token's name are one (the control).
	if err := os.WriteFile(filepath.Join(dir, "override.x.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := policy.Evaluate(req); res.Decision != policy.DecisionAllow {
		t.Fatalf("the control: %+v", res)
	}
}

func TestRemoteTokenAllowsOnceThroughItsChecker(t *testing.T) {
	dir := t.TempDir()
	good := []byte(`{"kind":"phone-approval"}`)
	fr := &fakeRemote{good: good}
	req := remoteRequest(t, dir, fr)
	before := policy.Evaluate(req)
	if before.Decision != policy.DecisionDeny {
		t.Fatalf("without a token: %+v", before)
	}
	path := filepath.Join(dir, policy.RemoteTokenPrefix+remoteID+".json")
	// Under another request's name, the right bytes allow nothing, and the refusal is unchanged.
	other := filepath.Join(dir, policy.RemoteTokenPrefix+strings.Repeat("f", 32)+".json")
	if err := os.WriteFile(other, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := policy.Evaluate(req); res != before {
		t.Fatalf("a token under another name: %+v", res)
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	d := policy.Decide(req)
	if _, denied := d.Denied(); denied {
		t.Fatal("the phone approval did not cover the call")
	}
	res := d.Commit()
	if res.Decision != policy.DecisionAllow || res.MatchedOverride != "phone:"+remoteID || fr.spent.Load() != 1 {
		t.Fatalf("commit: %+v (spent %d)", res, fr.spent.Load())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the token file is still there")
	}
	// A spend that fails denies, naming the phone approval.
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	fr.spendErr = errors.New("the phone approval was already used")
	if res := policy.Decide(req).Commit(); res.Decision != policy.DecisionDeny || !strings.Contains(res.Reason, "the phone approval for git-force-push could not be used: the phone approval was already used") {
		t.Fatalf("a failed spend: %+v", res)
	}
	// A token changed between the decision and the commit allows nothing.
	fr.spendErr = nil
	d = policy.Decide(req)
	if err := os.WriteFile(path, []byte(`{"kind":"phone-approval","x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := d.Commit(); res.Decision != policy.DecisionDeny {
		t.Fatalf("a token changed before the commit: %+v", res)
	}
}

// At most MaxRemoteTokens files are read per decision, and a link or an oversized file is never read.
func TestRemoteTokensReadIsBounded(t *testing.T) {
	dir := t.TempDir()
	fr := &fakeRemote{good: []byte("good")}
	for i := range policy.MaxRemoteTokens + 4 {
		name := policy.RemoteTokenPrefix + strings.Repeat(string(rune('a'+i)), 32) + ".json"
		if err := os.WriteFile(filepath.Join(dir, name), []byte("bad"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	big := make([]byte, policy.MaxRemoteTokenBytes+1)
	if err := os.WriteFile(filepath.Join(dir, policy.RemoteTokenPrefix+"0"+".json"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	policy.Decide(remoteRequest(t, dir, fr))
	if n := fr.checks.Load(); n > int32(policy.MaxRemoteTokens) {
		t.Fatalf("%d tokens were checked, at most %d may be", n, policy.MaxRemoteTokens)
	}
}
