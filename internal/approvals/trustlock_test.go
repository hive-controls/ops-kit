package approvals

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/filelock"
	"github.com/hive-controls/ops-kit/internal/paths/pathstest"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// Three trust writers at the same moment (a revoke, a pin and `approvals trust`), many rounds: every write that
// reports success is in the final file. Without the lock some reported successes are lost, a revoke among them.
func TestTrustWritersAtOnceLoseNothing(t *testing.T) {
	rounds := 60
	if testing.Short() {
		rounds = 15
	}
	lost := map[string]int{}
	for i := 0; i < rounds; i++ {
		dir := t.TempDir()
		a, b := pk.New(cockpitapi.ApprovalAlgEdDSA), pk.New(cockpitapi.ApprovalAlgEdDSA)
		ca := credentialFor(a, "a")
		cur := pinned(t, dir, ca)
		var (
			wg                   sync.WaitGroup
			revoked              []Credential
			revErr, pinErr, wErr error
		)
		start := make(chan struct{})
		wg.Add(3)
		go func() { defer wg.Done(); <-start; revoked, revErr = Revoke(dir, ca.ShortID(), false, vNow) }()
		go func() {
			defer wg.Done()
			<-start
			_, pinErr = PinCredential(dir, credentialFor(b, "b"), cur.SHA256, vNow)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, wErr = WriteTrust(dir, TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, cur.SHA256, vNow)
		}()
		close(start)
		wg.Wait()
		final, err := LoadTrust(dir)
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		aID, bID := a.ID, b.ID
		gotA, _ := final.findCredential(aID)
		_, bThere := final.findCredential(bID)
		if revErr == nil && len(revoked) == 1 && !gotA.Revoked() {
			lost["revoke"]++
		}
		if pinErr == nil && !bThere {
			lost["pin"]++
		}
		if wErr == nil && !final.Enabled {
			lost["trust"]++
		}
		if revErr != nil { // a revoke reads under the lock, so another writer never makes it fail
			lost["revoke refused"]++
		}
	}
	if len(lost) > 0 {
		t.Fatalf("writes reported done and lost, over %d rounds: %v", rounds, lost)
	}
}

// A lock held by another holder makes a writer wait a bounded time, then give up with one plain error that names
// the lock file by name only, and change nothing. The waiting is added up on the lock's own clock
// (trustLockClock), so the test reads the wait the code decides, the whole trustLockWait and once, not how long the
// machine took.
func TestTrustWriterGivesUpWhileTheLockIsHeld(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	pinned(t, dataDir, credentialFor(k, "phone"))
	before := trustBytes(t, dataDir)
	held, err := filelock.TryLock(filepath.Join(dataDir, TrustLockName))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	// The lock's clock moves only by the pauses the lock asks for; waited adds them up.
	var waited time.Duration
	at := vNow
	trustLockClock.now = func() time.Time { return at }
	trustLockClock.sleep = func(d time.Duration) { waited += d; at = at.Add(d) }
	t.Cleanup(func() { trustLockClock.now, trustLockClock.sleep = time.Now, time.Sleep })
	waitedOnce := func(what string) {
		t.Helper()
		if waited < trustLockWait || waited >= trustLockWait+trustLockPoll {
			t.Fatalf("%s while locked waited %s for the lock, want %s, once", what, waited, trustLockWait)
		}
		waited = 0
	}
	_, err = Revoke(dataDir, "", true, vNow)
	if !errors.Is(err, ErrTrustBusy) {
		t.Fatalf("revoke while locked: %v", err)
	}
	waitedOnce("a revoke")
	if strings.Contains(err.Error(), dataDir) || !strings.Contains(err.Error(), TrustLockName+" is held") {
		t.Fatalf("the error must name the lock file by name only: %v", err)
	}
	if !strings.Contains(err.Error(), "deleting "+TrustFileName+" also switches phone approval off") {
		t.Fatalf("a revoke that gives up must name the fail-safe: %v", err)
	}
	if _, err := WriteTrust(dataDir, TrustEdit{}, "", vNow); !errors.Is(err, ErrTrustBusy) {
		t.Fatalf("trust write while locked: %v", err)
	}
	waitedOnce("a trust write")
	if !bytes.Equal(before, trustBytes(t, dataDir)) {
		t.Fatal("the trust file changed")
	}
	held.Release()
	if _, err := Revoke(dataDir, "", true, vNow); err != nil {
		t.Fatalf("after the lock was released: %v", err)
	}
	if waited != 0 {
		t.Fatalf("a revoke with the lock free waited %s for it", waited)
	}
}

// The lock lives beside the trust file: writing the trust file puts no lock in the approvals folder (switching
// phone approval on writes the limits file there and nothing else), and the lock file stays after use (deleting it
// would let a second writer lock a new file while the first holds the old one).
func TestTrustLockBesideTheTrustFileAndKept(t *testing.T) {
	dataDir := t.TempDir()
	if _, err := WriteTrust(dataDir, TrustEdit{Enabled: false, Rules: []string{"git-force-push"}}, "", vNow); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Dir(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("a trust write with phone approval off made the approvals folder: %v", err)
	}
	cur, _ := LoadTrust(dataDir)
	if _, err := WriteTrust(dataDir, TrustEdit{Enabled: true, Rules: []string{"git-force-push"}}, cur.SHA256, vNow); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(Dir(dataDir)); err != nil || len(ents) != 2 || ents[0].Name() != LimitsFileName || ents[1].Name() != recordsLockName {
		t.Fatalf("switching on put more than the limits file (and the records lock it was written under) in the approvals folder: %v %v", ents, err)
	}
	info, err := os.Lstat(filepath.Join(dataDir, TrustLockName))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the lock file is not kept as a regular file: %v %v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("lock file mode %v, want 0600", info.Mode().Perm())
	}
	// The lock is a guard file: an agent's tool may not write it.
	repo := t.TempDir()
	res := policy.Evaluate(policy.Request{ToolName: "Write", Paths: []string{filepath.Join(dataDir, TrustLockName)}, Cwd: repo, RepoRoot: repo, DataDir: dataDir, AnalysisTimeout: testAnalysisTimeout})
	if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
		t.Fatalf("an agent's write of the lock file: %+v", res)
	}
}

// A symbolic link or redirect in place of the lock file is refused, as for the trust file, and nothing is written.
func TestTrustLockRedirectRefused(t *testing.T) {
	for name, link := range map[string]func(lock, elsewhere string) error{
		"symbolic link to a file": func(lock, elsewhere string) error {
			return os.Symlink(filepath.Join(elsewhere, "target"), lock)
		},
		"folder link": func(lock, elsewhere string) error { return pathstest.MakeDirLink(lock, elsewhere) },
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			writeTrustFile(t, dataDir, `{"version":1}`)
			before := trustBytes(t, dataDir)
			elsewhere := t.TempDir()
			if err := link(filepath.Join(dataDir, TrustLockName), elsewhere); err != nil {
				t.Skipf("cannot make a redirect here: %v", err)
			}
			_, err := WriteTrust(dataDir, TrustEdit{Enabled: true}, "", vNow)
			if err == nil || strings.Contains(err.Error(), dataDir) || err.Error() != errLinkOnTheWay(TrustLockName).Error() {
				t.Fatalf("trust write through a redirected lock: %v", err)
			}
			if !bytes.Equal(before, trustBytes(t, dataDir)) {
				t.Fatal("the trust file changed")
			}
			if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
				t.Fatalf("written through the redirect: %v", ents)
			}
		})
	}
}

// An approvals folder that is a junction (Windows) or a symbolic link refuses a pin and a revoke: nothing is
// written through it, no backup and no lock file, and the refusal names the folder by name only.
func TestApprovalsFolderRedirectRefusesTrustWrites(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	writeTrustFile(t, dataDir, `{"version":1}`)
	elsewhere := t.TempDir()
	if err := pathstest.MakeDirLink(Dir(dataDir), elsewhere); err != nil {
		t.Skipf("cannot make a folder redirect here: %v", err)
	}
	before := trustBytes(t, dataDir)
	cur, _ := LoadTrust(dataDir)
	_, err := PinCredential(dataDir, credentialFor(k, "phone"), cur.SHA256, vNow)
	if err == nil {
		t.Fatal("pinned through a redirected approvals folder")
	}
	if strings.Contains(err.Error(), dataDir) || strings.Contains(err.Error(), elsewhere) {
		t.Fatalf("the refusal carries a path: %v", err)
	}
	if _, err := Revoke(dataDir, "", true, vNow); err == nil {
		t.Fatal("revoked through a redirected approvals folder")
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("written through the redirect: %v", ents)
	}
	if !bytes.Equal(before, trustBytes(t, dataDir)) {
		t.Fatal("the trust file changed")
	}
}
