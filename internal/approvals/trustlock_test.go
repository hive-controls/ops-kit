package approvals

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/filelock"
	"github.com/hive-controls/ops-kit/internal/paths/pathstest"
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
// the lock file by name only, and change nothing.
func TestTrustWriterGivesUpWhileTheLockIsHeld(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	pinned(t, dataDir, credentialFor(k, "phone"))
	before := trustBytes(t, dataDir)
	held, err := filelock.TryLock(filepath.Join(Dir(dataDir), TrustLockName))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	old := trustLockWait
	trustLockWait = 150 * time.Millisecond
	defer func() { trustLockWait = old }()
	began := time.Now()
	_, err = Revoke(dataDir, "", true, vNow)
	if !errors.Is(err, ErrTrustBusy) || time.Since(began) > 5*time.Second {
		t.Fatalf("revoke while locked: %v after %v", err, time.Since(began))
	}
	if strings.Contains(err.Error(), dataDir) || !strings.Contains(err.Error(), "approvals/trust.lock") {
		t.Fatalf("the error must name the lock file by name only: %v", err)
	}
	if _, err := WriteTrust(dataDir, TrustEdit{}, "", vNow); !errors.Is(err, ErrTrustBusy) {
		t.Fatalf("trust write while locked: %v", err)
	}
	if !bytes.Equal(before, trustBytes(t, dataDir)) {
		t.Fatal("the trust file changed")
	}
	held.Release()
	if _, err := Revoke(dataDir, "", true, vNow); err != nil {
		t.Fatalf("after the lock was released: %v", err)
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
