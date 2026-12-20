package approvals

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/filelock"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// TrustLockName is the lock file every writer of the trust file holds across its read, its checks and its rename:
// <data-dir>/approvals/trust.lock, in the approvals folder the guard files protect. The lock is an operating-system
// lock (internal/filelock: flock on unix, LockFileEx on Windows) that ends with the process, so a crash never leaves
// it held and never blocks a revoke. The file itself is empty and is never removed.
const TrustLockName = "trust.lock"

// trustLockWait is how long a writer waits for the lock before it gives up with ErrTrustBusy.
var trustLockWait = 5 * time.Second

// ErrTrustBusy is returned when another process held the trust file's lock for the whole wait.
var ErrTrustBusy = errors.New("the trust file is being changed by another opskit command (" + policy.ApprovalsDirName + "/" + TrustLockName + " is held); nothing was changed, try again")

// LockTrust takes the trust file's exclusive lock, waiting at most a few seconds. Every writer of the trust file
// (WriteTrust, PinCredential, RevokeCredentials, Revoke, and the daemon's counter write-back) holds it from before
// it reads the file until after the rename, so two writers never both pass the compare-and-swap. Call the returned
// release exactly once. Errors name files by name only.
func LockTrust(dataDir string) (release func(), err error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("no data directory")
	}
	dir := Dir(dataDir)
	if err := ensureDir(dataDir, dir); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, TrustLockName)
	name := policy.ApprovalsDirName + "/" + TrustLockName
	if err := paths.RejectSymlinks(dataDir, p); err != nil {
		return nil, errLinkOnTheWay(name)
	}
	deadline := time.Now().Add(trustLockWait)
	for {
		l, err := filelock.TryLock(p)
		if err == nil {
			if err := paths.RejectSymlinks(dataDir, p); err != nil {
				_ = l.Release()
				return nil, errLinkOnTheWay(name)
			}
			return func() { _ = l.Release() }, nil
		}
		if !errors.Is(err, filelock.ErrLocked) {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return nil, fmt.Errorf("%s: cannot be locked (%v)", name, err)
		}
		if !time.Now().Before(deadline) {
			return nil, ErrTrustBusy
		}
		time.Sleep(20 * time.Millisecond)
	}
}
