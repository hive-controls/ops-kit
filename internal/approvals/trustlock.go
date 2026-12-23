package approvals

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/filelock"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// TrustLockName is the lock file every writer of the trust file holds across its read, its checks and its rename:
// <data-dir>/approvals-trust.lock, beside the trust file and, like it, a guard file (internal/policy guardFileNames).
// It is not in the approvals folder: writing the trust file never makes that folder. The lock is an
// operating-system lock (internal/filelock: flock on unix, LockFileEx on Windows) that ends with the process, so a
// crash never leaves it held. The file is created 0600, is empty, and is never deleted: on unix a deleted lock file
// would let a second writer lock a new file of the same name while the first still holds the old one.
const TrustLockName = "approvals-trust.lock"

// trustLockWait is how long a writer waits for the lock before it gives up with ErrTrustBusy.
var trustLockWait = 5 * time.Second

// ErrTrustBusy is returned when another process held the trust file's lock for the whole wait.
var ErrTrustBusy = errors.New("the trust file is being changed by another opskit command (" + TrustLockName + " is held); nothing was changed, try again")

// LockTrust takes the trust file's exclusive lock, waiting at most a few seconds. Every writer of the trust file
// (WriteTrust, PinCredential, RevokeCredentials, Revoke, and the daemon's counter write-back) holds it from before
// it reads the file until after the rename, so two writers never both pass the compare-and-swap. Call the returned
// release exactly once. A symbolic link or other redirect on the way is refused, as for the trust file. Errors name
// files by name only.
func LockTrust(dataDir string) (release func(), err error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("no data directory")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("the data directory cannot be made (%v)", pathErrCause(err))
	}
	p := filepath.Join(dataDir, TrustLockName)
	if err := paths.RejectSymlinks(dataDir, p); err != nil {
		return nil, errLinkOnTheWay(TrustLockName)
	}
	deadline := trustLockClock.now().Add(trustLockWait)
	for {
		l, err := filelock.TryLock(p)
		if err == nil {
			if err := paths.RejectSymlinks(dataDir, p); err != nil {
				_ = l.Release()
				return nil, errLinkOnTheWay(TrustLockName)
			}
			return func() { _ = l.Release() }, nil
		}
		if !errors.Is(err, filelock.ErrLocked) {
			return nil, fmt.Errorf("%s: cannot be locked (%v)", TrustLockName, pathErrCause(err))
		}
		if !trustLockClock.now().Before(deadline) {
			return nil, ErrTrustBusy
		}
		trustLockClock.sleep(trustLockPoll)
	}
}

// trustLockPoll is the pause between two tries for the trust file's lock.
const trustLockPoll = 20 * time.Millisecond

// trustLockClock is the clock the trust file's lock waits by: its deadline and its pauses. It is time.Now and
// time.Sleep; a test in this package gives it a clock of its own to add up how long a writer waits for the lock,
// which the code decides, instead of timing the writer on the wall clock, which the machine decides. It is not the
// records lock's clock (recordsLockClock): SetRecordsLockClock, which a test outside this package calls, replaces
// that one alone.
var trustLockClock = struct {
	now   func() time.Time
	sleep func(time.Duration)
}{time.Now, time.Sleep}

// trustWriteErr is a trust file write's error naming the file by name only: atomicfile's compare-and-swap error
// carries the full path, so it is replaced, still matching atomicfile.ErrConcurrentModification.
func trustWriteErr(err error) error {
	if errors.Is(err, atomicfile.ErrConcurrentModification) {
		return fmt.Errorf("%s changed since it was read; nothing was written, read it again: %w", TrustFileName, atomicfile.ErrConcurrentModification)
	}
	if err != nil {
		return fmt.Errorf("%s: cannot be written (%v)", TrustFileName, pathErrCause(err))
	}
	return nil
}

// pathErrCause is err without the path a *fs.PathError carries.
func pathErrCause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
